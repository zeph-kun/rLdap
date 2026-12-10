//! Boucle serveur TCP (ldap3_proto) : bind simple, recherche, compare ;
//! tout le reste est refusé. Une session = une connexion TCP avec son état
//! d'authentification (D2 : rien sans bind réussi).
//!
//! R3 (concurrence par connexion, RFC 4511 §4.1.1) : les opérations hors
//! bind d'une même connexion s'exécutent en parallèle (dans sa propre
//! tâche dès qu'une opération doit attendre) ; chaque lot de réponses part en UNE écriture par l'unique
//! écrivain de la session (la boucle de connexion). Le bind est exclusif
//! (§4.2.1) : il attend la fin des opérations en vol et rien ne démarre
//! avant sa réponse. `abandon` annule l'opération visée, `unbind` ferme la
//! session. Plafonds (P2) : connexions par listener, opérations en vol par
//! connexion (contre-pression : la session cesse de lire), inactivité,
//! handshake TLS, écriture, durée des recherches.
//!
//! M6 : `serve()` reste PLAIN (signature inchangée) ; `serve_tls` lance
//! le même serveur en LDAPS (TLS dès la connexion, décision D5) à partir
//! du couple cert+clé PEM de `LdapConfig::tls`. Le hook métriques
//! optionnel (`LdapConfig::metrics`) compte connexions et binds ; les
//! tentatives de bind readonly sont en outre journalisées par le Core
//! (`audit_service_bind`) — le readonly n'est pas un utilisateur de
//! l'annuaire et ne passe pas par `verify_bind`.

use crate::bind_lockout::{BindLockout, LockScope};
use crate::config::{LdapConfig, TlsConfig};
use crate::dn::{Dn, Target, constant_time_eq};
use crate::entry::{self, LdapEntry};
use crate::filter;
use crate::index::{Cursor, EntryIndex, Kind, cursor_of};
use crate::metrics::{LdapMetrics, OpKind};
use bytes::BytesMut;
use futures::StreamExt;
#[cfg(test)]
use ldap_scim_core::directory::Page;
use ldap_scim_core::directory::{Directory, PageReq};
use ldap_scim_core::error::DirectoryError;
use ldap_scim_core::filter::{AttrPath, ScimFilter, ScimValue};
use ldap_scim_core::model::Group;
use ldap3_proto::LdapCodec;
use ldap3_proto::control::LdapControl;
use ldap3_proto::proto::{
    LdapBindCred, LdapBindRequest, LdapBindResponse, LdapCompareRequest, LdapExtendedRequest,
    LdapExtendedResponse, LdapFilter, LdapMsg, LdapOp, LdapResult, LdapResultCode,
    LdapSearchRequest, LdapSearchResultEntry, LdapSearchScope,
};
use ldap3_proto::simple::DisconnectionNotice;
use std::any::Any;
use std::future::Future;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::Poll;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::AbortHandle;
use tokio::time::Instant;
use tokio::time::error::Elapsed;
use tokio_rustls::TlsAcceptor;
use tokio_util::codec::{Encoder, FramedRead};
use uuid::Uuid;

/// OID de l'opération étendue Who Am I? (RFC 4532).
const OID_WHOAMI: &str = "1.3.6.1.4.1.4203.1.11.3";

/// Taille de page pour la pagination des utilisateurs/groupes côté Core.
const PAGE_SIZE: i64 = 500;

/// Entrées immuables de l'annuaire, pré-construites UNE FOIS au
/// démarrage (M7) : elles ne dépendent que de `base_dn`. Avant, chaque
/// recherche les RECONSTRUISAIT (allocations : parsing DN, chaînes,
/// vecteurs) alors que le filtre les rejetait presque toujours — un scan
/// `(uid=x)` sur le suffixe construisait 3 entrées pour les jeter.
/// Le matching se fait sur la référence, seul un match clone (le clone
/// part vers le fil, où `select` recopie de toute façon).
struct StaticEntries {
    root_dse: Arc<LdapEntry>,
    base: Arc<LdapEntry>,
    people: Arc<LdapEntry>,
    groups: Arc<LdapEntry>,
    subschema: Arc<LdapEntry>,
}

/// État partagé : le seam du Core + la configuration. Les DN de la config
/// (`base_dn`, `readonly_dn` : des `String` publiques) sont convertis en
/// [`Dn`] UNE FOIS au démarrage ; plus aucune chaîne DN ne circule ensuite.
pub struct App {
    directory: Arc<dyn Directory>,
    config: LdapConfig,
    /// `base_dn` parsée au démarrage (racine de tout DN construit).
    base: Dn,
    /// `readonly_dn` parsée au démarrage ; `None` si sa syntaxe est
    /// invalide — le compte readonly ne peut alors jamais être lié
    /// (même sémantique que l'ancienne comparaison par parsing).
    readonly: Option<Dn>,
    /// Root DSE, base, ou=people, ou=groups : immuables, servies par
    /// clone depuis la mémoire (M7).
    entries: StaticEntries,
    /// P0 : entrées précalculées et indexées, quand l'adapter du Core a un
    /// index RAM ; sinon la recherche parcourt le [`Directory`].
    index: Option<Arc<EntryIndex>>,
    /// A3/P1 : compteurs d'échecs par compte normalisé et par source
    /// (fenêtre glissante, verrouillage). Partagé par toutes les
    /// sessions ; protège le CPU (aucun argon2 pendant le verrou) et borne
    /// la devinette, distribuée ou non.
    lockout: BindLockout,
    /// P2 : plafonds de session, convertis une fois au démarrage.
    limits: Limits,
    /// P2 : connexions ouvertes sur CE listener (plafond
    /// `max_connections`). Seule la boucle d'acceptation incrémente.
    active: AtomicUsize,
    /// P2 : avis de déconnexion `busy` pré-encodé (RFC 4511 §4.4.1),
    /// envoyé aux connexions refusées au-delà du plafond.
    busy_notice: BytesMut,
}

/// Plafonds de session (P2), tirés de [`LdapConfig`] : `None` = désactivé
/// (valeur 0 dans la configuration).
struct Limits {
    max_connections: Option<usize>,
    idle: Option<Duration>,
    handshake: Option<Duration>,
    write: Option<Duration>,
    /// Toujours au moins 1 (0 bloquerait la session).
    max_inflight: usize,
    max_search: Option<Duration>,
}

impl Limits {
    fn from_config(config: &LdapConfig) -> Self {
        let secs = |n: u64| (n > 0).then(|| Duration::from_secs(n));
        Limits {
            max_connections: (config.max_connections > 0).then_some(config.max_connections),
            idle: secs(config.idle_timeout_secs),
            handshake: secs(config.tls_handshake_timeout_secs),
            write: secs(config.write_timeout_secs),
            max_inflight: config.max_inflight.max(1),
            max_search: secs(config.max_search_secs),
        }
    }
}

impl App {
    /// Valide et convertit les DN de la configuration. `base_dn` doit être
    /// un DN RFC 4514 lisible : refuser de démarrer vaut mieux que de
    /// servir un arbre depuis une racine absurde.
    fn new(directory: Arc<dyn Directory>, config: LdapConfig) -> std::io::Result<App> {
        let base = Dn::parse(&config.base_dn).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("base_dn illisible (RFC 4514) : {:?}", config.base_dn),
            )
        })?;
        let readonly = Dn::parse(&config.readonly_dn);
        if readonly.is_none() {
            tracing::warn!(
                readonly_dn = %config.readonly_dn,
                "readonly_dn illisible (RFC 4514) : le compte de service ne pourra jamais être lié"
            );
        }
        let entries = StaticEntries {
            root_dse: Arc::new(entry::root_dse(&base)),
            base: Arc::new(entry::base_entry(&base)),
            people: Arc::new(entry::ou_entry("people", &base)),
            groups: Arc::new(entry::ou_entry("groups", &base)),
            subschema: Arc::new(entry::subschema_entry(&base)),
        };
        let lockout = BindLockout::new(
            config.bind_lockout_max,
            config.bind_lockout_max_global,
            config.bind_lockout_window_secs,
            config.bind_lockout_seconds,
        );
        let limits = Limits::from_config(&config);
        let mut busy_notice = BytesMut::new();
        LdapCodec::new(None)
            .encode(
                DisconnectionNotice::r#gen(
                    LdapResultCode::Busy,
                    "trop de connexions : réessayer plus tard",
                ),
                &mut busy_notice,
            )
            .map_err(|e| std::io::Error::other(format!("avis busy non encodable : {e:?}")))?;
        Ok(App {
            directory,
            config,
            base,
            readonly,
            entries,
            index: None,
            lockout,
            limits,
            active: AtomicUsize::new(0),
            busy_notice,
        })
    }

    /// P0 : abonne l'index d'entrées à l'annuaire, avant d'accepter des
    /// connexions. Deux listeners sur la même base partagent le même.
    async fn attach_index(&mut self) {
        let index = Arc::new(EntryIndex::new(self.base.clone()));
        self.index = self.directory.observe(index).await.and_then(|observer| {
            (observer as Arc<dyn Any + Send + Sync>)
                .downcast::<EntryIndex>()
                .ok()
        });
    }

    /// Le hook métriques, s'il est branché.
    fn metrics(&self) -> Option<&LdapMetrics> {
        self.config.metrics.as_deref()
    }

    /// Limite de temps effective d'une recherche (P2) : la plus petite de
    /// celle du client (`timeLimit` > 0, RFC 4511 §4.5.1.5) et de
    /// `max_search_secs` ; `None` si aucune ne s'applique.
    fn search_time_limit(&self, client_secs: i32) -> Option<Duration> {
        let client = u64::try_from(client_secs)
            .ok()
            .filter(|s| *s > 0)
            .map(Duration::from_secs);
        match (client, self.limits.max_search) {
            (Some(c), Some(s)) => Some(c.min(s)),
            (c, s) => c.or(s),
        }
    }

    /// Le DN de requête (déjà parsé) est-il exactement le compte readonly ?
    fn readonly_match(&self, dn: &Option<Dn>) -> bool {
        matches!((dn, self.readonly.as_ref()), (Some(d), Some(ro)) if d == ro)
    }

    /// Classe un DN de requête brut contre la base parsée : base vide =
    /// root DSE, DN illisible = `Unknown`.
    fn classify_request(&self, raw: &str) -> Target {
        if raw.trim().is_empty() {
            return Target::RootDse;
        }
        Dn::parse(raw)
            .map(|dn| dn.classify(&self.base))
            .unwrap_or(Target::Unknown)
    }
}

/// Lance le serveur : bind sur `config.bind`, boucle d'acceptation en
/// tâche fondue, renvoie l'adresse réellement liée (port éphémère inclus).
/// Le binaire principal appelle cette fonction une fois par démarrage.
/// Le serveur reste PLAIN même si `config.tls` est défini : le LDAPS se
/// lance séparément par [`serve_tls`].
pub async fn serve(
    directory: Arc<dyn Directory>,
    config: LdapConfig,
) -> std::io::Result<std::net::SocketAddr> {
    // A4 : délégation à serve_with_shutdown — un seul chemin de code.
    // L'handle est VOLONTAIREMENT oublié (le sender vit tant que le
    // processus vit) : comportement historique inchangé, serveur jamais
    // arrêté de l'extérieur. Fuite minime et assumée (une par démarrage).
    let server = serve_with_shutdown(directory, config).await?;
    let addr = server.addr();
    std::mem::forget(server);
    Ok(addr)
}

/// Lance le serveur en LDAPS (M6, décision D5 : TLS natif dès la
/// connexion, pas de StartTLS — hors périmètre SPEC.md). Charge le couple
/// certificat + clé PEM de `config.tls` (rustls) et refuse de démarrer
/// sans : un serveur « TLS sans certificat » est une erreur de
/// configuration, pas un repli silencieux en PLAIN.
///
/// Le port LDAPS standard est 636, mais le lier nécessite des privilèges
/// (root ou la capability `CAP_NET_BIND_SERVICE`) : en dev, on écoute par
/// exemple sur 1636 (non privilégié).
pub async fn serve_tls(
    directory: Arc<dyn Directory>,
    config: LdapConfig,
) -> std::io::Result<std::net::SocketAddr> {
    // A4 : voir serve() — même délégation, handle volontairement oublié.
    let server = serve_tls_with_shutdown(directory, config).await?;
    let addr = server.addr();
    std::mem::forget(server);
    Ok(addr)
}

// ===========================================================================
// ZONE A4 (exploitation prod) : arrêt gracieux des listeners.
//
// Zone délibérément séparée : elle n'ouvre AUCUNE fonction de handling
// des requêtes (do_bind, do_search, do_compare, handle_client...). Elle
// réutilise `accept_loop`/`accept_loop_tls` telles quelles — leur seul
// changement (A4) est le paramètre d'arrêt, sans lequel un listener
// tokio ne peut pas être refermé de l'extérieur (il appartient à sa
// boucle). Le binaire principal tient le [`LdapServer`] et appelle
// [`LdapServer::shutdown`] sur SIGTERM.
// ===========================================================================

/// Handle d'arrêt d'une vue LDAP (PLAIN ou LDAPS). Objet profond : une
/// seule méthode, l'arrêt propre du listener.
pub struct LdapServer {
    addr: std::net::SocketAddr,
    shutdown: tokio::sync::watch::Sender<bool>,
    done: tokio::task::JoinHandle<()>,
}

impl LdapServer {
    /// Adresse réellement liée (port éphémère inclus).
    pub fn addr(&self) -> std::net::SocketAddr {
        self.addr
    }

    /// Arrêt propre : ferme le listener (aucune nouvelle connexion
    /// acceptée, le port est relâché) et attend la fin de la boucle
    /// d'acceptation. Les sessions déjà établies ne sont pas traquées
    /// une à une : le processus rend la main juste après (contrat A4 —
    /// le drain complet n'est exigé que côté SCIM).
    pub async fn shutdown(self) {
        let _ = self.shutdown.send(true);
        let _ = self.done.await;
    }
}

/// Comme [`serve`], mais renvoie un handle d'arrêt : le binaire
/// principal appelle `shutdown()` sur SIGTERM pour refermer le port.
pub async fn serve_with_shutdown(
    directory: Arc<dyn Directory>,
    config: LdapConfig,
) -> std::io::Result<LdapServer> {
    let listener = TcpListener::bind(config.bind).await?;
    let addr = listener.local_addr()?;
    tracing::info!(%addr, base_dn = %config.base_dn, "vue LDAP en écoute");
    let (shutdown, rx) = tokio::sync::watch::channel(false);
    let mut app = App::new(directory, config)?;
    app.attach_index().await;
    let app = Arc::new(app);
    let done = tokio::spawn(accept_loop(listener, app, rx));
    Ok(LdapServer {
        addr,
        shutdown,
        done,
    })
}

/// Comme [`serve_tls`], avec handle d'arrêt (voir [`serve_with_shutdown`]).
pub async fn serve_tls_with_shutdown(
    directory: Arc<dyn Directory>,
    config: LdapConfig,
) -> std::io::Result<LdapServer> {
    let acceptor = tls_acceptor(config.tls.as_ref().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "serve_tls_with_shutdown exige LdapConfig::tls (cert_path + key_path, PEM)",
        )
    })?)?;
    let listener = TcpListener::bind(config.bind).await?;
    let addr = listener.local_addr()?;
    tracing::info!(%addr, base_dn = %config.base_dn, "vue LDAP en écoute (LDAPS)");
    let (shutdown, rx) = tokio::sync::watch::channel(false);
    let mut app = App::new(directory, config)?;
    app.attach_index().await;
    let app = Arc::new(app);
    let done = tokio::spawn(accept_loop_tls(listener, app, acceptor, rx));
    Ok(LdapServer {
        addr,
        shutdown,
        done,
    })
}

/// Acceptor rustls depuis un couple cert+clé PEM : TLS serveur, sans
/// authentification mutuelle (les clients LDAP s'authentifient par bind).
fn tls_acceptor(tls: &TlsConfig) -> std::io::Result<TlsAcceptor> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let certs: Vec<CertificateDer> = CertificateDer::pem_file_iter(&tls.cert_path)
        .map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("certificat PEM illisible ({}): {e}", tls.cert_path),
            )
        })?
        .collect::<Result<_, _>>()
        .map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("certificat PEM illisible ({}): {e}", tls.cert_path),
            )
        })?;
    if certs.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("aucun certificat dans {}", tls.cert_path),
        ));
    }
    let key = PrivateKeyDer::from_pem_file(&tls.key_path).map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("clé privée PEM illisible ({}): {e}", tls.key_path),
        )
    })?;
    // Provider crypto fixé explicitement (ring) : le graphe embarque aussi
    // aws-lc-rs et rustls refuse de choisir seul quand plusieurs sont
    // disponibles.
    #[allow(deprecated)] // ring sans post-quantum : suffisant pour un LDAPS
    let server_config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("versions TLS non négociables: {e}"),
        )
    })?
    .with_no_client_auth()
    .with_single_cert(certs, key)
    .map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("certificat/clé incompatibles: {e}"),
        )
    })?;
    Ok(TlsAcceptor::from(Arc::new(server_config)))
}

/// Compte une connexion acceptée si le hook métriques est branché (M6).
fn record_connection(app: &App) {
    if let Some(m) = &app.config.metrics {
        m.record_connection();
    }
}

/// A4 (exploitation) : attend l'ordre d'arrêt — le canal passe à `true`,
/// ou son émetteur disparaît (processus qui se replie). N'appartient pas
/// au handling des requêtes : c'est la seule clef de la boucle
/// d'acceptation ci-dessous pour rendre le listener arrêtable.
async fn shutdown_requested(mut shutdown: tokio::sync::watch::Receiver<bool>) -> bool {
    loop {
        if *shutdown.borrow_and_update() {
            return true;
        }
        if shutdown.changed().await.is_err() {
            return true;
        }
    }
}

/// Place réservée dans le plafond de connexions d'un listener (P2),
/// rendue à la fin de la session — handshake TLS raté compris. Tient
/// aussi la jauge `ldap_connections_active`.
struct ConnectionSlot {
    app: Arc<App>,
}

impl ConnectionSlot {
    /// Réserve une place, ou `None` si le plafond est atteint. Seule la
    /// boucle d'acceptation du listener appelle cette fonction : le test
    /// puis l'incrément ne font pas de course entre eux (les autres
    /// tâches ne font que décrémenter).
    fn acquire(app: &Arc<App>) -> Option<Self> {
        if let Some(max) = app.limits.max_connections
            && app.active.load(Ordering::Relaxed) >= max
        {
            return None;
        }
        app.active.fetch_add(1, Ordering::Relaxed);
        if let Some(m) = app.metrics() {
            m.connection_opened();
        }
        Some(ConnectionSlot {
            app: Arc::clone(app),
        })
    }
}

impl Drop for ConnectionSlot {
    fn drop(&mut self) {
        self.app.active.fetch_sub(1, Ordering::Relaxed);
        if let Some(m) = self.app.metrics() {
            m.connection_closed();
        }
    }
}

/// Connexion refusée au-delà du plafond (P2), PLAIN : avis de
/// déconnexion `busy` (RFC 4511 §4.4.1) puis fermeture. Quelques
/// dizaines d'octets dans un socket neuf : `try_write` n'attend pas, la
/// boucle d'acceptation n'est jamais retenue (best effort : un client
/// qui a déjà envoyé sa requête peut recevoir un RST avant l'avis).
fn refuse_busy(app: &App, socket: TcpStream, peer: std::net::SocketAddr) {
    let _ = socket.try_write(&app.busy_notice);
    if let Some(m) = app.metrics() {
        m.record_refused();
    }
    tracing::debug!(%peer, "connexion LDAP refusée : plafond de connexions atteint");
}

async fn accept_loop(
    listener: TcpListener,
    app: Arc<App>,
    shutdown: tokio::sync::watch::Receiver<bool>,
) {
    loop {
        // A4 : l'acceptation cède dès qu'un arrêt est demandé ; le
        // listener est alors droppé => port refermé, aucune nouvelle
        // connexion acceptée. Le handling des requêtes n'est pas touché.
        let accepted = tokio::select! {
            res = listener.accept() => Some(res),
            _ = shutdown_requested(shutdown.clone()) => None,
        };
        match accepted {
            Some(Ok((socket, peer))) => {
                let Some(slot) = ConnectionSlot::acquire(&app) else {
                    refuse_busy(&app, socket, peer);
                    continue;
                };
                // Pas de tampon Nagle sur les petites réponses LDAP
                // (comme OpenDJ) : chaque réponse part dès qu'elle est
                // prête, sans attendre l'ACK du segment précédent.
                // Best effort : une erreur ici n'empêche pas de servir.
                let _ = socket.set_nodelay(true);
                record_connection(&app);
                tokio::spawn(handle_client(socket, Arc::clone(&app), peer.ip(), slot));
            }
            Some(Err(err)) => {
                tracing::warn!(error = %err, "accept() LDAP");
            }
            None => {
                tracing::info!("listener LDAP fermé : arrêt propre demandé");
                break;
            }
        }
    }
}

async fn accept_loop_tls(
    listener: TcpListener,
    app: Arc<App>,
    acceptor: TlsAcceptor,
    shutdown: tokio::sync::watch::Receiver<bool>,
) {
    loop {
        // A4 : voir accept_loop.
        let accepted = tokio::select! {
            res = listener.accept() => Some(res),
            _ = shutdown_requested(shutdown.clone()) => None,
        };
        match accepted {
            Some(Ok((socket, peer))) => {
                let Some(slot) = ConnectionSlot::acquire(&app) else {
                    // LDAPS : un avis en clair n'a pas de sens sur un
                    // port TLS (le client attend un handshake) et faire
                    // le handshake d'une connexion refusée coûterait le
                    // CPU que le plafond protège : fermeture directe.
                    drop(socket);
                    if let Some(m) = app.metrics() {
                        m.record_refused();
                    }
                    tracing::debug!(%peer, "connexion LDAPS refusée : plafond de connexions atteint");
                    continue;
                };
                // Voir accept_loop : TCP_NODELAY dès le socket TCP,
                // avant le handshake TLS.
                let _ = socket.set_nodelay(true);
                record_connection(&app);
                let app = Arc::clone(&app);
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    // P2 : handshake borné — un client qui ouvre le port
                    // et se tait ne retient ni tâche ni place au-delà.
                    let handshake = acceptor.accept(socket);
                    let tls = match app.limits.handshake {
                        Some(limit) => match tokio::time::timeout(limit, handshake).await {
                            Ok(res) => res,
                            Err(_) => {
                                tracing::warn!(%peer, ?limit, "handshake TLS LDAP : délai dépassé");
                                return;
                            }
                        },
                        None => handshake.await,
                    };
                    match tls {
                        Ok(tls_stream) => handle_client(tls_stream, app, peer.ip(), slot).await,
                        // Handshake avorté : le client (PLAIN ?) n'a pas
                        // parlé TLS ; la session est abandonnée.
                        Err(err) => {
                            tracing::warn!(%peer, error = %err, "handshake TLS LDAP");
                        }
                    }
                });
            }
            Some(Err(err)) => {
                tracing::warn!(error = %err, "accept() LDAPS");
            }
            None => {
                tracing::info!("listener LDAPS fermé : arrêt propre demandé");
                break;
            }
        }
    }
}

/// Une session cliente : le contexte d'exécution d'une opération.
/// `bound_dn` : `None` tant qu'aucun bind n'a réussi (toute
/// recherche/compare avant bind => `unwillingToPerform`). La boucle de
/// connexion tient la session de référence (le bind la modifie) ; chaque
/// opération concurrente reçoit un INSTANTANÉ (R3 : une opération garde
/// l'identité liée à son démarrage).
struct Session {
    app: Arc<App>,
    bound_dn: Option<Arc<Dn>>,
    /// Adresse du client (clé de source du verrouillage du bind).
    peer: IpAddr,
}

/// Erreur de recherche : code + message, prêts pour le SearchResultDone.
type SearchError = (LdapResultCode, &'static str);

/// Le détail d'une erreur interne du Core ne sort jamais du serveur.
/// Parcours d'une recherche, dans l'ordre de service (voir `segments`).
#[derive(Default)]
struct Segments {
    statics: Vec<Arc<LdapEntry>>,
    users: bool,
    groups: bool,
}

fn internal(_: DirectoryError) -> SearchError {
    (LdapResultCode::Other, "erreur interne")
}

/// Fin d'une opération concurrente, remise à l'écrivain de la session.
struct Done {
    /// Numéro de l'opération dans la connexion (unique, contrairement au
    /// msgid qu'un client peut réutiliser après un abandon).
    seq: u64,
    /// Le lot de réponses encodé ; `None` si l'encodage BER a échoué ou
    /// si l'opération a paniqué (la session est alors refermée).
    batch: Option<BytesMut>,
}

/// Remet le lot à l'écrivain à la destruction de la tâche, panic compris :
/// sans cela une opération paniquée resterait « en vol » à jamais, et le
/// bind suivant de la connexion attendrait sans fin.
struct Reply {
    seq: u64,
    batch: Option<BytesMut>,
    tx: mpsc::UnboundedSender<Done>,
}

impl Drop for Reply {
    fn drop(&mut self) {
        // Opération abandonnée ou session finie : le lot est ignoré.
        let _ = self.tx.send(Done {
            seq: self.seq,
            batch: self.batch.take(),
        });
    }
}

/// Opérations concurrentes en vol d'une connexion : (séquence, msgid,
/// poignée d'annulation). Au plus `max_inflight` entrées, une ou deux en
/// pratique : un `Vec` parcouru linéairement bat une table de hachage.
/// Tient la jauge `ldap_operations_in_flight` ; à la fin de la session
/// (unbind, déconnexion, erreur), tout ce qui reste est annulé.
struct InFlight<'a> {
    ops: Vec<(u64, i32, AbortHandle)>,
    metrics: Option<&'a LdapMetrics>,
}

impl<'a> InFlight<'a> {
    fn new(metrics: Option<&'a LdapMetrics>) -> Self {
        InFlight {
            ops: Vec::new(),
            metrics,
        }
    }

    fn len(&self) -> usize {
        self.ops.len()
    }

    fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }

    fn push(&mut self, seq: u64, msgid: i32, abort: AbortHandle) {
        self.ops.push((seq, msgid, abort));
        if let Some(m) = self.metrics {
            m.ops_started(1);
        }
    }

    fn remove_at(&mut self, i: usize) -> AbortHandle {
        if let Some(m) = self.metrics {
            m.ops_ended(1);
        }
        self.ops.swap_remove(i).2
    }

    /// L'opération `seq` a rendu son lot : `false` si elle avait été
    /// abandonnée entre-temps (le lot est alors jeté).
    fn finish(&mut self, seq: u64) -> bool {
        match self.ops.iter().position(|(s, _, _)| *s == seq) {
            Some(i) => {
                self.remove_at(i);
                true
            }
            None => false,
        }
    }

    /// `Abandon(msgid)` (RFC 4511 §4.11) : annule l'opération visée, si
    /// elle est encore en vol. Aucune réponse n'est due.
    fn abandon(&mut self, msgid: i32) {
        if let Some(i) = self.ops.iter().position(|(_, m, _)| *m == msgid) {
            self.remove_at(i).abort();
        }
    }
}

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        if let Some(m) = self.metrics {
            m.ops_ended(self.ops.len() as i64);
        }
        for (_, _, abort) in self.ops.drain(..) {
            abort.abort();
        }
    }
}

/// Jauge d'une opération exécutée par la boucle elle-même (le bind),
/// rendue même si la session tombe pendant son exécution.
struct InFlightGuard<'a>(Option<&'a LdapMetrics>);

impl<'a> InFlightGuard<'a> {
    fn new(metrics: Option<&'a LdapMetrics>) -> Self {
        if let Some(m) = metrics {
            m.ops_started(1);
        }
        InFlightGuard(metrics)
    }
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        if let Some(m) = self.0 {
            m.ops_ended(1);
        }
    }
}

/// Le type d'opération mesuré par l'histogramme de latence, s'il y a lieu.
fn op_kind(op: &LdapOp) -> Option<OpKind> {
    match op {
        LdapOp::SearchRequest(_) => Some(OpKind::Search),
        LdapOp::CompareRequest(_) => Some(OpKind::Compare),
        LdapOp::ExtendedRequest(_) => Some(OpKind::Extended),
        _ => None,
    }
}

/// `tokio::time::timeout` qui n'arme le minuteur que si `fut` doit
/// attendre : sur le chemin chaud (recherche en RAM, écriture dans un
/// socket libre), créer un `Sleep` à chaque fois se voit au banc (~3 %).
async fn timeout_if_pending<F: Future>(limit: Duration, fut: F) -> Result<F::Output, Elapsed> {
    let mut fut = std::pin::pin!(fut);
    if let Poll::Ready(out) = futures::poll!(fut.as_mut()) {
        return Ok(out);
    }
    tokio::time::timeout(limit, fut).await
}

/// Écrit un lot (déjà encodé) puis le pousse (`flush` : TLS), dans la
/// limite de temps d'écriture (P2) : un client qui ne lit plus ses
/// réponses ne retient ni la session ni sa mémoire. `false` = session à
/// refermer.
async fn write_batch<W>(io: &mut W, buf: &[u8], limit: Option<Duration>) -> bool
where
    W: AsyncWrite + Unpin,
{
    let write = async {
        io.write_all(buf).await?;
        io.flush().await
    };
    match limit {
        Some(limit) => matches!(timeout_if_pending(limit, write).await, Ok(Ok(()))),
        None => write.await.is_ok(),
    }
}

/// Une session cliente, PLAIN (TcpStream) ou LDAPS (TlsStream) : seule
/// l'IO change, le protocole LDAP est le même.
///
/// Cette boucle est l'UNIQUE lecteur et l'UNIQUE écrivain de la
/// connexion. Elle lit les requêtes, démarre chaque opération hors bind
/// sur place et la confie à sa propre tâche si elle doit attendre (R3 :
/// en parallèle, avec l'identité liée à son démarrage), puis écrit les
/// lots de réponses à mesure qu'ils arrivent.
/// Le bind est exécuté ici même, une fois les opérations en vol
/// terminées, et la lecture reste suspendue jusqu'à sa réponse (RFC 4511
/// §4.2.1). Pas de `split` : lecture et écriture sont faites par la même
/// tâche, chacune à son tour.
async fn handle_client<T>(socket: T, app: Arc<App>, peer: IpAddr, _slot: ConnectionSlot)
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    // LdapCodec : BER décodé/encodé par ldap3_proto, taille de message
    // plafonnée nativement à 32 Kio (DEFAULT_MAX_BER_SIZE) ; au-delà, le
    // flux produit une erreur et la session est refermée avec un avis de
    // déconnexion (voir le match Err ci-dessous).
    let mut requests = FramedRead::new(socket, LdapCodec::new(None));
    let limits = &app.limits;
    let mut session = Session {
        app: Arc::clone(&app),
        bound_dn: None,
        peer,
    };
    // Canal des opérations terminées. Non borné, mais chaque opération y
    // dépose exactement un lot et la lecture s'arrête à `max_inflight`
    // opérations en vol : au plus `max_inflight` lots en attente.
    let (done_tx, mut done_rx) = mpsc::unbounded_channel::<Done>();
    let mut inflight = InFlight::new(app.metrics());
    let mut pending_bind: Option<(i32, LdapBindRequest)> = None;
    let mut next_seq: u64 = 0;
    let mut eof = false;
    // Inactivité (P2) : horloge paresseuse. Chaque requête reçue et
    // chaque retour au repos datent `last_activity` (une lecture
    // d'horloge) ; le minuteur n'est réarmé que lorsqu'il sonne.
    let mut last_activity = Instant::now();
    let idle_timer = tokio::time::sleep_until(last_activity + limits.idle.unwrap_or_default());
    tokio::pin!(idle_timer);

    loop {
        // Barrière du bind (RFC 4511 §4.2.1) : il ne s'exécute qu'une
        // fois TOUTES les opérations en vol terminées et leurs réponses
        // écrites ; la lecture est suspendue depuis sa réception, donc
        // rien ne démarre avant sa réponse.
        if inflight.is_empty() {
            if let Some((msgid, req)) = pending_bind.take() {
                let started = Instant::now();
                let resp = {
                    let _gauge = InFlightGuard::new(app.metrics());
                    session.do_bind(msgid, req).await
                };
                if let Some(m) = app.metrics() {
                    m.observe(OpKind::Bind, started.elapsed());
                }
                let mut buf = BytesMut::new();
                if LdapCodec::new(None).encode(resp, &mut buf).is_err()
                    || !write_batch(requests.get_mut(), &buf, limits.write).await
                {
                    return;
                }
                last_activity = Instant::now();
                continue;
            }
            if eof {
                return; // client parti, plus rien en vol
            }
        }
        let can_read = !eof && pending_bind.is_none() && inflight.len() < limits.max_inflight;
        tokio::select! {
            // Priorité aux réponses prêtes : elles libèrent des places.
            biased;
            Some(done) = done_rx.recv() => {
                // UNE SEULE écriture TCP par lot de réponses (M7) : chaque
                // opération encode tout son lot dans un buffer unique, et
                // les lots déjà prêts sont regroupés dans la même
                // écriture. Avec une écriture PAR message, chaque
                // SearchResultEntry partait dans son propre segment TCP et
                // Nagle retenait le suivant en attendant l'ACK —
                // delayed-ACK du client : ~40 ms PAR réponse
                // multi-segments, mesuré (un client LDAP strict voyait le
                // searchResDone arriver à +42 ms pour une réponse qui
                // aurait dû prendre 2 ms). Une seule écriture = un seul
                // segment = plus rien à retenir.
                let mut out: Option<BytesMut> = None;
                let mut next = Some(done);
                while let Some(Done { seq, batch }) = next {
                    // Opération abandonnée entre-temps : son lot est jeté.
                    if inflight.finish(seq) {
                        let Some(batch) = batch else {
                            return; // encodage impossible ou panic
                        };
                        match &mut out {
                            Some(out) => out.extend_from_slice(&batch),
                            None => out = Some(batch),
                        }
                    }
                    next = done_rx.try_recv().ok();
                }
                if let Some(out) = out
                    && !out.is_empty() && !write_batch(requests.get_mut(), &out, limits.write).await {
                        return;
                    }
                if inflight.is_empty() {
                    last_activity = Instant::now();
                }
            }
            msg = requests.next(), if can_read => {
                let msg = match msg {
                    Some(Ok(msg)) => msg,
                    Some(Err(_)) => {
                        // Message illisible (BER invalide, filtre
                        // inanalysable, message trop grand) : protocolError
                        // + avis de déconnexion (RFC 4511 §4.4.1), puis
                        // fermeture (les opérations en vol sont annulées).
                        let mut buf = BytesMut::new();
                        let notice = DisconnectionNotice::r#gen(
                            LdapResultCode::ProtocolError,
                            "message LDAP mal formé ou trop grand",
                        );
                        if LdapCodec::new(None).encode(notice, &mut buf).is_ok() {
                            write_batch(requests.get_mut(), &buf, limits.write).await;
                        }
                        return;
                    }
                    None => {
                        // Le client a fermé son côté : on termine ce qui
                        // est en vol, puis on ferme.
                        eof = true;
                        continue;
                    }
                };
                if limits.idle.is_some() {
                    last_activity = Instant::now();
                }
                let LdapMsg { msgid, op, ctrl } = msg;
                match op {
                    LdapOp::BindRequest(req) => pending_bind = Some((msgid, req)),
                    // UNBIND : fin de session (RFC 4511 §4.3) ; les
                    // opérations en vol sont abandonnées (drop d'InFlight).
                    LdapOp::UnbindRequest => return,
                    // Abandon : aucune réponse (RFC 4511 §4.11).
                    LdapOp::AbandonRequest(target) => inflight.abandon(target),
                    op => {
                        let kind = op_kind(&op);
                        let msg = LdapMsg { msgid, op, ctrl };
                        let mut op_session = Session {
                            app: Arc::clone(&app),
                            bound_dn: session.bound_dn.clone(),
                            peer,
                        };
                        let started = Instant::now();
                        // L'opération rend son lot encodé : l'encodage suit
                        // l'opération, l'écrivain ne fait qu'écrire.
                        let mut work = Box::pin(async move {
                            let replies = op_session.handle(msg).await;
                            let mut codec = LdapCodec::new(None);
                            let mut buf = BytesMut::new();
                            let encoded = replies
                                .into_iter()
                                .all(|reply| codec.encode(reply, &mut buf).is_ok());
                            if let (Some(kind), Some(m)) = (kind, op_session.app.metrics()) {
                                m.observe(kind, started.elapsed());
                            }
                            encoded.then_some(buf)
                        });
                        // Chemin rapide : un premier sondage sur place. Une
                        // recherche servie par la RAM aboutit sans attendre,
                        // donc sans tâche ni canal (sinon −7 à −13 % de débit,
                        // mesuré). Seule une opération qui doit attendre part
                        // dans sa tâche (le budget coopératif de tokio y envoie
                        // aussi les longs parcours).
                        match futures::poll!(work.as_mut()) {
                            Poll::Ready(batch) => {
                                let Some(batch) = batch else {
                                    return; // encodage impossible
                                };
                                if !batch.is_empty()
                                    && !write_batch(requests.get_mut(), &batch, limits.write).await
                                {
                                    return;
                                }
                            }
                            Poll::Pending => {
                                let seq = next_seq;
                                next_seq += 1;
                                let tx = done_tx.clone();
                                let task = tokio::spawn(async move {
                                    let mut reply = Reply {
                                        seq,
                                        batch: None,
                                        tx,
                                    };
                                    reply.batch = work.await;
                                });
                                inflight.push(seq, msgid, task.abort_handle());
                            }
                        }
                    }
                }
            }
            () = &mut idle_timer, if limits.idle.is_some() => {
                let idle = limits.idle.unwrap_or_default();
                let deadline = last_activity + idle;
                if inflight.is_empty() && pending_bind.is_none() && Instant::now() >= deadline {
                    tracing::debug!(%peer, ?idle, "session LDAP fermée : inactivité");
                    return;
                }
                // Activité depuis l'armement, ou opération en vol : on
                // réarme (au plus tôt dans un délai complet si une
                // opération est en vol — sa fin datera l'activité).
                let next = if inflight.is_empty() {
                    deadline
                } else {
                    Instant::now() + idle
                };
                idle_timer.as_mut().reset(next);
            }
        }
    }
}

// ------------------------------------------------------------- primitives

// ------------------------------------------------------- paged (RFC 2696)

/// Magic des cookies de pagination : « LP » suivi de l'index de reprise
/// (u64 big-endian). OPAQUE pour le client : toute autre séquence
/// d'octets est refusée, jamais interprétée en silence (pas de page
/// faussée sur un cookie forgé).
const PAGED_COOKIE_MAGIC: [u8; 2] = *b"LP";

fn encode_paged_cookie(offset: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(PAGED_COOKIE_MAGIC.len() + 8);
    out.extend_from_slice(&PAGED_COOKIE_MAGIC);
    out.extend_from_slice(&(offset as u64).to_be_bytes());
    out
}

/// Décode un cookie de pagination : vide = début (offset 0, RFC 2696),
/// `None` = illisible (refus).
fn decode_paged_cookie(cookie: &[u8]) -> Option<usize> {
    if cookie.is_empty() {
        return Some(0);
    }
    if cookie.len() != PAGED_COOKIE_MAGIC.len() + 8 {
        return None;
    }
    let (magic, offset) = cookie.split_at(PAGED_COOKIE_MAGIC.len());
    (magic == PAGED_COOKIE_MAGIC)
        .then(|| u64::from_be_bytes(offset.try_into().expect("8 octets")) as usize)
}

/// Magic des cookies à curseur : « LK », puis l'étape, puis la position.
/// Avec l'index d'entrées, la page suivante reprend juste après la
/// dernière entrée servie : le coût d'une page ne dépend plus de son rang.
///
/// ```text
/// LK 00 <n: u64 BE>                  n entrées statiques déjà servies
/// LK 01|02 00                        début des utilisateurs | des groupes
/// LK 01|02 01 <id: 16 octets> <clé>  après (clé, id) : nom du RDN, entryUUID
/// ```
const CURSOR_COOKIE_MAGIC: [u8; 2] = *b"LK";

/// Où reprendre un parcours paginé. Un parcours sert dans l'ordre les
/// entrées statiques (base, OU), les utilisateurs, puis les groupes.
enum Resume {
    /// Cookie « LP » : rang dans la liste complète, recollectée depuis le
    /// début. Seul format des annuaires sans index d'entrées.
    Offset(usize),
    /// Entrées statiques : nombre déjà servies.
    Statics(usize),
    /// Utilisateurs situés après le curseur (`None` : depuis le début).
    Users(Option<Cursor>),
    /// Groupes situés après le curseur (`None` : depuis le début).
    Groups(Option<Cursor>),
}

impl Resume {
    fn encode(&self) -> Vec<u8> {
        let (stage, after) = match self {
            Resume::Offset(offset) => return encode_paged_cookie(*offset),
            Resume::Statics(served) => {
                let mut out = CURSOR_COOKIE_MAGIC.to_vec();
                out.push(0);
                out.extend_from_slice(&(*served as u64).to_be_bytes());
                return out;
            }
            Resume::Users(after) => (1, after),
            Resume::Groups(after) => (2, after),
        };
        let mut out = CURSOR_COOKIE_MAGIC.to_vec();
        out.push(stage);
        match after {
            None => out.push(0),
            Some((key, id)) => {
                out.push(1);
                out.extend_from_slice(id.as_bytes());
                out.extend_from_slice(key.as_bytes());
            }
        }
        out
    }

    /// Cookie vide = début ; `None` : illisible (refus, jamais interprété).
    /// Le début vaut `Offset(0)` ; l'appelant choisit son format.
    fn decode(cookie: &[u8]) -> Option<Resume> {
        let Some(body) = cookie.strip_prefix(&CURSOR_COOKIE_MAGIC) else {
            return decode_paged_cookie(cookie).map(Resume::Offset);
        };
        let (&stage, rest) = body.split_first()?;
        if stage == 0 {
            let served: [u8; 8] = rest.try_into().ok()?;
            return Some(Resume::Statics(u64::from_be_bytes(served) as usize));
        }
        let after = match rest.split_first()? {
            (0, []) => None,
            (1, tail) if tail.len() >= 16 => {
                let (id, key) = tail.split_at(16);
                Some((
                    String::from_utf8(key.to_vec()).ok()?,
                    Uuid::from_slice(id).ok()?,
                ))
            }
            _ => return None,
        };
        match stage {
            1 => Some(Resume::Users(after)),
            2 => Some(Resume::Groups(after)),
            _ => None,
        }
    }
}

fn result(code: LdapResultCode, message: &str) -> LdapResult {
    LdapResult {
        code,
        matcheddn: String::new(),
        message: message.to_string(),
        referral: Vec::new(),
    }
}

fn bind_response(msgid: i32, code: LdapResultCode, message: &str) -> LdapMsg {
    LdapMsg {
        msgid,
        op: LdapOp::BindResponse(LdapBindResponse {
            res: result(code, message),
            saslcreds: None,
        }),
        ctrl: Vec::new(),
    }
}

impl Session {
    /// Traite une opération concurrente (R3) et renvoie son lot de
    /// réponses. Bind, unbind et abandon n'arrivent jamais ici : ils
    /// agissent sur la session elle-même (barrière, fin, annulation) et
    /// sont traités par la boucle de connexion (`handle_client`).
    async fn handle(&mut self, msg: LdapMsg) -> Vec<LdapMsg> {
        let LdapMsg { msgid, op, ctrl } = msg;
        match op {
            LdapOp::SearchRequest(req) => {
                // P2 : limite de temps = min(timeLimit du client,
                // LDAP_MAX_SEARCH_SECS). La recherche coupée est
                // abandonnée (future droppée) : `timeLimitExceeded`.
                match self.app.search_time_limit(req.timelimit) {
                    None => self.do_search(msgid, req, ctrl).await,
                    Some(limit) => {
                        let res = timeout_if_pending(limit, self.do_search(msgid, req, ctrl)).await;
                        res.unwrap_or_else(|_| {
                            vec![self.search_done(
                                msgid,
                                LdapResultCode::TimeLimitExceeded,
                                "limite de temps de recherche atteinte",
                            )]
                        })
                    }
                }
            }
            LdapOp::CompareRequest(req) => vec![self.do_compare(msgid, req).await],
            // Vue en lecture seule : TOUTE écriture est refusée
            // (unwillingToPerform), bind ou pas.
            LdapOp::AddRequest(_) => vec![self.refuse(
                msgid,
                LdapOp::AddResponse,
                "ajout refusé : annuaire en lecture seule",
            )],
            LdapOp::ModifyRequest(_) => vec![self.refuse(
                msgid,
                LdapOp::ModifyResponse,
                "modification refusée : annuaire en lecture seule",
            )],
            LdapOp::DelRequest(_) => vec![self.refuse(
                msgid,
                LdapOp::DelResponse,
                "suppression refusée : annuaire en lecture seule",
            )],
            LdapOp::ModifyDNRequest(_) => vec![self.refuse(
                msgid,
                LdapOp::ModifyDNResponse,
                "modrdn refusé : annuaire en lecture seule",
            )],
            LdapOp::ExtendedRequest(req) => vec![self.do_extended(msgid, req).await],
            // Bind, unbind, abandon : boucle de connexion (voir plus
            // haut). Messages hors protocole client : ignorés.
            _ => vec![],
        }
    }

    /// Réponse d'écriture refusée, avec le bon op de réponse.
    fn refuse(
        &self,
        msgid: i32,
        make: impl FnOnce(LdapResult) -> LdapOp,
        message: &str,
    ) -> LdapMsg {
        LdapMsg {
            msgid,
            op: make(result(LdapResultCode::UnwillingToPerform, message)),
            ctrl: Vec::new(),
        }
    }

    // ------------------------------------------------------------- BIND

    /// Point d'entrée du bind (M6) : la réponse vient de `do_bind_inner`,
    /// puis les effets de bord additifs sont appliqués — compteur de
    /// métriques pour tout bind simple (réussi OU échoué), entrée d'audit
    /// Core pour le compte de service readonly (qui n'est pas un
    /// utilisateur de l'annuaire et ne passe pas par `verify_bind`).
    ///
    /// Exécuté par la boucle de connexion, seul (R3, RFC 4511 §4.2.1) :
    /// aucune autre opération de la session n'est en vol.
    async fn do_bind(&mut self, msgid: i32, req: LdapBindRequest) -> LdapMsg {
        let is_simple = matches!(req.cred, LdapBindCred::Simple(_));
        let raw_dn = req.dn.clone();
        // Le DN du bind est parsé ici, une seule fois (RFC 4514) : la
        // comparaison readonly comme la classification utilisateur
        // travaillent ensuite sur le [`Dn`].
        let dn = Dn::parse(&raw_dn);
        let is_readonly = self.app.readonly_match(&dn);
        // P1 : clé de verrouillage = le compte normalisé (caseIgnoreMatch
        // sur les noms ET les valeurs) — `uid=Alice` et `uid=alice` sont
        // le même compte pour le bind (lower(userName)), donc le même
        // compteur. Calculée une fois, seulement pour un DN lisible.
        let account = dn.as_ref().map(Dn::normalized);
        // A3 : un compte déjà verrouillé sera rejeté par do_bind_inner
        // AVANT toute vérification — ce rejet écrit LUI-MÊME la ligne
        // d'audit 'locked' : on ne double pas avec audit_service_bind ici.
        let was_locked = account
            .as_deref()
            .is_some_and(|a| self.app.lockout.is_locked(a, self.peer));
        let resp = self.do_bind_inner(msgid, req, dn, account.as_deref()).await;
        let success = matches!(
            &resp.op,
            LdapOp::BindResponse(r) if r.res.code == LdapResultCode::Success
        );
        if is_simple && let Some(m) = self.app.metrics() {
            m.record_bind(success);
        }
        if is_readonly && !was_locked {
            // M6 : tentative de bind readonly journalisée avec
            // resource_id NULL (choix documenté), succès comme échec.
            // L'audit reçoit le DN brut du client, tel qu'envoyé.
            if let Err(err) = self
                .app
                .directory
                .audit_service_bind(&raw_dn, success)
                .await
            {
                tracing::error!(error = %err, "audit du bind readonly impossible");
            }
        }
        resp
    }

    /// Rejet d'un bind dont le compte est verrouillé (A3) : même réponse
    /// qu'un échec ordinaire (le verrou n'est jamais divulgué), sans
    /// vérifier le mot de passe. Le rejet est journalisé AVANT la réponse
    /// (une ligne 'locked', sans secret, actor = DN brut) : le verrou
    /// saute la vérification, donc l'audit interne de verify_bind.
    async fn reject_locked(&self, msgid: i32, raw_dn: &str, dn: &Dn) -> LdapMsg {
        if let Err(err) = self
            .app
            .directory
            .audit_bind_attempt(raw_dn, false, "locked")
            .await
        {
            tracing::error!(error = %err, "audit du rejet lockout impossible");
        }
        if let Some(m) = self.app.metrics() {
            m.record_locked_rejection();
        }
        tracing::warn!(source = "ldap", dn = %dn, peer = %self.peer, "bind refusé : compte verrouillé");
        bind_response(msgid, LdapResultCode::InvalidCredentials, "")
    }

    /// Échec de vérification : compté dans les deux paliers du
    /// verrouillage (compte/source, compte) ; journalise le verrou s'il
    /// vient d'être posé.
    fn record_bind_failure(&self, account: &str, dn: &Dn) {
        if let Some(scope) = self.app.lockout.record_failure(account, self.peer) {
            if let Some(m) = self.app.metrics() {
                m.record_lockout(scope);
            }
            match scope {
                LockScope::Source => tracing::warn!(
                    source = "ldap", dn = %dn, peer = %self.peer,
                    "compte verrouillé pour cette source : échecs répétés"
                ),
                LockScope::Account => tracing::warn!(
                    source = "ldap", dn = %dn, peer = %self.peer,
                    "compte verrouillé pour toutes les sources : échecs répétés (palier global)"
                ),
            }
        }
    }

    /// Simple bind (RFC 4511 §4.2, RFC 4513) : utilisateur `uid=...,ou=people`
    /// via le Core (argon2), ou compte de service readonly (mot de passe
    /// comparé en temps constant). Toute issue défavorable renvoie le même
    /// `invalidCredentials`, sans distinguer « utilisateur inconnu » et
    /// « mot de passe erroné » : rien n'est divulgué. `account` : la clé
    /// de verrouillage du DN (`Some` ssi `dn` est `Some`).
    async fn do_bind_inner(
        &mut self,
        msgid: i32,
        req: LdapBindRequest,
        dn: Option<Dn>,
        account: Option<&str>,
    ) -> LdapMsg {
        // RFC 4511 §4.2.1 : un bind réinitialise l'état d'authentification.
        self.bound_dn = None;
        let (raw_dn, pw) = match req.cred {
            LdapBindCred::Simple(pw) => (req.dn, pw),
            LdapBindCred::SASL(_) => {
                return bind_response(
                    msgid,
                    LdapResultCode::AuthMethodNotSupported,
                    "SASL non supporté",
                );
            }
        };

        if raw_dn.trim().is_empty() {
            // D2 : pas d'accès anonyme (DN et mot de passe vides).
            return bind_response(
                msgid,
                LdapResultCode::UnwillingToPerform,
                "bind anonyme refusé",
            );
        }
        if pw.is_empty() {
            // RFC 4513 §5.1.2 : bind « unauthenticated » (DN + mot de passe
            // vide) refusé sans consulter l'annuaire.
            return bind_response(
                msgid,
                LdapResultCode::UnwillingToPerform,
                "mot de passe vide avec un DN",
            );
        }

        // Un DN illisible n'est ni le readonly ni un utilisateur.
        let (Some(dn), Some(account)) = (dn, account) else {
            return bind_response(msgid, LdapResultCode::InvalidCredentials, "");
        };

        // Compte de service readonly : DN exact, mot de passe en temps constant.
        if self.app.readonly.as_ref() == Some(&dn) {
            // A3 : compte verrouillé => même réponse qu'un échec
            // ordinaire, sans même comparer.
            if self.app.lockout.is_locked(account, self.peer) {
                return self.reject_locked(msgid, &raw_dn, &dn).await;
            }
            return if constant_time_eq(self.app.config.readonly_password.as_bytes(), pw.as_bytes())
            {
                self.app.lockout.record_success(account, self.peer);
                tracing::info!(source = "ldap", dn = %dn, "bind readonly réussi");
                self.bound_dn = Some(Arc::new(dn));
                bind_response(msgid, LdapResultCode::Success, "")
            } else {
                self.record_bind_failure(account, &dn);
                bind_response(msgid, LdapResultCode::InvalidCredentials, "")
            };
        }

        // Utilisateur : uid=<userName>,ou=people,<base>.
        match dn.classify(&self.app.base) {
            Target::User(user_name) => {
                // A3 : compte verrouillé => refus IMMÉDIAT, indiscernable
                // d'un échec ordinaire, et surtout SANS verify_bind : aucun
                // argon2 exécuté, la base n'est même pas consultée. Le
                // verrou protège le CPU ; le rejet est journalisé
                // (critère M6 « chaque tentative de bind est auditée »).
                if self.app.lockout.is_locked(account, self.peer) {
                    return self.reject_locked(msgid, &raw_dn, &dn).await;
                }
                match self.app.directory.verify_bind(&user_name, &pw).await {
                    // Le Core renvoie None pour : utilisateur inconnu, mot
                    // de passe erroné, compte inactif, compte sans mot de
                    // passe — indiscernables ici comme là-bas.
                    Ok(Some(_)) => {
                        self.app.lockout.record_success(account, self.peer);
                        tracing::info!(source = "ldap", dn = %dn, "bind utilisateur réussi");
                        self.bound_dn = Some(Arc::new(dn));
                        bind_response(msgid, LdapResultCode::Success, "")
                    }
                    Ok(None) => {
                        self.record_bind_failure(account, &dn);
                        bind_response(msgid, LdapResultCode::InvalidCredentials, "")
                    }
                    Err(err) => {
                        tracing::error!(error = %err, "verify_bind");
                        bind_response(msgid, internal(err).0, "erreur interne")
                    }
                }
            }
            _ => bind_response(msgid, LdapResultCode::InvalidCredentials, ""),
        }
    }

    // ---------------------------------------------------------- RECHERCHE

    fn search_done(&self, msgid: i32, code: LdapResultCode, message: &str) -> LdapMsg {
        LdapMsg {
            msgid,
            op: LdapOp::SearchResultDone(result(code, message)),
            ctrl: Vec::new(),
        }
    }

    /// SearchResultDone PORTANT le contrôle paged (RFC 2696) : le client
    /// y lit le cookie de la page suivante (vide = fin).
    fn search_done_paged(
        &self,
        msgid: i32,
        code: LdapResultCode,
        message: &str,
        cookie: Vec<u8>,
    ) -> LdapMsg {
        LdapMsg {
            msgid,
            op: LdapOp::SearchResultDone(result(code, message)),
            // size = 0 : pas d'estimation de la taille totale (le
            // protocole l'autorise, et nous n'en avons pas de bonne).
            ctrl: vec![LdapControl::SimplePagedResults { size: 0, cookie }],
        }
    }

    /// Recherche paginée (RFC 2696). La page REMPLACE `max_results` : le
    /// client pagine légitimement au-delà de la limite serveur pour
    /// énumérer toute la plage, page par page, dans l'ordre stable du
    /// parcours (entrées statiques, puis utilisateurs et groupes dans
    /// l'ordre du Core — ordre byte de l'index). Le cookie est SANS ÉTAT :
    /// avec l'index d'entrées il porte la dernière clé servie et la page
    /// suivante reprend juste après (coût indépendant du rang de la page,
    /// et une écriture entre deux pages ne décale plus rien : une entrée
    /// créée avant le curseur n'est pas rejouée, une supprimée ne fait pas
    /// sauter sa voisine) ; sans index il encode un rang de reprise, et
    /// une écriture peut décaler la fin de l'énumération. Aucun état
    /// serveur à purger ni à faire expirer.
    async fn do_search_paged(
        &mut self,
        msgid: i32,
        req: LdapSearchRequest,
        size: i64,
        cookie: Vec<u8>,
    ) -> Vec<LdapMsg> {
        // size = 0 : sans cookie => paging sans page, comportement non
        // paginé (contrat inchangé) ; avec cookie valide => abandon de
        // l'énumération (RFC 2696 §2), page vide, cookie vide.
        if size <= 0 {
            if cookie.is_empty() {
                return self.do_search_unpaged(msgid, req).await;
            }
            if decode_paged_cookie(&cookie).is_some() || Resume::decode(&cookie).is_some() {
                return vec![self.search_done_paged(
                    msgid,
                    LdapResultCode::Success,
                    "",
                    Vec::new(),
                )];
            }
            return vec![self.search_done(
                msgid,
                LdapResultCode::UnwillingToPerform,
                "cookie de pagination invalide",
            )];
        }

        let resume = if cookie.is_empty() {
            // Début : cookies à curseur si l'index est là.
            match self.app.index {
                Some(_) => Some(Resume::Statics(0)),
                None => Some(Resume::Offset(0)),
            }
        } else {
            Resume::decode(&cookie)
        };
        let offset = match resume {
            // Un cookie à curseur n'a de sens qu'avec l'index d'entrées.
            Some(Resume::Offset(offset)) => offset,
            Some(resume) if self.app.index.is_some() => {
                return self
                    .do_search_cursor(msgid, req, size as usize, resume)
                    .await;
            }
            _ => {
                return vec![self.search_done(
                    msgid,
                    LdapResultCode::UnwillingToPerform,
                    "cookie de pagination invalide",
                )];
            }
        };
        // Fenêtre [offset, offset + page] : on collecte jusqu'à la
        // limite + 1 entrées — la surnuméraire prouve qu'il reste des
        // résultats (même astuce que la troncature non paginée).
        let page = size as usize;
        let limit = offset.saturating_add(page);
        let matched = match self.collect(&req, limit).await {
            Ok(entries) => entries,
            Err((code, message)) => return vec![self.search_done(msgid, code, message)],
        };
        let start = offset.min(matched.len());
        let end = limit.min(matched.len());
        let more = matched.len() > limit;
        let mut msgs: Vec<LdapMsg> = matched[start..end]
            .iter()
            .map(|e| LdapMsg {
                msgid,
                op: LdapOp::SearchResultEntry(LdapSearchResultEntry {
                    dn: e.dn.to_string(),
                    attributes: e.select(&req.attrs, req.typesonly),
                }),
                ctrl: Vec::new(),
            })
            .collect();
        // Cookie suivant : l'index de reprise consommé ; vide quand il
        // ne reste rien (fin d'énumération côté client).
        let next = if more {
            encode_paged_cookie(limit)
        } else {
            Vec::new()
        };
        msgs.push(self.search_done_paged(msgid, LdapResultCode::Success, "", next));
        msgs
    }

    /// Page suivante par curseur (index d'entrées) : la page elle-même et
    /// une entrée de plus, qui prouve qu'il en reste.
    async fn do_search_cursor(
        &mut self,
        msgid: i32,
        req: LdapSearchRequest,
        page: usize,
        resume: Resume,
    ) -> Vec<LdapMsg> {
        let (entries, next) = match self.collect_page(&req, page, resume).await {
            Ok(found) => found,
            Err((code, message)) => return vec![self.search_done(msgid, code, message)],
        };
        let mut msgs: Vec<LdapMsg> = entries
            .iter()
            .map(|e| LdapMsg {
                msgid,
                op: LdapOp::SearchResultEntry(LdapSearchResultEntry {
                    dn: e.dn.to_string(),
                    attributes: e.select(&req.attrs, req.typesonly),
                }),
                ctrl: Vec::new(),
            })
            .collect();
        let cookie = next.map(|r| r.encode()).unwrap_or_default();
        msgs.push(self.search_done_paged(msgid, LdapResultCode::Success, "", cookie));
        msgs
    }

    /// Les `page` entrées à partir de `resume`, et où reprendre s'il en
    /// reste. Réservé aux annuaires à index d'entrées.
    async fn collect_page(
        &self,
        req: &LdapSearchRequest,
        page: usize,
        resume: Resume,
    ) -> Result<(Vec<Arc<LdapEntry>>, Option<Resume>), SearchError> {
        let Some(index) = &self.app.index else {
            return Err((LdapResultCode::UnwillingToPerform, "cookie invalide"));
        };
        let prepared = filter::prepare(&req.filter);
        let segments = self.segments(req, &prepared).await?;
        let (skipped, users_after, groups_after, users) = match resume {
            Resume::Statics(served) => (served, None, None, true),
            Resume::Users(after) => (usize::MAX, after, None, true),
            Resume::Groups(after) => (usize::MAX, None, after, false),
            Resume::Offset(_) => {
                return Err((LdapResultCode::UnwillingToPerform, "cookie invalide"));
            }
        };
        // `out` se remplit dans l'ordre ; `statics_end` et `users_end`
        // disent à quelle étape appartient chaque entrée.
        let mut out: Vec<Arc<LdapEntry>> = segments
            .statics
            .iter()
            .skip(skipped)
            .take(page + 1)
            .cloned()
            .collect();
        let statics_end = out.len();
        if users && segments.users && out.len() <= page {
            index
                .search(Kind::User, &prepared, users_after, page, &mut out)
                .await;
        }
        let users_end = out.len();
        if segments.groups && out.len() <= page {
            index
                .search(Kind::Group, &prepared, groups_after, page, &mut out)
                .await;
        }
        if out.len() <= page {
            return Ok((out, None));
        }
        out.truncate(page);
        // Reprise : juste après la dernière entrée de la page.
        let last = page - 1;
        let next = if last < statics_end {
            Resume::Statics(skipped.min(segments.statics.len()) + last + 1)
        } else {
            let cursor = cursor_of(&out[last]).ok_or((LdapResultCode::Other, "erreur interne"))?;
            if last < users_end {
                Resume::Users(Some(cursor))
            } else {
                Resume::Groups(Some(cursor))
            }
        };
        Ok((out, Some(next)))
    }

    async fn do_search(
        &mut self,
        msgid: i32,
        req: LdapSearchRequest,
        ctrl: Vec<LdapControl>,
    ) -> Vec<LdapMsg> {
        if self.bound_dn.is_none() {
            return vec![self.search_done(
                msgid,
                LdapResultCode::UnwillingToPerform,
                "bind requis : accès anonyme refusé (D2)",
            )];
        }
        if filter::depth(&req.filter) > self.app.config.max_filter_depth {
            return vec![self.search_done(
                msgid,
                LdapResultCode::UnwillingToPerform,
                "filtre trop profond",
            )];
        }
        if filter::has_unsupported(&req.filter) {
            return vec![self.search_done(
                msgid,
                LdapResultCode::UnwillingToPerform,
                "type de filtre non supporté (>=, <=, ~=, extensible)",
            )];
        }

        // Contrôles (RFC 4511 §4.1.11) : Simple Paged Results (RFC 2696)
        // est le seul supporté. Toute autre contrôle NON critique est
        // ignorée (contrat figé : sans contrôle supporté, comportement
        // inchangé) ; CRITIQUE et non supportée =>
        // `unavailableCriticalExtension`. Le scan est O(contrôles),
        // vide sur le chemin chaud sans contrôle.
        let mut paged: Option<(i64, Vec<u8>)> = None;
        for c in &ctrl {
            match c {
                LdapControl::SimplePagedResults { size, cookie } => {
                    // Un seul contrôle de paging par message ; un second
                    // est ignoré (comportement indéfini par la RFC 2696).
                    if paged.is_none() {
                        paged = Some((*size, cookie.clone()));
                    }
                }
                LdapControl::Unknown {
                    criticality: true, ..
                }
                | LdapControl::SyncRequest {
                    criticality: true, ..
                }
                | LdapControl::ManageDsaIT { criticality: true }
                | LdapControl::PasswordPolicyRequest { criticality: true }
                | LdapControl::SearchOptions {
                    criticality: true, ..
                }
                | LdapControl::ShowDeleted { criticality: true }
                | LdapControl::SdFlags {
                    criticality: true, ..
                }
                | LdapControl::ExtendedDn {
                    criticality: true, ..
                } => {
                    return vec![self.search_done(
                        msgid,
                        LdapResultCode::UnavailableCriticalExtension,
                        "contrôle non supporté marqué critique",
                    )];
                }
                // Non critique (ou codec sans criticalité) : ignoré.
                _ => {}
            }
        }
        if let Some((size, cookie)) = paged {
            return self.do_search_paged(msgid, req, size, cookie).await;
        }
        self.do_search_unpaged(msgid, req).await
    }

    /// Recherche NON paginée (chemin historique, contrat figé) : limite
    /// effective = min(max_results, sizeLimit client), troncaturée avec
    /// `sizeLimitExceeded`.
    async fn do_search_unpaged(&mut self, msgid: i32, req: LdapSearchRequest) -> Vec<LdapMsg> {
        // Limite effective : le plus petit de config.max_results et du
        // sizeLimit du client quand il est > 0 (RFC 4511 §4.5.1.3).
        let client_limit = usize::try_from(req.sizelimit.max(0)).unwrap_or(0);
        let limit = if client_limit > 0 {
            self.app.config.max_results.min(client_limit)
        } else {
            self.app.config.max_results
        };

        let matched = match self.collect(&req, limit).await {
            Ok(entries) => entries,
            Err((code, message)) => return vec![self.search_done(msgid, code, message)],
        };

        // Troncature : les entrées déjà collectées partent AVANT le done
        // sizeLimitExceeded (RFC 4511 §4.5.1.4 appliqué avec notre limite).
        let truncated = matched.len() > limit;
        let keep = matched.len().min(limit);
        let mut msgs: Vec<LdapMsg> = matched[..keep]
            .iter()
            .map(|e| LdapMsg {
                msgid,
                op: LdapOp::SearchResultEntry(LdapSearchResultEntry {
                    dn: e.dn.to_string(),
                    attributes: e.select(&req.attrs, req.typesonly),
                }),
                ctrl: Vec::new(),
            })
            .collect();
        msgs.push(if truncated {
            self.search_done(
                msgid,
                LdapResultCode::SizeLimitExceeded,
                "limite de résultats atteinte",
            )
        } else {
            self.search_done(msgid, LdapResultCode::Success, "")
        });
        msgs
    }

    /// Collecte les entrées matchantes pour la base/scope demandés, en
    /// s'arrêtant dès que `limit + 1` entrées matchent (le +1 sert à
    /// détecter la troncature sans dépasser la limite).
    ///
    /// M7 : le filtre est PRÉPARÉ une fois ici (clés minusculeées une
    /// bonne fois). Les entrées sont partagées (`Arc`), jamais recopiées.
    async fn collect(
        &self,
        req: &LdapSearchRequest,
        limit: usize,
    ) -> Result<Vec<Arc<LdapEntry>>, SearchError> {
        let f = &req.filter;
        let prepared = filter::prepare(f);
        let segments = self.segments(req, &prepared).await?;
        let mut out = segments.statics;
        if segments.users && out.len() <= limit {
            self.collect_users(f, &prepared, limit, &mut out).await?;
        }
        if segments.groups && out.len() <= limit {
            self.collect_groups(f, &prepared, limit, &mut out).await?;
        }
        Ok(out)
    }

    /// Ce qu'une recherche parcourt, dans l'ordre de service : les
    /// entrées statiques (déjà filtrées), puis les utilisateurs, puis les
    /// groupes de l'annuaire.
    async fn segments(
        &self,
        req: &LdapSearchRequest,
        prepared: &filter::PreparedFilter,
    ) -> Result<Segments, SearchError> {
        let mut seg = Segments::default();
        let entries = &self.app.entries;
        let mut push_static = |e: &Arc<LdapEntry>| {
            if prepared.matches(e) {
                seg.statics.push(Arc::clone(e));
            }
        };
        let (mut users, mut groups) = (false, false);
        let target = self.app.classify_request(&req.base);

        use LdapSearchScope::{Base, Children, OneLevel, Subtree};
        match target {
            Target::RootDse => match req.scope {
                Base => push_static(&entries.root_dse),
                // Décision M4 : base vide hors scope base = tout le suffixe
                // (les clients suffix-less sont rares ; on les sert).
                OneLevel | Subtree | Children => {
                    for e in [&entries.base, &entries.people, &entries.groups] {
                        push_static(e);
                    }
                    (users, groups) = (true, true);
                }
            },
            Target::Base => match req.scope {
                Base => push_static(&entries.base),
                OneLevel => {
                    for e in [&entries.people, &entries.groups] {
                        push_static(e);
                    }
                }
                Subtree | Children => {
                    for e in [&entries.base, &entries.people, &entries.groups] {
                        push_static(e);
                    }
                    (users, groups) = (true, true);
                }
            },
            Target::PeopleOu => match req.scope {
                Base => push_static(&entries.people),
                OneLevel => users = true,
                Subtree | Children => {
                    push_static(&entries.people);
                    users = true;
                }
            },
            Target::GroupsOu => match req.scope {
                Base => push_static(&entries.groups),
                OneLevel => groups = true,
                Subtree | Children => {
                    push_static(&entries.groups);
                    groups = true;
                }
            },
            // Entrée de schéma (RFC 4512 §4.2) : servie en scope base
            // (et subtree : elle n'a pas d'enfant, scope one = rien).
            Target::Subschema => match req.scope {
                Base | Subtree | Children => push_static(&entries.subschema),
                OneLevel => {}
            },
            // Un utilisateur ou un groupe n'a pas d'enfant : scope one =
            // rien.
            Target::User(_) | Target::Group(_) => match req.scope {
                OneLevel => {}
                Base | Subtree | Children => {
                    let Some(e) = self.entry_for_target(&target).await.map_err(internal)? else {
                        return Err((LdapResultCode::NoSuchObject, "base inexistante"));
                    };
                    push_static(&e);
                }
            },
            Target::Unknown => return Err((LdapResultCode::NoSuchObject, "base inexistante")),
        }
        seg.users = users;
        seg.groups = groups;
        Ok(seg)
    }

    /// Utilisateurs, arrêt dès `limit + 1` matchs. Avec un index (P0), le
    /// planificateur répond ; le reste de cette fonction sert les adapters
    /// sans index RAM : entrées construites et filtrées au fil de l'eau,
    /// paginées via le Core. Le filtre préparé
    /// (clés minusculeées une fois) matche chaque entrée sans allocation
    /// sur le chemin ASCII.
    async fn collect_users(
        &self,
        f: &LdapFilter,
        prepared: &filter::PreparedFilter,
        limit: usize,
        out: &mut Vec<Arc<LdapEntry>>,
    ) -> Result<(), SearchError> {
        if let Some(index) = &self.app.index {
            index.search(Kind::User, prepared, None, limit, out).await;
            return Ok(());
        }
        // Chemin rapide : égalité sur un attribut indexé (`uid` via
        // get_user_by_user_name, `entryUUID` par id) — une requête au lieu
        // d'un parcours complet de l'annuaire.
        if let LdapFilter::Equality(attr, value) = f {
            match attr.to_ascii_lowercase().as_str() {
                "uid" => {
                    if let Some(user) = self
                        .app
                        .directory
                        .get_user_by_user_name(value)
                        .await
                        .map_err(internal)?
                    {
                        let e = entry::user_entry(&*self.app.directory, &self.app.base, &user)
                            .await
                            .map_err(internal)?;
                        if filter::matches(f, &e) {
                            out.push(Arc::new(e));
                        }
                    }
                    return Ok(());
                }
                "entryuuid" => {
                    if let Ok(id) = Uuid::parse_str(value)
                        && let Some(user) =
                            self.app.directory.get_user(id).await.map_err(internal)?
                    {
                        let e = entry::user_entry(&*self.app.directory, &self.app.base, &user)
                            .await
                            .map_err(internal)?;
                        if filter::matches(f, &e) {
                            out.push(Arc::new(e));
                        }
                    }
                    return Ok(());
                }
                _ => {}
            }
        }

        // Pushdown de sous-chaîne (M7) : (uid=abc*) a un UNIQUE fragment
        // initial non vide sans `any` ni `final` — le Core sait le servir
        // en SQL indexé (`userName sw "abc"` → lower(user_name) LIKE
        // 'abc%', index users_user_name_ci). Une requête ciblée au lieu
        // d'un parcours complet de l'annuaire.
        //
        // Garde-fous (le pushdown est une OPTIMISATION, jamais un
        // changement de sémantique) :
        // - `uid` uniquement : le seul attribut de la vue indexé par
        //   préfixe côté Core (`cn` ne l'est pas : displayName n'a ni
        //   index préfixe ni contrainte d'unicité) ;
        // - fragment sans joker (`*` échappé traité en littéral par
        //   filter::matches) ni `,` (valeur de RDN) : on ne pousse que
        //   du littéral simple ;
        // - le résultat est RE-filtré par filter::matches (caseIgnore
        //   exact) : même résultat qu'un parcours complet.
        let pushdown: Option<ScimFilter> = match f {
            LdapFilter::Substring(attr, sub)
                if sub.any.is_empty()
                    && sub.final_.is_none()
                    && attr.eq_ignore_ascii_case("uid") =>
            {
                sub.initial
                    .as_deref()
                    .filter(|frag| !frag.is_empty() && !frag.contains(['*', ',']))
                    .map(|frag| {
                        ScimFilter::Sw(
                            AttrPath {
                                attr: "username".into(),
                                sub_attr: None,
                                value_filter: None,
                            },
                            ScimValue::Str(frag.to_string()),
                        )
                    })
            }
            _ => None,
        };

        let mut start = 1i64;
        loop {
            let page = match &pushdown {
                Some(scim) => self
                    .app
                    .directory
                    .list_users_filtered(scim, PageReq::new(start, PAGE_SIZE))
                    .await
                    .map_err(internal)?,
                None => self
                    .app
                    .directory
                    .list_users(PageReq::new(start, PAGE_SIZE))
                    .await
                    .map_err(internal)?,
            };
            let n = page.items.len() as i64;
            // Attributs POSIX de la page en une requête (pas de N+1).
            let ids: Vec<Uuid> = page.items.iter().map(|u| u.id).collect();
            let posix = self
                .app
                .directory
                .get_posix_accounts(&ids)
                .await
                .map_err(internal)?;
            for user in &page.items {
                let e = entry::user_entry_with_posix(
                    &*self.app.directory,
                    &self.app.base,
                    user,
                    posix.get(&user.id).cloned(),
                )
                .await
                .map_err(internal)?;
                if prepared.matches(&e) {
                    out.push(Arc::new(e));
                    if out.len() > limit {
                        return Ok(());
                    }
                }
            }
            if n == 0 || start + n > page.total_results {
                return Ok(());
            }
            start += n;
        }
    }

    /// Groupes (paginés via le Core), même logique que collect_users.
    async fn collect_groups(
        &self,
        f: &LdapFilter,
        prepared: &filter::PreparedFilter,
        limit: usize,
        out: &mut Vec<Arc<LdapEntry>>,
    ) -> Result<(), SearchError> {
        if let Some(index) = &self.app.index {
            index.search(Kind::Group, prepared, None, limit, out).await;
            return Ok(());
        }
        // Chemin rapide : égalité sur `cn` (displayName unique, RDN du
        // groupe) ou `entryUUID` (id) — une requête au lieu d'un parcours.
        if let LdapFilter::Equality(attr, value) = f {
            match attr.to_ascii_lowercase().as_str() {
                "cn" => {
                    if let Some(group) = self.group_by_display(value).await.map_err(internal)? {
                        let e = entry::group_entry(&*self.app.directory, &self.app.base, &group)
                            .await
                            .map_err(internal)?;
                        if filter::matches(f, &e) {
                            out.push(Arc::new(e));
                        }
                    }
                    return Ok(());
                }
                "entryuuid" => {
                    if let Ok(id) = Uuid::parse_str(value)
                        && let Some(group) =
                            self.app.directory.get_group(id).await.map_err(internal)?
                    {
                        let e = entry::group_entry(&*self.app.directory, &self.app.base, &group)
                            .await
                            .map_err(internal)?;
                        if filter::matches(f, &e) {
                            out.push(Arc::new(e));
                        }
                    }
                    return Ok(());
                }
                _ => {}
            }
        }

        let mut start = 1i64;
        loop {
            let page = self
                .app
                .directory
                .list_groups(PageReq::new(start, PAGE_SIZE))
                .await
                .map_err(internal)?;
            let n = page.items.len() as i64;
            // gidNumber de la page en une requête (pas de N+1).
            let ids: Vec<Uuid> = page.items.iter().map(|g| g.id).collect();
            let gids = self
                .app
                .directory
                .get_group_gid_numbers(&ids)
                .await
                .map_err(internal)?;
            for group in &page.items {
                let e = entry::group_entry_with_gid(
                    &*self.app.directory,
                    &self.app.base,
                    group,
                    gids.get(&group.id).copied(),
                )
                .await
                .map_err(internal)?;
                if prepared.matches(&e) {
                    out.push(Arc::new(e));
                    if out.len() > limit {
                        return Ok(());
                    }
                }
            }
            if n == 0 || start + n > page.total_results {
                return Ok(());
            }
            start += n;
        }
    }

    /// Groupe par displayName (unique, insensible à la casse, RDN LDAP),
    /// via le filtre SCIM compilé du Core.
    async fn group_by_display(&self, display: &str) -> Result<Option<Group>, DirectoryError> {
        let scim = ScimFilter::Eq(
            AttrPath {
                attr: "displayname".into(),
                sub_attr: None,
                value_filter: None,
            },
            ScimValue::Str(display.to_string()),
        );
        let page = self
            .app
            .directory
            .list_groups_filtered(&scim, PageReq::new(1, 1))
            .await?;
        Ok(page.items.into_iter().next())
    }

    // ------------------------------------------------------------ COMPARE

    fn compare_done(&self, msgid: i32, code: LdapResultCode, message: &str) -> LdapMsg {
        LdapMsg {
            msgid,
            op: LdapOp::CompareResult(result(code, message)),
            ctrl: Vec::new(),
        }
    }

    /// Compare (RFC 4511 §4.10) : lecture pure, donc supporté. L'égalité
    /// est la même que celle des filtres (caseIgnore).
    async fn do_compare(&mut self, msgid: i32, req: LdapCompareRequest) -> LdapMsg {
        if self.bound_dn.is_none() {
            return self.compare_done(
                msgid,
                LdapResultCode::UnwillingToPerform,
                "bind requis : accès anonyme refusé (D2)",
            );
        }
        let value = String::from_utf8_lossy(&req.val).into_owned();
        let target = self.app.classify_request(&req.dn);
        let entry = match self.entry_for_target(&target).await {
            Ok(Some(e)) => e,
            Ok(None) => {
                return self.compare_done(
                    msgid,
                    LdapResultCode::NoSuchObject,
                    "entrée inexistante",
                );
            }
            Err(_) => return self.compare_done(msgid, LdapResultCode::Other, "erreur interne"),
        };
        let matched = filter::matches(&LdapFilter::Equality(req.atype.clone(), value), &entry);
        self.compare_done(
            msgid,
            if matched {
                LdapResultCode::CompareTrue
            } else {
                LdapResultCode::CompareFalse
            },
            "",
        )
    }

    /// L'entrée (unique) désignée par une cible de DN, ou `None` si elle
    /// n'existe pas (utilisateur/groupe inconnu).
    async fn entry_for_target(
        &self,
        target: &Target,
    ) -> Result<Option<Arc<LdapEntry>>, DirectoryError> {
        let base = &self.app.base;
        let entries = &self.app.entries;
        let fixed = |e: &Arc<LdapEntry>| Ok(Some(Arc::clone(e)));
        match target {
            Target::RootDse => fixed(&entries.root_dse),
            Target::Base => fixed(&entries.base),
            Target::PeopleOu => fixed(&entries.people),
            Target::GroupsOu => fixed(&entries.groups),
            Target::Subschema => fixed(&entries.subschema),
            Target::User(user_name) => {
                if let Some(index) = &self.app.index {
                    return Ok(index.by_name(Kind::User, user_name));
                }
                let Some(user) = self.app.directory.get_user_by_user_name(user_name).await? else {
                    return Ok(None);
                };
                let entry = entry::user_entry(&*self.app.directory, base, &user).await?;
                Ok(Some(Arc::new(entry)))
            }
            Target::Group(display) => {
                if let Some(index) = &self.app.index {
                    return Ok(index.by_name(Kind::Group, display));
                }
                let Some(group) = self.group_by_display(display).await? else {
                    return Ok(None);
                };
                let entry = entry::group_entry(&*self.app.directory, base, &group).await?;
                Ok(Some(Arc::new(entry)))
            }
            Target::Unknown => Ok(None),
        }
    }

    // ------------------------------------------------------------- EXTENDED

    /// Opérations étendues : seul Who Am I? (RFC 4532) est supporté, et
    /// seulement après bind. Tout autre OID reçoit `protocolError`
    /// (décision M4 : pas de StartTLS ni de Password Modify ici).
    async fn do_extended(&mut self, msgid: i32, req: LdapExtendedRequest) -> LdapMsg {
        let mut resp = LdapExtendedResponse {
            res: result(
                LdapResultCode::ProtocolError,
                "opération étendue non supportée",
            ),
            name: Some(req.name.clone()),
            value: None,
        };
        if req.name == OID_WHOAMI {
            if let Some(dn) = &self.bound_dn {
                resp.res = result(LdapResultCode::Success, "");
                resp.value = Some(format!("dn:{dn}").into_bytes());
            } else {
                resp.res = result(
                    LdapResultCode::UnwillingToPerform,
                    "bind requis : accès anonyme refusé (D2)",
                );
            }
        }
        LdapMsg {
            msgid,
            op: LdapOp::ExtendedResponse(resp),
            ctrl: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ldap_scim_core::model::{Group, User};

    /// Directory vide : App::new ne l'interroge pas, il pré-construit
    /// les entrées statiques depuis la seule `base_dn`.
    struct NoDirectory;

    #[async_trait::async_trait]
    impl Directory for NoDirectory {
        async fn list_users(&self, _: PageReq) -> Result<Page<User>, DirectoryError> {
            Ok(Page {
                total_results: 0,
                items: vec![],
            })
        }
        async fn get_user(&self, _: Uuid) -> Result<Option<User>, DirectoryError> {
            Ok(None)
        }
        async fn list_groups(&self, _: PageReq) -> Result<Page<Group>, DirectoryError> {
            Ok(Page {
                total_results: 0,
                items: vec![],
            })
        }
        async fn get_group(&self, _: Uuid) -> Result<Option<Group>, DirectoryError> {
            Ok(None)
        }
    }

    fn app(base_dn: &str) -> App {
        App::new(
            Arc::new(NoDirectory),
            LdapConfig {
                base_dn: base_dn.into(),
                ..Default::default()
            },
        )
        .expect("App::new")
    }

    /// Deux entrées sont-elles identiques (DN + attributs) ?
    fn same(a: &LdapEntry, b: &LdapEntry) -> bool {
        a.dn == b.dn
            && a.attrs.len() == b.attrs.len()
            && a.attrs.iter().zip(&b.attrs).all(|(x, y)| {
                x.name == y.name && x.vals == y.vals && x.operational == y.operational
            })
    }

    /// Les entrées statiques pré-construites au démarrage sont
    /// EXACTEMENT celles des constructeurs de `entry` (aucune dérive) :
    /// root DSE, base, ou=people, ou=groups — servies par clone à
    /// chaque recherche au lieu d'être reconstruites.
    #[test]
    fn entrees_statiques_identiques_aux_constructeurs() {
        for base_dn in ["dc=example,dc=org", "dc=test", "o=exemple,c=fr"] {
            let app = app(base_dn);
            let base = Dn::parse(base_dn).expect("base de test valide");
            assert!(
                same(&app.entries.root_dse, &entry::root_dse(&base)),
                "{base_dn}"
            );
            assert!(
                same(&app.entries.base, &entry::base_entry(&base)),
                "{base_dn}"
            );
            assert!(
                same(&app.entries.people, &entry::ou_entry("people", &base)),
                "{base_dn}"
            );
            assert!(
                same(&app.entries.groups, &entry::ou_entry("groups", &base)),
                "{base_dn}"
            );
            // DN servis : formes canoniques attendues.
            assert_eq!(
                app.entries.people.dn.to_string(),
                format!("ou=people,{base_dn}")
            );
            assert_eq!(
                app.entries.groups.dn.to_string(),
                format!("ou=groups,{base_dn}")
            );
        }
    }
}
