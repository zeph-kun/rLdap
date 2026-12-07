//! Boucle serveur TCP (ldap3_proto) : bind simple, recherche, compare ;
//! tout le reste est refusé. Une session = une connexion TCP avec son état
//! d'authentification (D2 : rien sans bind réussi).
//!
//! M6 : `serve()` reste PLAIN (signature inchangée) ; `serve_tls` lance
//! le même serveur en LDAPS (TLS dès la connexion, décision D5) à partir
//! du couple cert+clé PEM de `LdapConfig::tls`. Le hook métriques
//! optionnel (`LdapConfig::metrics`) compte connexions et binds ; les
//! tentatives de bind readonly sont en outre journalisées par le Core
//! (`audit_service_bind`) — le readonly n'est pas un utilisateur de
//! l'annuaire et ne passe pas par `verify_bind`.

use crate::config::{LdapConfig, TlsConfig};
use crate::dn::{constant_time_eq, Dn, Target};
use crate::entry::{self, LdapEntry};
use crate::filter;
use futures::{SinkExt, StreamExt};
use ldap3_proto::proto::{
    LdapBindCred, LdapBindRequest, LdapBindResponse, LdapCompareRequest, LdapExtendedRequest,
    LdapExtendedResponse, LdapFilter, LdapMsg, LdapOp, LdapResult, LdapResultCode,
    LdapSearchRequest, LdapSearchResultEntry, LdapSearchScope,
};
use ldap3_proto::simple::DisconnectionNotice;
use ldap3_proto::LdapCodec;
use ldap_scim_core::directory::{Directory, PageReq};
use uuid::Uuid;
use ldap_scim_core::error::DirectoryError;
use ldap_scim_core::filter::{AttrPath, ScimFilter, ScimValue};
use ldap_scim_core::model::Group;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_util::codec::{FramedRead, FramedWrite};

/// OID de l'opération étendue Who Am I? (RFC 4532).
const OID_WHOAMI: &str = "1.3.6.1.4.1.4203.1.11.3";

/// Taille de page pour la pagination des utilisateurs/groupes côté Core.
const PAGE_SIZE: i64 = 500;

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
        Ok(App {
            directory,
            config,
            base,
            readonly,
        })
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
    let listener = TcpListener::bind(config.bind).await?;
    let addr = listener.local_addr()?;
    tracing::info!(%addr, base_dn = %config.base_dn, "vue LDAP en écoute");
    let app = Arc::new(App::new(directory, config)?);
    tokio::spawn(accept_loop(listener, app));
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
    let Some(tls) = config.tls.as_ref() else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "serve_tls exige LdapConfig::tls (cert_path + key_path, PEM) : \
             sans certificat, le serveur PLAIN se lance par serve()",
        ));
    };
    let acceptor = tls_acceptor(tls)?;
    let listener = TcpListener::bind(config.bind).await?;
    let addr = listener.local_addr()?;
    tracing::info!(%addr, base_dn = %config.base_dn, "vue LDAP en écoute (LDAPS)");
    let app = Arc::new(App::new(directory, config)?);
    tokio::spawn(accept_loop_tls(listener, app, acceptor));
    Ok(addr)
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

async fn accept_loop(listener: TcpListener, app: Arc<App>) {
    loop {
        match listener.accept().await {
            Ok((socket, _peer)) => {
                record_connection(&app);
                let app = Arc::clone(&app);
                tokio::spawn(handle_client(socket, app));
            }
            Err(err) => {
                tracing::warn!(error = %err, "accept() LDAP");
            }
        }
    }
}

async fn accept_loop_tls(listener: TcpListener, app: Arc<App>, acceptor: TlsAcceptor) {
    loop {
        match listener.accept().await {
            Ok((socket, _peer)) => {
                record_connection(&app);
                let app = Arc::clone(&app);
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    match acceptor.accept(socket).await {
                        Ok(tls_stream) => handle_client(tls_stream, app).await,
                        // Handshake avorté : le client (PLAIN ?) n'a pas
                        // parlé TLS ; la session est abandonnée.
                        Err(err) => {
                            tracing::warn!(error = %err, "handshake TLS LDAP");
                        }
                    }
                });
            }
            Err(err) => {
                tracing::warn!(error = %err, "accept() LDAPS");
            }
        }
    }
}

/// Une session cliente. `bound_dn` : `None` tant qu'aucun bind n'a réussi
/// (toute recherche/compare avant bind => `unwillingToPerform`).
struct Session {
    app: Arc<App>,
    bound_dn: Option<Dn>,
}

/// Erreur de recherche : code + message, prêts pour le SearchResultDone.
type SearchError = (LdapResultCode, &'static str);

/// Le détail d'une erreur interne du Core ne sort jamais du serveur.
fn internal(_: DirectoryError) -> SearchError {
    (LdapResultCode::Other, "erreur interne")
}

/// Une session cliente, PLAIN (TcpStream) ou LDAPS (TlsStream) : seule
/// l'IO change, le protocole LDAP est le même. `bound_dn` : `None` tant
/// qu'aucun bind n'a réussi (toute recherche/compare avant bind =>
/// `unwillingToPerform`).
async fn handle_client<T>(socket: T, app: Arc<App>)
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    let (reader, writer) = tokio::io::split(socket);
    // LdapCodec : BER décodé/encodé par ldap3_proto, taille de message
    // plafonnée nativement à 32 Kio (DEFAULT_MAX_BER_SIZE) ; au-delà, le
    // flux produit une erreur et la session est refermée avec un avis de
    // déconnexion (voir le match Err ci-dessous).
    let mut requests = FramedRead::new(reader, LdapCodec::new(None));
    let mut responses = FramedWrite::new(writer, LdapCodec::new(None));
    let mut session = Session {
        app,
        bound_dn: None,
    };

    loop {
        let msg = match requests.next().await {
            Some(Ok(msg)) => msg,
            Some(Err(_)) => {
                // Message illisible (BER invalide, filtre inanalysable,
                // message trop grand) : protocolError + avis de
                // déconnexion (RFC 4511 §4.4.1), puis fermeture.
                let _ = responses
                    .send(DisconnectionNotice::r#gen(
                        LdapResultCode::ProtocolError,
                        "message LDAP mal formé ou trop grand",
                    ))
                    .await;
                let _ = responses.flush().await;
                return;
            }
            None => return, // déconnexion du client
        };
        let (replies, close) = session.handle(msg).await;
        for reply in replies {
            if responses.send(reply).await.is_err() {
                return;
            }
        }
        if responses.flush().await.is_err() {
            return;
        }
        if close {
            return; // UNBIND : fin de session (RFC 4511 §4.4.3)
        }
    }
}

// ------------------------------------------------------------- primitives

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
    /// Traite un message : renvoie les réponses à envoyer puis `true` si
    /// la session doit se fermer (UNBIND).
    async fn handle(&mut self, msg: LdapMsg) -> (Vec<LdapMsg>, bool) {
        let LdapMsg { msgid, op, .. } = msg;
        match op {
            LdapOp::BindRequest(req) => (vec![self.do_bind(msgid, req).await], false),
            LdapOp::UnbindRequest => (vec![], true),
            LdapOp::SearchRequest(req) => (self.do_search(msgid, req).await, false),
            LdapOp::CompareRequest(req) => (vec![self.do_compare(msgid, req).await], false),
            // Vue en lecture seule : TOUTE écriture est refusée
            // (unwillingToPerform), bind ou pas.
            LdapOp::AddRequest(_) => (
                vec![self.refuse(msgid, LdapOp::AddResponse, "ajout refusé : annuaire en lecture seule")],
                false,
            ),
            LdapOp::ModifyRequest(_) => (
                vec![self.refuse(msgid, LdapOp::ModifyResponse, "modification refusée : annuaire en lecture seule")],
                false,
            ),
            LdapOp::DelRequest(_) => (
                vec![self.refuse(msgid, LdapOp::DelResponse, "suppression refusée : annuaire en lecture seule")],
                false,
            ),
            LdapOp::ModifyDNRequest(_) => (
                vec![self.refuse(msgid, LdapOp::ModifyDNResponse, "modrdn refusé : annuaire en lecture seule")],
                false,
            ),
            // Abandon : aucune réponse (RFC 4511 §4.11).
            LdapOp::AbandonRequest(_) => (vec![], false),
            LdapOp::ExtendedRequest(req) => (vec![self.do_extended(msgid, req).await], false),
            // Messages hors protocole client : ignorés.
            _ => (vec![], false),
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
    async fn do_bind(&mut self, msgid: i32, req: LdapBindRequest) -> LdapMsg {
        let is_simple = matches!(req.cred, LdapBindCred::Simple(_));
        let raw_dn = req.dn.clone();
        // Le DN du bind est parsé ici, une seule fois (RFC 4514) : la
        // comparaison readonly comme la classification utilisateur
        // travaillent ensuite sur le [`Dn`].
        let dn = Dn::parse(&raw_dn);
        let is_readonly = self.app.readonly_match(&dn);
        let resp = self.do_bind_inner(msgid, req, dn).await;
        let success = matches!(
            &resp.op,
            LdapOp::BindResponse(r) if r.res.code == LdapResultCode::Success
        );
        if is_simple {
            if let Some(m) = &self.app.config.metrics {
                m.record_bind(success);
            }
        }
        if is_readonly {
            // M6 : tentative de bind readonly journalisée avec
            // resource_id NULL (choix documenté), succès comme échec.
            // L'audit reçoit le DN brut du client, tel qu'envoyé.
            if let Err(err) = self.app.directory.audit_service_bind(&raw_dn, success).await {
                tracing::error!(error = %err, "audit du bind readonly impossible");
            }
        }
        resp
    }

    /// Simple bind (RFC 4511 §4.2, RFC 4513) : utilisateur `uid=...,ou=people`
    /// via le Core (argon2), ou compte de service readonly (mot de passe
    /// comparé en temps constant). Toute issue défavorable renvoie le même
    /// `invalidCredentials`, sans distinguer « utilisateur inconnu » et
    /// « mot de passe erroné » : rien n'est divulgué.
    async fn do_bind_inner(&mut self, msgid: i32, req: LdapBindRequest, dn: Option<Dn>) -> LdapMsg {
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
            return bind_response(msgid, LdapResultCode::UnwillingToPerform, "bind anonyme refusé");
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

        // Compte de service readonly : DN exact, mot de passe en temps constant.
        if self.app.readonly_match(&dn) {
            let dn = dn.expect("readonly_match garantit Some");
            return if constant_time_eq(
                self.app.config.readonly_password.as_bytes(),
                pw.as_bytes(),
            ) {
                self.bound_dn = Some(dn.clone());
                tracing::info!(source = "ldap", dn = %dn, "bind readonly réussi");
                bind_response(msgid, LdapResultCode::Success, "")
            } else {
                bind_response(msgid, LdapResultCode::InvalidCredentials, "")
            };
        }

        // Utilisateur : uid=<userName>,ou=people,<base>.
        // Un DN illisible n'est jamais un utilisateur : invalidCredentials.
        let Some(dn) = dn else {
            return bind_response(msgid, LdapResultCode::InvalidCredentials, "");
        };
        match dn.classify(&self.app.base) {
            Target::User(user_name) => {
                match self.app.directory.verify_bind(&user_name, &pw).await {
                    // Le Core renvoie None pour : utilisateur inconnu, mot
                    // de passe erroné, compte inactif, compte sans mot de
                    // passe — indiscernables ici comme là-bas.
                    Ok(Some(_)) => {
                        tracing::info!(source = "ldap", dn = %dn, "bind utilisateur réussi");
                        self.bound_dn = Some(dn);
                        bind_response(msgid, LdapResultCode::Success, "")
                    }
                    Ok(None) => bind_response(msgid, LdapResultCode::InvalidCredentials, ""),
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

    async fn do_search(&mut self, msgid: i32, req: LdapSearchRequest) -> Vec<LdapMsg> {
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
            self.search_done(msgid, LdapResultCode::SizeLimitExceeded, "limite de résultats atteinte")
        } else {
            self.search_done(msgid, LdapResultCode::Success, "")
        });
        msgs
    }

    /// Collecte les entrées matchantes pour la base/scope demandés, en
    /// s'arrêtant dès que `limit + 1` entrées matchent (le +1 sert à
    /// détecter la troncature sans dépasser la limite).
    async fn collect(
        &self,
        req: &LdapSearchRequest,
        limit: usize,
    ) -> Result<Vec<LdapEntry>, SearchError> {
        let f = &req.filter;
        let base = &self.app.base;
        let mut out: Vec<LdapEntry> = Vec::new();
        let push = |e: LdapEntry, out: &mut Vec<LdapEntry>| {
            if filter::matches(f, &e) {
                out.push(e);
            }
        };
        let target = self.app.classify_request(&req.base);

        use LdapSearchScope::{Base, Children, OneLevel, Subtree};
        match target {
            Target::RootDse => match req.scope {
                Base => push(entry::root_dse(base), &mut out),
                // Décision M4 : base vide hors scope base = tout le suffixe
                // (les clients suffix-less sont rares ; on les sert).
                OneLevel | Subtree | Children => self.collect_suffix(f, limit, &mut out).await?,
            },
            Target::Base => match req.scope {
                Base => push(entry::base_entry(base), &mut out),
                OneLevel => {
                    for ou in ["people", "groups"] {
                        if out.len() > limit {
                            break;
                        }
                        push(entry::ou_entry(ou, base), &mut out);
                    }
                }
                Subtree | Children => self.collect_suffix(f, limit, &mut out).await?,
            },
            Target::PeopleOu => match req.scope {
                Base => push(entry::ou_entry("people", base), &mut out),
                OneLevel => self.collect_users(f, limit, &mut out).await?,
                Subtree | Children => {
                    push(entry::ou_entry("people", base), &mut out);
                    self.collect_users(f, limit, &mut out).await?;
                }
            },
            Target::GroupsOu => match req.scope {
                Base => push(entry::ou_entry("groups", base), &mut out),
                OneLevel => self.collect_groups(f, limit, &mut out).await?,
                Subtree | Children => {
                    push(entry::ou_entry("groups", base), &mut out);
                    self.collect_groups(f, limit, &mut out).await?;
                }
            },
            Target::User(user_name) => match req.scope {
                // Un utilisateur n'a pas d'enfant : scope one = rien.
                OneLevel => {}
                Base | Subtree | Children => {
                    let Some(user) = self
                        .app
                        .directory
                        .get_user_by_user_name(&user_name)
                        .await
                        .map_err(internal)?
                    else {
                        return Err((LdapResultCode::NoSuchObject, "base inexistante"));
                    };
                    let e = entry::user_entry(&*self.app.directory, base, &user)
                        .await
                        .map_err(internal)?;
                    push(e, &mut out);
                }
            },
            Target::Group(display) => match req.scope {
                OneLevel => {}
                Base | Subtree | Children => {
                    let Some(group) = self.group_by_display(&display).await.map_err(internal)?
                    else {
                        return Err((LdapResultCode::NoSuchObject, "base inexistante"));
                    };
                    let e = entry::group_entry(&*self.app.directory, base, &group)
                        .await
                        .map_err(internal)?;
                    push(e, &mut out);
                }
            },
            Target::Unknown => return Err((LdapResultCode::NoSuchObject, "base inexistante")),
        }
        Ok(out)
    }

    /// Sous-arbre complet depuis la base : base, les deux OU, les
    /// utilisateurs, puis les groupes (ordre stable).
    async fn collect_suffix(
        &self,
        f: &LdapFilter,
        limit: usize,
        out: &mut Vec<LdapEntry>,
    ) -> Result<(), SearchError> {
        let base = &self.app.base;
        if filter::matches(f, &entry::base_entry(base)) {
            out.push(entry::base_entry(base));
        }
        for ou in ["people", "groups"] {
            if out.len() > limit {
                return Ok(());
            }
            let e = entry::ou_entry(ou, base);
            if filter::matches(f, &e) {
                out.push(e);
            }
        }
        if out.len() > limit {
            return Ok(());
        }
        self.collect_users(f, limit, out).await?;
        if out.len() > limit {
            return Ok(());
        }
        self.collect_groups(f, limit, out).await?;
        Ok(())
    }

    /// Utilisateurs (paginés via le Core), entrées construites et filtrées
    /// au fil de l'eau, arrêt dès `limit + 1` matchs.
    async fn collect_users(
        &self,
        f: &LdapFilter,
        limit: usize,
        out: &mut Vec<LdapEntry>,
    ) -> Result<(), SearchError> {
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
                            out.push(e);
                        }
                    }
                    return Ok(());
                }
                "entryuuid" => {
                    if let Ok(id) = Uuid::parse_str(value) {
                        if let Some(user) = self.app.directory.get_user(id).await.map_err(internal)? {
                            let e = entry::user_entry(&*self.app.directory, &self.app.base, &user)
                                .await
                                .map_err(internal)?;
                            if filter::matches(f, &e) {
                                out.push(e);
                            }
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
                .list_users(PageReq::new(start, PAGE_SIZE))
                .await
                .map_err(internal)?;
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
                if filter::matches(f, &e) {
                    out.push(e);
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
        limit: usize,
        out: &mut Vec<LdapEntry>,
    ) -> Result<(), SearchError> {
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
                            out.push(e);
                        }
                    }
                    return Ok(());
                }
                "entryuuid" => {
                    if let Ok(id) = Uuid::parse_str(value) {
                        if let Some(group) = self.app.directory.get_group(id).await.map_err(internal)? {
                            let e = entry::group_entry(&*self.app.directory, &self.app.base, &group)
                                .await
                                .map_err(internal)?;
                            if filter::matches(f, &e) {
                                out.push(e);
                            }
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
                if filter::matches(f, &e) {
                    out.push(e);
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
                return self.compare_done(msgid, LdapResultCode::NoSuchObject, "entrée inexistante")
            }
            Err(_) => return self.compare_done(msgid, LdapResultCode::Other, "erreur interne"),
        };
        let matched = filter::matches(
            &LdapFilter::Equality(req.atype.clone(), value),
            &entry,
        );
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
    ) -> Result<Option<LdapEntry>, DirectoryError> {
        let base = &self.app.base;
        match target {
            Target::RootDse => Ok(Some(entry::root_dse(base))),
            Target::Base => Ok(Some(entry::base_entry(base))),
            Target::PeopleOu => Ok(Some(entry::ou_entry("people", base))),
            Target::GroupsOu => Ok(Some(entry::ou_entry("groups", base))),
            Target::User(user_name) => {
                let Some(user) = self.app.directory.get_user_by_user_name(user_name).await?
                else {
                    return Ok(None);
                };
                Ok(Some(
                    entry::user_entry(&*self.app.directory, base, &user).await?,
                ))
            }
            Target::Group(display) => {
                let Some(group) = self.group_by_display(display).await? else {
                    return Ok(None);
                };
                Ok(Some(
                    entry::group_entry(&*self.app.directory, base, &group).await?,
                ))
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
            res: result(LdapResultCode::ProtocolError, "opération étendue non supportée"),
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
