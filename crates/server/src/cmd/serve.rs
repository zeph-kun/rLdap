//! `ldap_scim_server serve` (défaut) : sert les deux vues (SCIM HTTP,
//! LDAP TCP) autour du Core — plus le LDAPS natif (D5), `/metrics`,
//! `/healthz` et `/readyz`.
//!
//! A4 (exploitation prod) :
//! - arrêt gracieux : SIGTERM/SIGINT => drain SCIM (deadline 10 s),
//!   fermeture des listeners LDAP/LDAPS, sortie **code 0** ;
//! - `GET /healthz` sans authentification (probes docker/k8s/systemd) ;
//! - `LOG_JSON=1` => logs JSON pour les collecteurs (défaut inchangé).
//!
//! Exploitation :
//! - pool PostgreSQL configuré (`DB_*`), migrations sur une connexion
//!   dédiée sans `statement_timeout` ;
//! - vue SCIM durcie (`SCIM_*` : délestage, taille de corps, timeout) ;
//! - `READY=1` envoyé à systemd (`Type=notify`) une fois le cache chargé
//!   et TOUS les listeners ouverts, `STOPPING=1` à l'arrêt ; no-op hors
//!   systemd. Watchdog systemd servi si `WatchdogSec=` est posé.
//!
//! Architecture SPEC.md : les vues traduisent leurs protocoles vers le
//! Core ; seul le Core accède à PostgreSQL. Secrets fournis par
//! l'environnement (ou le fichier TOML `LDAP_SCIM_CONFIG`), jamais du
//! dépôt.

use super::CmdResult;
use crate::config::Config;
use crate::db;
use crate::health::{AlwaysFresh, Readiness};
use crate::http::serve_http;
use crate::metrics::{HttpOptions, Metrics, http_app_with};
use ldap_scim_core::audit_sink::{AuditSink, AuditSinkConfig};
use ldap_scim_core::directory::PgDirectory;
use ldap_scim_core::kdf::Kdf;
use ldap_scim_ldap::{
    LdapConfig, LdapMetrics, TlsConfig, serve_tls_with_shutdown, serve_with_shutdown,
};
use sd_notify::NotifyState;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;

/// Deadline du drain SCIM après réception du signal d'arrêt (contrat A4) :
/// les requêtes en vol se terminent, mais un client qui ne rend pas sa
/// connexion ne retient pas le processus en otage.
const DRAIN_DEADLINE: Duration = Duration::from_secs(10);

/// Deadline de la vidange de l'audit des binds (A2), après le drain des
/// vues : 10 s + 5 s restent sous le `TimeoutStopSec=20` de systemd.
const AUDIT_DRAIN_DEADLINE: Duration = Duration::from_secs(5);

pub async fn run() -> CmdResult {
    // M6 : configuration fichier TOML (LDAP_SCIM_CONFIG) écrasée par
    // l'environnement ; secrets absents => erreur claire, pas de
    // démarrage « à l'aveugle ».
    let config = Config::load()?;

    // A4 : LOG_JSON=1 => logs JSON (Loki/ELK) ; défaut inchangé (texte).
    super::init_logging(&config);

    // Migrations d'abord, sur une connexion dédiée (pas de
    // statement_timeout : une migration lourde n'est pas coupée).
    db::run_migrations(&config.database_url, config.db.acquire_timeout())
        .await
        .map_err(|e| format!("migrations impossibles : {e}"))?;
    tracing::info!("migrations applied");

    let pool = db::connect_pool(&config.database_url, &config.db).await?;
    tracing::info!(
        max_connections = config.db.max_connections,
        min_connections = config.db.min_connections,
        acquire_timeout_secs = config.db.acquire_timeout_secs,
        statement_timeout_ms = config.db.statement_timeout_ms,
        "pool PostgreSQL ouvert"
    );

    // A3 : rétention d'audit — purge au démarrage puis toutes les 24 h,
    // en lots bornés (AUDIT_RETENTION_DAYS, défaut 90). Tâche fondue :
    // elle vit aussi longtemps que le processus.
    crate::audit_retention::spawn_audit_purge(
        PgDirectory::new(pool.clone()),
        config.audit_retention_days,
    );

    // Hook métriques (M6) partagé : la vue LDAP incrémente, /metrics lit.
    let ldap_metrics = Arc::new(LdapMetrics::new());

    // Index en RAM (comme OpenDJ) : les lectures des deux vues sont servies
    // depuis les index B-tree/HashMap du CachedDirectory ; PostgreSQL reste
    // la source de vérité, chaque écriture y passe (write-through). Le clone
    // PARTAGE l'état : une écriture SCIM est visible immédiatement côté LDAP.
    // Cohérent par construction tant que tout passe par ce processus.
    //
    // A2 : KDF des mots de passe sur pool bloquant borné (paramètres
    // PASSWORD_ARGON2_* validés par Config::validate) ; audit des binds par
    // l'écrivain asynchrone, dont on garde un handle pour le vider à
    // l'arrêt.
    let kdf = Kdf::new(config.kdf_params())?;
    tracing::info!(params = ?kdf.params(), "KDF des mots de passe : argon2id");
    let audit = AuditSink::new(pool.clone(), AuditSinkConfig::default());
    let metrics =
        Arc::new(Metrics::new(Arc::clone(&ldap_metrics)).with_core(kdf.clone(), audit.clone()));
    let directory = ldap_scim_core::cache::CachedDirectory::load(PgDirectory::with_parts(
        pool.clone(),
        kdf,
        audit.clone(),
    ))
    .await?;
    tracing::info!("directory cache loaded");
    metrics.attach_cache(directory.clone());
    metrics.attach_pool(pool.clone());

    // A2 (sync multi-instances) : écoute ldap_scim_cache — une écriture
    // commitée par une AUTRE instance met à jour notre index en temps
    // réel (~1–6 ms mesurés). Le handle vit aussi longtemps que le
    // processus : LISTEN d'abord, snapshot ensuite (aucun trou au
    // branchement ; une instance démarrée en retard est resynchronisée
    // par son eager load).
    let cache_watch = directory.watch(pool.clone()).await?;

    // Vue SCIM (HTTP) + /metrics + /healthz + /readyz (endpoints
    // d'infrastructure, sans Bearer : voir metrics.rs). A4 : servie par
    // serve_http, qui accepte un canal d'arrêt pour le drain gracieux.
    // Readiness : PostgreSQL (SELECT 1 < 1 s) ; la fraîcheur du cache est
    // un seam — AlwaysFresh tant que le cache n'expose pas son âge de
    // synchro.
    let options = HttpOptions {
        limits: config.scim_http.clone(),
        readiness: Readiness::postgres(pool.clone()).with_freshness(AlwaysFresh),
        named_tokens: config.named_tokens()?,
    };
    let scim_app = http_app_with(
        directory.clone(),
        &config.scim_bearer_token,
        Arc::clone(&metrics),
        options,
    );
    let scim_listener = tokio::net::TcpListener::bind(&config.scim_bind).await?;
    let scim_addr = scim_listener.local_addr()?;
    tracing::info!(
        max_concurrency = config.scim_http.max_concurrency,
        max_body_bytes = config.scim_http.max_body_bytes,
        request_timeout_secs = config.scim_http.request_timeout_secs,
        "SCIM view listening on {scim_addr}"
    );
    let (drain_scim, drain_rx) = watch::channel(false);
    let mut scim = tokio::spawn(serve_http(scim_listener, scim_app, drain_rx));

    // Vue LDAP (TCP, D2 : compte de service readonly exigé). A4 : le
    // handle permet de refermer proprement les listeners à l'arrêt.
    let ldap_config = LdapConfig {
        bind: config
            .ldap_bind
            .parse()
            .map_err(|e| format!("LDAP_BIND invalide ({}) : {e}", config.ldap_bind))?,
        base_dn: config.ldap_base_dn.clone(),
        readonly_dn: config.ldap_readonly_dn.clone(),
        readonly_password: config.ldap_readonly_password.clone(),
        // A3 : lockout du bind (LDAP_BIND_LOCKOUT_*), validés au démarrage.
        bind_lockout_max: config.ldap_bind_lockout_max,
        bind_lockout_window_secs: config.ldap_bind_lockout_window_secs,
        bind_lockout_seconds: config.ldap_bind_lockout_seconds,
        metrics: Some(Arc::clone(&ldap_metrics)),
        // P1/P2 : palier global du verrouillage, plafonds de session.
        bind_lockout_max_global: config.ldap_bind_lockout_max_global,
        max_connections: config.ldap_max_connections,
        idle_timeout_secs: config.ldap_idle_timeout_secs,
        tls_handshake_timeout_secs: config.ldap_tls_handshake_timeout_secs,
        write_timeout_secs: config.ldap_write_timeout_secs,
        max_inflight: config.ldap_max_inflight,
        max_search_secs: config.ldap_max_search_secs,
        ..LdapConfig::default()
    };
    let ldap = serve_with_shutdown(Arc::new(directory.clone()), ldap_config.clone()).await?;
    tracing::info!("LDAP view listening on {}", ldap.addr());

    // Vue LDAPS (D5 : TLS natif dès la connexion), uniquement si le
    // couple cert+clé est fourni. Le port standard 636 exige des
    // privilèges : le défaut de dev reste un port non privilégié.
    let ldaps = if config.tls_enabled() {
        let tls = TlsConfig {
            cert_path: config
                .ldap_tls_cert
                .clone()
                .expect("validé par Config::validate"),
            key_path: config
                .ldap_tls_key
                .clone()
                .expect("validé par Config::validate"),
        };
        let bind: std::net::SocketAddr = config
            .ldap_tls_bind
            .parse()
            .map_err(|e| format!("LDAP_TLS_BIND invalide ({}) : {e}", config.ldap_tls_bind))?;
        let server = serve_tls_with_shutdown(
            Arc::new(directory.clone()),
            LdapConfig {
                bind,
                tls: Some(tls),
                ..ldap_config
            },
        )
        .await?;
        tracing::info!("LDAPS view listening on {}", server.addr());
        Some(server)
    } else {
        tracing::info!(
            "LDAPS désactivé (LDAP_TLS_CERT/LDAP_TLS_KEY absents du fichier et de l'environnement)"
        );
        None
    };

    // systemd (Type=notify) : prêt = cache chargé + tous les listeners
    // ouverts. No-op hors systemd (NOTIFY_SOCKET absent) ; un échec
    // d'envoi est journalisé sans arrêter le service. Le statut porte les
    // adresses effectives (`systemctl status`), port éphémère compris.
    let mut status = format!("SCIM {scim_addr}, LDAP {}", ldap.addr());
    if let Some(ldaps) = &ldaps {
        status.push_str(&format!(", LDAPS {}", ldaps.addr()));
    }
    notify_systemd(&[NotifyState::Ready, NotifyState::Status(&status)]);
    spawn_systemd_watchdog();

    // A4 : attend SIGTERM (docker stop, systemctl, k8s) ou Ctrl-C.
    wait_for_signal().await;
    notify_systemd(&[NotifyState::Stopping]);

    // Drain : plus aucune acceptation SCIM, les requêtes en vol se
    // terminent ; les listeners LDAP referment leurs ports. Deadline
    // globale de 10 s pour ne pas retenir le processus.
    tracing::info!(deadline = ?DRAIN_DEADLINE, "arrêt gracieux : drain des vues");
    let _ = drain_scim.send(true);
    if let Some(ldaps) = ldaps {
        ldaps.shutdown().await;
    }
    ldap.shutdown().await;

    match tokio::time::timeout(DRAIN_DEADLINE, &mut scim).await {
        Ok(Ok(Ok(()))) => tracing::info!("drain SCIM terminé"),
        Ok(Ok(Err(err))) => tracing::error!(error = %err, "serveur SCIM interrompu en erreur"),
        Ok(Err(err)) => tracing::error!(error = %err, "tâche SCIM interrompue"),
        Err(_) => {
            tracing::warn!("deadline de drain dépassée : arrêt forcé des connexions restantes")
        }
    }
    // A2 : l'audit des binds en file est écrit AVANT de fermer le pool.
    // Une base injoignable ne retient pas l'arrêt au-delà de la deadline,
    // mais les lignes abandonnées sont comptées et journalisées : jamais
    // de perte silencieuse.
    match tokio::time::timeout(AUDIT_DRAIN_DEADLINE, audit.shutdown()).await {
        Ok(()) => tracing::info!(stats = ?audit.stats(), "audit : file vidée"),
        Err(_) => tracing::error!(
            lost = audit.stats().pending(),
            "audit : PostgreSQL injoignable, lignes d'audit non écrites à l'arrêt"
        ),
    }
    // L'écouteur NOTIFY s'arrête avant le pool (sinon il signale à tort une
    // interruption) ; 1 s au plus, pour rester sous `TimeoutStopSec=20`.
    let _ = tokio::time::timeout(Duration::from_secs(1), cache_watch.stop()).await;
    pool.close().await;
    tracing::info!("arrêt propre (code 0)");
    Ok(())
}

/// Notification systemd (`sd_notify`) : sans effet hors systemd.
fn notify_systemd(states: &[NotifyState]) {
    if let Err(err) = sd_notify::notify(states) {
        tracing::warn!(error = %err, "notification systemd impossible");
    }
}

/// Watchdog systemd : si l'unité pose `WatchdogSec=`, un battement
/// `WATCHDOG=1` part à la moitié de l'intervalle depuis une tâche tokio —
/// un runtime bloqué cesse de battre et systemd redémarre le service.
fn spawn_systemd_watchdog() {
    let Some(interval) = sd_notify::watchdog_enabled() else {
        return;
    };
    tracing::info!(?interval, "watchdog systemd actif");
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(interval / 2);
        loop {
            tick.tick().await;
            notify_systemd(&[NotifyState::Watchdog]);
        }
    });
}

/// Attend SIGTERM ou SIGINT et le journalise. SIGTERM est le signal
/// standard d'arrêt (docker stop, systemctl stop, k8s) ; Ctrl-C sert
/// en développement.
async fn wait_for_signal() {
    let sigterm = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
                "SIGTERM"
            }
            Err(_) => std::future::pending::<&'static str>().await,
        }
    };
    let sigint = async {
        if tokio::signal::ctrl_c().await.is_ok() {
            "SIGINT (Ctrl-C)"
        } else {
            std::future::pending().await
        }
    };
    let signal = tokio::select! {
        signal = sigterm => signal,
        signal = sigint => signal,
    };
    tracing::info!(signal, "arrêt gracieux demandé");
}
