//! Binaire unique : sert les deux vues (SCIM HTTP, LDAP TCP) autour du
//! Core — plus, depuis M6, le LDAPS natif (D5) et `/metrics`.
//!
//! A4 (exploitation prod) :
//! - arrêt gracieux : SIGTERM/SIGINT => drain SCIM (deadline 10 s),
//!   fermeture des listeners LDAP/LDAPS, sortie **code 0** ;
//! - `GET /healthz` sans authentification (probes docker/k8s/systemd) ;
//! - `LOG_JSON=1` => logs JSON pour les collecteurs (défaut inchangé).
//!
//! Architecture SPEC.md : les vues traduisent leurs protocoles vers le
//! Core ; seul le Core accède à PostgreSQL. Secrets fournis par
//! l'environnement (ou le fichier TOML `LDAP_SCIM_CONFIG`), jamais du
//! dépôt.

use ldap_scim_core::audit_sink::{AuditSink, AuditSinkConfig};
use ldap_scim_core::directory::PgDirectory;
use ldap_scim_core::kdf::Kdf;
use ldap_scim_ldap::{
    LdapConfig, LdapMetrics, TlsConfig, serve_tls_with_shutdown, serve_with_shutdown,
};
use ldap_scim_server::config::Config;
use ldap_scim_server::http::serve_http;
use ldap_scim_server::metrics::{Metrics, http_app};
use sqlx::postgres::PgPoolOptions;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;
use tracing_subscriber::EnvFilter;

/// Deadline du drain SCIM après réception du signal d'arrêt (contrat A4) :
/// les requêtes en vol se terminent, mais un client qui ne rend pas sa
/// connexion ne retient pas le processus en otage.
const DRAIN_DEADLINE: Duration = Duration::from_secs(10);

/// Deadline de la vidange de l'audit des binds (A2), après le drain des
/// vues : 10 s + 5 s restent sous le `TimeoutStopSec=20` de systemd.
const AUDIT_DRAIN_DEADLINE: Duration = Duration::from_secs(5);

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // M6 : configuration fichier TOML (LDAP_SCIM_CONFIG) écrasée par
    // l'environnement ; secrets absents => erreur claire, pas de
    // démarrage « à l'aveugle ».
    let config = Config::load()?;

    // A4 : LOG_JSON=1 => logs JSON (Loki/ELK) ; défaut inchangé (texte).
    let filter = match &config.log_level {
        // RUST_LOG, s'il est défini, a déjà été repris dans log_level
        // par Config::load (l'env écrase le fichier).
        Some(level) => EnvFilter::new(level),
        None => EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
    };
    if config.log_json {
        tracing_subscriber::fmt()
            .json()
            .with_env_filter(filter)
            .init();
    } else {
        tracing_subscriber::fmt().with_env_filter(filter).init();
    }

    let pool = PgPoolOptions::new()
        .max_connections(10)
        .connect(&config.database_url)
        .await?;
    sqlx::migrate!("../../migrations").run(&pool).await?;
    tracing::info!("migrations applied");

    // A3 : rétention d'audit — purge au démarrage puis toutes les 24 h,
    // en lots bornés (AUDIT_RETENTION_DAYS, défaut 90). Tâche fondue :
    // elle vit aussi longtemps que le processus.
    ldap_scim_server::audit_retention::spawn_audit_purge(
        PgDirectory::new(pool.clone()),
        config.audit_retention_days,
    );

    // Hook métriques (M6) partagé : la vue LDAP incrémente, /metrics lit.
    let ldap_metrics = Arc::new(LdapMetrics::new());
    let metrics = Arc::new(Metrics::new(Arc::clone(&ldap_metrics)));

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
    let directory = ldap_scim_core::cache::CachedDirectory::load(PgDirectory::with_parts(
        pool.clone(),
        kdf,
        audit.clone(),
    ))
    .await?;
    tracing::info!("directory cache loaded");

    // A2 (sync multi-instances) : écoute ldap_scim_cache — une écriture
    // commitée par une AUTRE instance met à jour notre index en temps
    // réel (~1–6 ms mesurés). Le handle vit aussi longtemps que le
    // processus : LISTEN d'abord, snapshot ensuite (aucun trou au
    // branchement ; une instance démarrée en retard est resynchronisée
    // par son eager load).
    let _cache_watch = directory.watch(pool.clone()).await?;

    // Vue SCIM (HTTP) + /metrics + /healthz (endpoints d'infrastructure,
    // sans Bearer : voir metrics.rs). A4 : servie par serve_http, qui
    // accepte un canal d'arrêt pour le drain gracieux.
    let scim_app = http_app(
        directory.clone(),
        &config.scim_bearer_token,
        Arc::clone(&metrics),
    );
    let scim_listener = tokio::net::TcpListener::bind(&config.scim_bind).await?;
    tracing::info!("SCIM view listening on {}", config.scim_bind);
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

    // A4 : attend SIGTERM (docker stop, systemctl, k8s) ou Ctrl-C.
    wait_for_signal().await;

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
    pool.close().await;
    tracing::info!("arrêt propre (code 0)");
    Ok(())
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
