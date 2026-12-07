//! Binaire unique : sert les deux vues (SCIM HTTP, LDAP TCP) autour du
//! Core — plus, depuis M6, le LDAPS natif (D5) et `/metrics`.
//!
//! Architecture SPEC.md : les vues traduisent leurs protocoles vers le
//! Core ; seul le Core accède à PostgreSQL. Secrets fournis par
//! l'environnement (ou le fichier TOML `LDAP_SCIM_CONFIG`), jamais du
//! dépôt.

use ldap_scim_core::directory::PgDirectory;
use ldap_scim_ldap::{LdapConfig, LdapMetrics, TlsConfig, serve as serve_ldap, serve_tls};
use ldap_scim_server::config::Config;
use ldap_scim_server::metrics::{Metrics, http_app};
use sqlx::postgres::PgPoolOptions;
use std::sync::Arc;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // M6 : configuration fichier TOML (LDAP_SCIM_CONFIG) écrasée par
    // l'environnement ; secrets absents => erreur claire, pas de
    // démarrage « à l'aveugle ».
    let config = Config::load()?;

    tracing_subscriber::fmt()
        .with_env_filter(match &config.log_level {
            // RUST_LOG, s'il est défini, a déjà été repris dans
            // log_level par Config::load (l'env écrase le fichier).
            Some(level) => EnvFilter::new(level),
            None => EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("info")),
        })
        .init();

    let pool = PgPoolOptions::new()
        .max_connections(10)
        .connect(&config.database_url)
        .await?;
    sqlx::migrate!("../../migrations").run(&pool).await?;
    tracing::info!("migrations applied");

    // Hook métriques (M6) partagé : la vue LDAP incrémente, /metrics lit.
    let ldap_metrics = Arc::new(LdapMetrics::new());
    let metrics = Arc::new(Metrics::new(Arc::clone(&ldap_metrics)));

    // Index en RAM (comme OpenDJ) : les lectures des deux vues sont servies
    // depuis les index B-tree/HashMap du CachedDirectory ; PostgreSQL reste
    // la source de vérité, chaque écriture y passe (write-through). Le clone
    // PARTAGE l'état : une écriture SCIM est visible immédiatement côté LDAP.
    // Cohérent par construction tant que tout passe par ce processus.
    let directory = ldap_scim_core::cache::CachedDirectory::load(PgDirectory::new(pool))
        .await?;
    tracing::info!("directory cache loaded");

    // Vue SCIM (HTTP) + /metrics (non protégé par le Bearer :
    // endpoint d'infrastructure, voir metrics.rs).
    let scim_app = http_app(
        directory.clone(),
        &config.scim_bearer_token,
        Arc::clone(&metrics),
    );
    let scim_listener = tokio::net::TcpListener::bind(&config.scim_bind).await?;
    tracing::info!("SCIM view listening on {}", config.scim_bind);
    let scim = tokio::spawn(async move { axum::serve(scim_listener, scim_app).await });

    // Vue LDAP (TCP, D2 : compte de service readonly exigé).
    let ldap_config = LdapConfig {
        bind: config
            .ldap_bind
            .parse()
            .map_err(|e| format!("LDAP_BIND invalide ({}) : {e}", config.ldap_bind))?,
        base_dn: config.ldap_base_dn.clone(),
        readonly_dn: config.ldap_readonly_dn.clone(),
        readonly_password: config.ldap_readonly_password.clone(),
        metrics: Some(Arc::clone(&ldap_metrics)),
        ..LdapConfig::default()
    };
    let addr = serve_ldap(Arc::new(directory.clone()), ldap_config.clone()).await?;
    tracing::info!("LDAP view listening on {addr}");

    // Vue LDAPS (D5 : TLS natif dès la connexion), uniquement si le
    // couple cert+clé est fourni. Le port standard 636 exige des
    // privilèges : le défaut de dev reste un port non privilégié.
    if config.tls_enabled() {
        let tls = TlsConfig {
            cert_path: config.ldap_tls_cert.clone().expect("validé par Config::validate"),
            key_path: config.ldap_tls_key.clone().expect("validé par Config::validate"),
        };
        let bind: std::net::SocketAddr = config.ldap_tls_bind.parse().map_err(|e| {
            format!("LDAP_TLS_BIND invalide ({}) : {e}", config.ldap_tls_bind)
        })?;
        let addr = serve_tls(
            Arc::new(directory.clone()),
            LdapConfig {
                bind,
                tls: Some(tls),
                ..ldap_config
            },
        )
        .await?;
        tracing::info!("LDAPS view listening on {addr}");
    } else {
        tracing::info!(
            "LDAPS désactivé (LDAP_TLS_CERT/LDAP_TLS_KEY absents du fichier et de l'environnement)"
        );
    }

    // Les vues servent jusqu'à l'arrêt du processus.
    let (scim, _) = tokio::join!(scim, tokio::signal::ctrl_c());
    scim??;
    Ok(())
}
