//! Binaire unique : sert les deux vues (SCIM HTTP, LDAP TCP) autour du Core.
//!
//! Architecture SPEC.md : les vues traduisent leurs protocoles vers le Core ;
//! seul le Core accède à PostgreSQL. Secrets fournis par l'environnement.

use ldap_scim_core::directory::PgDirectory;
use ldap_scim_ldap::{serve as serve_ldap, LdapConfig};
use sqlx::postgres::PgPoolOptions;
use std::sync::Arc;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let database_url = std::env::var("DATABASE_URL")?;
    let scim_bind = std::env::var("SCIM_BIND").unwrap_or_else(|_| "0.0.0.0:8888".into());
    // Invariant sécurité SPEC.md : le token SCIM vient de l'environnement,
    // jamais du dépôt. Absent → refus de démarrer (M3 : Bearer exigé).
    let scim_bearer_token = std::env::var("SCIM_BEARER_TOKEN").map_err(|_| {
        "SCIM_BEARER_TOKEN n'est pas défini : impossible de démarrer la vue \
         SCIM sans token Bearer (définissez-le dans l'environnement, hors du dépôt)."
    })?;

    let pool = PgPoolOptions::new()
        .max_connections(10)
        .connect(&database_url)
        .await?;
    sqlx::migrate!("../../migrations").run(&pool).await?;
    tracing::info!("migrations applied");

    // Vue SCIM (HTTP). Deux instances du Core partagent le même pool : les
    // vues ne partagent que le Core, jamais d'état propre.
    let scim_app = ldap_scim_scim::router(
        PgDirectory::new(pool.clone()),
        &scim_bearer_token,
    );
    let scim_listener = tokio::net::TcpListener::bind(&scim_bind).await?;
    tracing::info!("SCIM view listening on {scim_bind}");
    let scim = tokio::spawn(async move {
        axum::serve(scim_listener, scim_app).await
    });

    // Vue LDAP (TCP, D2 : compte de service readonly exigé).
    let ldap_bind = std::env::var("LDAP_BIND").unwrap_or_else(|_| "0.0.0.0:1389".into());
    let config = LdapConfig {
        bind: ldap_bind.parse()?,
        base_dn: std::env::var("LDAP_BASE_DN")
            .unwrap_or_else(|_| "dc=example,dc=org".into()),
        readonly_dn: std::env::var("LDAP_READONLY_DN")
            .unwrap_or_else(|_| "cn=readonly,dc=example,dc=org".into()),
        readonly_password: std::env::var("LDAP_READONLY_PASSWORD").map_err(|_| {
            "LDAP_READONLY_PASSWORD n'est pas défini : la vue LDAP exige le \
             mot de passe du compte de service readonly (D2, hors du dépôt)."
        })?,
        ..LdapConfig::default()
    };
    let addr = serve_ldap(Arc::new(PgDirectory::new(pool)), config).await?;
    tracing::info!("LDAP view listening on {addr}");

    // Les deux vues servent jusqu'à l'arrêt du processus.
    let (scim, _) = tokio::join!(scim, tokio::signal::ctrl_c());
    scim??;
    Ok(())
}
