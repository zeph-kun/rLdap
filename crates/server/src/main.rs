//! Binaire unique : sert les deux vues (SCIM HTTP, LDAP TCP) autour du Core.

use sqlx::postgres::PgPoolOptions;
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
    // jamais du dépôt. Absent → refus de démarrer : sans token, le router
    // ne peut pas être monté (M3 : Bearer exigé sur tous les endpoints).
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

    let app = ldap_scim_scim::router(
        ldap_scim_core::directory::PgDirectory::new(pool),
        &scim_bearer_token,
    );
    let listener = tokio::net::TcpListener::bind(&scim_bind).await?;
    tracing::info!("SCIM view listening on {scim_bind}");
    axum::serve(listener, app).await?;
    Ok(())
}
