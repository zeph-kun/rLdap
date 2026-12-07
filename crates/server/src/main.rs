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

    let pool = PgPoolOptions::new()
        .max_connections(10)
        .connect(&database_url)
        .await?;
    sqlx::migrate!("../../migrations").run(&pool).await?;
    tracing::info!("migrations applied");

    // M1 : le router SCIM est branché sur le Core PostgreSQL ici.
    let app = axum::Router::new().route("/healthz", axum::routing::get(|| async { "ok" }));
    let listener = tokio::net::TcpListener::bind(&scim_bind).await?;
    tracing::info!("SCIM view listening on {scim_bind}");
    axum::serve(listener, app).await?;
    Ok(())
}
