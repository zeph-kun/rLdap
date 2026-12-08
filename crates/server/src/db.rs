//! Accès PostgreSQL du binaire : pool configuré (`DB_*`) et migrations.
//!
//! - Le pool porte les réglages de [`DbPoolConfig`] : taille, connexions
//!   minimales, timeout d'acquisition et `statement_timeout` serveur posé
//!   par `after_connect` sur chaque nouvelle connexion.
//! - Les migrations passent par une connexion DÉDIÉE, hors pool et donc
//!   sans `statement_timeout` : une migration lourde (index sur une grosse
//!   table) ne doit pas être coupée à 30 s.

use crate::config::DbPoolConfig;
use sqlx::postgres::PgPoolOptions;
use sqlx::{Connection, Executor, PgConnection, PgPool};
use std::time::Duration;

/// Migrations SQL embarquées dans le binaire (répertoire `migrations/`
/// du dépôt) : l'image n'a pas besoin des fichiers.
pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

/// Options du pool tirées de la configuration.
pub fn pool_options(config: &DbPoolConfig) -> PgPoolOptions {
    let statement_timeout_ms = config.statement_timeout().map(|t| t.as_millis());
    PgPoolOptions::new()
        .max_connections(config.max_connections)
        .min_connections(config.min_connections)
        .acquire_timeout(config.acquire_timeout())
        .after_connect(move |conn, _meta| {
            Box::pin(async move {
                if let Some(ms) = statement_timeout_ms {
                    // Valeur entière validée (≤ INT_MAX) : aucune donnée
                    // externe interpolée.
                    conn.execute(format!("SET statement_timeout = {ms}").as_str())
                        .await?;
                }
                Ok(())
            })
        })
}

/// Ouvre le pool du binaire (première connexion établie tout de suite :
/// une base injoignable échoue au démarrage, pas à la première requête).
pub async fn connect_pool(
    database_url: &str,
    config: &DbPoolConfig,
) -> Result<PgPool, sqlx::Error> {
    pool_options(config).connect(database_url).await
}

/// Applique les migrations en attente sur une connexion dédiée, puis la
/// ferme. Idempotent : une base à jour ne change pas. Plusieurs instances
/// qui démarrent ensemble se sérialisent sur le verrou consultatif de
/// sqlx.
///
/// `connect_timeout` borne l'établissement de la connexion seulement
/// (hôte muet) ; les migrations elles-mêmes ne sont pas bornées.
pub async fn run_migrations(
    database_url: &str,
    connect_timeout: Duration,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut conn = tokio::time::timeout(connect_timeout, PgConnection::connect(database_url))
        .await
        .map_err(|_| {
            format!(
                "PostgreSQL injoignable : pas de connexion en {} s",
                connect_timeout.as_secs_f64()
            )
        })??;
    MIGRATOR.run(&mut conn).await?;
    conn.close().await?;
    Ok(())
}
