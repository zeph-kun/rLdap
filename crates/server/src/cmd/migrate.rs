//! `ldap_scim_server migrate` : applique les migrations en attente puis
//! sort.
//!
//! Pour un job d'initialisation (Kubernetes, CI) qui prépare la base
//! avant le déploiement des instances. N'exige que `DATABASE_URL` (et
//! des variables numériques bien formées) : ni token SCIM, ni mot de
//! passe LDAP. Idempotent : une base à jour sort 0 sans rien changer.
//! `serve` applique toujours les migrations au démarrage, ce job est un
//! complément, pas un prérequis.

use super::CmdResult;
use crate::config::Config;
use crate::db;

pub async fn run() -> CmdResult {
    let config = Config::load_unvalidated()?;
    config.validate_database()?;
    super::init_logging(&config);
    // Connexion bornée par DB_ACQUIRE_TIMEOUT_SECS (hôte muet), migrations
    // non bornées.
    db::run_migrations(&config.database_url, config.db.acquire_timeout())
        .await
        .map_err(|e| format!("migrations impossibles : {e}"))?;
    tracing::info!(
        migrations = db::MIGRATOR.iter().count(),
        "migrations appliquées, base à jour"
    );
    Ok(())
}
