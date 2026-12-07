//! Rétention du journal d'audit (A3).
//!
//! `AUDIT_RETENTION_DAYS` (défaut 90) : une tâche fondue purge les lignes
//! d'audit plus vieilles que la rétention, AU DÉMARRAGE (premier tick
//! immédiat) puis toutes les 24 h. La purge s'exécute en lots bornés
//! ([`PgDirectory::purge_audit_older_than`]) : elle ne bloque jamais un
//! bind dont l'audit s'insère pendant ce temps.
//!
//! Écart à consigner dans SPEC.md : la purge est PAR PROCESSUS — en
//! multi-instance, chaque instance purge indépendamment ; l'opération est
//! idempotente (DELETE des mêmes lignes), le pire cas est une purge
//! doublée sans effet.

use ldap_scim_core::directory::PgDirectory;
use std::time::Duration;

/// Période entre deux purges : 24 heures (contrat A3).
const PURGE_INTERVAL: Duration = Duration::from_secs(24 * 3600);

/// Lance la tâche de rétention d'audit : purge immédiate au démarrage,
/// puis toutes les [`PURGE_INTERVAL`] (24 h). `retention_days` vient de
/// `AUDIT_RETENTION_DAYS` (validé ≥ 1 par `Config::validate`).
///
/// Retourne le handle de la tâche : le binaire la laisse vivre aussi
/// longtemps que le processus ; un test peut l'abandonner.
pub fn spawn_audit_purge(dir: PgDirectory, retention_days: i64) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        // Premier tick immédiat : la rétention s'applique AU DÉMARRAGE,
        // pas seulement après 24 h de runtime.
        let mut tick = tokio::time::interval(PURGE_INTERVAL);
        loop {
            tick.tick().await;
            let cutoff = chrono::Utc::now() - chrono::Duration::days(retention_days);
            match dir.purge_audit_older_than(cutoff).await {
                Ok(0) => tracing::debug!("audit : aucune ligne à purger"),
                Ok(n) => tracing::info!(purged = n, "audit : lignes purgées (rétention)"),
                Err(err) => {
                    // La purge repartira au tick suivant : la rétention est
                    // un mieux-vivre opérationnel, pas un service critique.
                    tracing::error!(error = %err, "audit : purge impossible")
                }
            }
        }
    })
}
