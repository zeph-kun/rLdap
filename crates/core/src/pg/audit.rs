//! Audit des binds LDAP (M6) : chaque tentative (réussie OU échouée) est
//! journalisée ; aucune donnée secrète ne transite par l'audit (invariant
//! sécurité SPEC.md) — le mot de passe n'y paraît jamais. L'audit des
//! écritures (`audit_write`) vit dans `write.rs`, dans la même transaction
//! que l'écriture.

use crate::error::DirectoryError;
use uuid::Uuid;

use super::PgDirectory;

impl PgDirectory {
    /// Journalise une tentative de bind (source `ldap`, M6). L'actor est le
    /// userName tenté : le Core ne connaît pas le DN, la vue LDAP calcule
    /// le userName depuis le DN avant de l'appeler. `resource_type` est
    /// 'user' quand la cible existe, NULL sinon (un simple INSERT est
    /// atomique en soi). Le mot de passe n'y transite jamais.
    pub(super) async fn audit_bind(
        &self,
        actor: &str,
        success: bool,
        resource_id: Option<Uuid>,
    ) -> Result<(), DirectoryError> {
        sqlx::query(
            "INSERT INTO audit_log (source, actor, action, resource_type, resource_id, detail) \
             VALUES ('ldap', $1, $2, \
                     CASE WHEN $3::uuid IS NULL THEN NULL ELSE 'user' END, $3, NULL)",
        )
        .bind(actor)
        .bind(if success {
            "bind_success"
        } else {
            "bind_failure"
        })
        .bind(resource_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}

pub(super) async fn audit_service_bind(
    dir: &PgDirectory,
    actor: &str,
    success: bool,
) -> Result<(), DirectoryError> {
    // Bind d'un compte de service (readonly LDAP) : le compte n'est pas
    // un utilisateur du Core, l'événement est quand même journalisé
    // avec resource_id NULL (choix M6 documenté dans SPEC/README).
    dir.audit_bind(actor, success, None).await
}

// ------------------------------------------------------- A3 : rétention

impl PgDirectory {
    /// Taille d'un lot de purge (A3) : bornée pour ne jamais tenir une
    /// transaction géante ni verrouiller longtemps des lignes — une
    /// insertion d'audit concurrente (bind en cours) ne doit jamais
    /// attendre la fin d'une purge massive. 10 000 lignes ≈ quelques
    /// millisecondes.
    const AUDIT_PURGE_BATCH: i64 = 10_000;

    /// Purge du journal d'audit (A3) : supprime toutes les lignes dont
    /// `occurred_at` est antérieure à `cutoff`, en lots bornés — un lot,
    /// une transaction courte, jusqu'au dernier lot partiel. Retourne le
    /// nombre total de lignes supprimées.
    ///
    /// Les lots ne se marchent pas sur les pieds : chaque lot est
    /// autonome, et les lignes insérées PENDANT la purge (toujours
    /// récentes, donc ≥ cutoff) ne sont jamais sélectionnées — le
    /// sous-SELECT filtre sur `occurred_at < $1` avant tout DELETE.
    ///
    /// La tâche de rétention du serveur l'appelle avec
    /// `now() - AUDIT_RETENTION_DAYS`, au démarrage puis toutes les 24 h.
    pub async fn purge_audit_older_than(
        &self,
        cutoff: chrono::DateTime<chrono::Utc>,
    ) -> Result<u64, DirectoryError> {
        let mut total: u64 = 0;
        loop {
            let result = sqlx::query(
                "DELETE FROM audit_log WHERE id IN \
                 (SELECT id FROM audit_log WHERE occurred_at < $1 LIMIT $2)",
            )
            .bind(cutoff)
            .bind(Self::AUDIT_PURGE_BATCH)
            .execute(&self.pool)
            .await?;
            let deleted = result.rows_affected();
            total += deleted;
            if deleted < Self::AUDIT_PURGE_BATCH as u64 {
                return Ok(total); // dernier lot, éventuellement vide
            }
        }
    }
}

/// A3 : journalise une tentative de bind rejetée AVANT vérification du mot
/// de passe (lockout) — ce rejet saute `verify_bind` et donc son audit.
/// `actor` = DN brut envoyé par le client (NON résolu : resource_type et
/// resource_id restent NULL, rien n'est divulgué), `detail` = raison en
/// jsonb (ex. `"locked"`). AUCUN secret ne transite : jamais de mot de
/// passe, jamais de hash.
pub(super) async fn audit_bind_attempt(
    dir: &PgDirectory,
    dn: &str,
    success: bool,
    detail: &str,
) -> Result<(), DirectoryError> {
    sqlx::query(
        "INSERT INTO audit_log (source, actor, action, resource_type, resource_id, detail) \
         VALUES ('ldap', $1, $2, NULL, NULL, to_jsonb($3::text))",
    )
    .bind(dn)
    .bind(if success {
        "bind_success"
    } else {
        "bind_failure"
    })
    .bind(detail)
    .execute(&dir.pool)
    .await?;
    Ok(())
}
