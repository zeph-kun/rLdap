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
        .bind(if success { "bind_success" } else { "bind_failure" })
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
