//! Bind LDAP (M4) côté PostgreSQL : l'adapter lit le compte, puis persiste
//! le re-hachage et l'audit. La DÉCISION (mot de passe vide, un seul
//! `kdf.verify`, `active` après, besoin de re-hachage) est celle de
//! [`crate::bind_policy`], commune avec le bind servi depuis la RAM. L'audit
//! de la tentative (M6) part par l'écrivain asynchrone
//! (`audit::audit_bind`).
//!
//! Un bind réussi sur un hash hérité (`{SSHA}`, …) ou à d'anciens
//! paramètres re-hache le mot de passe en argon2id (au mieux).

use crate::bind_policy::{self, Credential, Verdict};
use crate::directory::Directory;
use crate::error::DirectoryError;
use crate::model::User;
use sqlx::Row;
use uuid::Uuid;

use super::PgDirectory;
use super::write::notify;

impl PgDirectory {
    /// Lit le compte visé : une seule requête, utilisateur (insensible à
    /// la casse) + état + hash.
    async fn credential(&self, user_name: &str) -> Result<Option<Credential>, DirectoryError> {
        let row = sqlx::query(
            "SELECT id, active, password_hash FROM users \
             WHERE lower(user_name) = lower($1)",
        )
        .bind(user_name)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|row| Credential {
            id: row.get("id"),
            active: row.get("active"),
            hash: row.get("password_hash"),
        }))
    }

    /// Re-hachage au premier bind réussi (migration depuis un schéma
    /// hérité ou d'anciens paramètres argon2) : AU MIEUX — un échec est
    /// journalisé et n'empêche pas le bind, le prochain bind réessaiera.
    ///
    /// L'`UPDATE` est conditionné à l'ancien hash : un mot de passe changé
    /// entre-temps (PATCH SCIM concurrent) n'est jamais écrasé. Le
    /// `pg_notify` part dans la même transaction (contrat de
    /// [`notify`]) : les autres instances relisent l'utilisateur. Pas
    /// d'entrée d'audit d'écriture ni de changement d'`updated_at` : le
    /// mot de passe n'a pas changé, seul son stockage.
    pub(crate) async fn rehash(&self, id: Uuid, old_hash: &str, password: &str) {
        let new_hash = match self.kdf.hash(password).await {
            Ok(hash) => hash,
            Err(err) => {
                tracing::warn!(id = %id, error = %err, "re-hachage du mot de passe impossible");
                return;
            }
        };
        let result: Result<bool, DirectoryError> = async {
            let mut tx = self.pool.begin().await?;
            // `version` et `change_xid` avancent comme pour toute écriture
            // (voir `write::BUMP`) : la garde de version des caches accepte
            // la relecture et `changes_since` revoit la ligne.
            let updated = sqlx::query(
                "UPDATE users SET password_hash = $1, version = version + 1, \
                 change_xid = pg_current_xact_id() \
                 WHERE id = $2 AND password_hash = $3",
            )
            .bind(&new_hash)
            .bind(id)
            .bind(old_hash)
            .execute(&mut *tx)
            .await?
            .rows_affected();
            if updated == 1 {
                notify(&mut tx, "user", id, "upsert").await?;
            }
            tx.commit().await?;
            Ok(updated == 1)
        }
        .await;
        match result {
            Ok(true) => tracing::info!(id = %id, "mot de passe re-haché en argon2id"),
            Ok(false) => tracing::debug!(id = %id, "re-hachage sans objet : hash déjà modifié"),
            Err(err) => tracing::warn!(id = %id, error = %err, "re-hachage non persisté"),
        }
    }
}

pub(super) async fn verify_bind(
    dir: &PgDirectory,
    user_name: &str,
    password: &str,
) -> Result<Option<User>, DirectoryError> {
    let verdict =
        bind_policy::decide(&dir.kdf, password, async || dir.credential(user_name).await).await?;
    let (user, resource_id) = match verdict {
        Verdict::Rejected { target } => (None, target),
        Verdict::Accepted { id, rehash_from } => {
            if let Some(old) = rehash_from {
                dir.rehash(id, &old, password).await;
            }
            (dir.get_user(id).await?, Some(id))
        }
    };
    // M6 : chaque tentative de bind (réussie OU échouée) est auditée.
    // L'actor est le userName tenté, le `detail` reste NULL : le mot de
    // passe n'y transite jamais, et l'échec ne divulgue rien non plus.
    dir.audit_bind(user_name, user.is_some(), resource_id)
        .await?;
    Ok(user)
}
