//! Bind LDAP (M4) : vérification du mot de passe SANS divulgation (toutes
//! les issues — utilisateur inconnu, compte inactif, hash absent, mot de
//! passe erroné — renvoient le même résultat, AU MÊME COÛT). L'audit de la
//! tentative (M6) part par l'écrivain asynchrone (`audit::audit_bind`).
//!
//! A2 : exactement UN `kdf.verify` par bind, quel que soit le cas — hash
//! factice si le compte est inconnu ou sans hash — et `active` testé APRÈS
//! la vérification : ni la latence ni le résultat ne révèlent l'existence
//! ou l'état du compte. Un bind réussi sur un hash hérité (`{SSHA}`, …) ou
//! à d'anciens paramètres re-hache le mot de passe en argon2id (au mieux).

use crate::directory::Directory;
use crate::error::DirectoryError;
use crate::model::User;
use sqlx::Row;
use uuid::Uuid;

use super::PgDirectory;
use super::write::notify;

impl PgDirectory {
    /// Vérifie un simple bind SANS écrire l'audit : renvoie l'utilisateur
    /// (`Some` si succès) et l'id visé quand il existe. Mêmes issues que
    /// [`Directory::verify_bind`] (rien n'est divulgué au client) ;
    /// l'audit interne, lui, sait qui a été visé.
    pub(super) async fn check_bind(
        &self,
        user_name: &str,
        password: &str,
    ) -> Result<(Option<User>, Option<Uuid>), DirectoryError> {
        // Mot de passe vide : refusé sans consultation de la base ni KDF
        // (la vue LDAP le rejette en amont, RFC 4513 §5.1.2 : aucun compte
        // n'est consulté, il n'y a donc rien à masquer).
        if password.is_empty() {
            return Ok((None, None));
        }
        // Une seule requête : utilisateur (insensible à la casse) + état +
        // hash.
        let row = sqlx::query(
            "SELECT id, active, password_hash FROM users \
             WHERE lower(user_name) = lower($1)",
        )
        .bind(user_name)
        .fetch_optional(&self.pool)
        .await?;
        let (id, active, hash) = match &row {
            Some(row) => (
                Some(row.get::<Uuid, _>("id")),
                row.get::<bool, _>("active"),
                row.get::<Option<String>, _>("password_hash"),
            ),
            None => (None, false, None),
        };
        // TOUJOURS un calcul : compte inconnu ou sans hash => vérification
        // factice aux paramètres courants (même coût qu'un vrai compte).
        let verdict = self.kdf.verify(hash.as_deref(), password).await;
        // `active` APRÈS la vérification : un compte inactif coûte autant
        // qu'un compte actif.
        let Some(id) = id else {
            return Ok((None, None));
        };
        if !(verdict.ok && active) {
            return Ok((None, Some(id)));
        }
        if verdict.needs_rehash
            && let Some(old) = hash.as_deref()
        {
            self.rehash(id, old, password).await;
        }
        Ok((self.get_user(id).await?, Some(id)))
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
    // M6 : chaque tentative de bind (réussie OU échouée) est auditée.
    // L'actor est le userName tenté, le `detail` reste NULL : le mot de
    // passe n'y transite jamais, et l'échec ne divulgue rien non plus.
    let (user, resource_id) = dir.check_bind(user_name, password).await?;
    dir.audit_bind(user_name, user.is_some(), resource_id)
        .await?;
    Ok(user)
}
