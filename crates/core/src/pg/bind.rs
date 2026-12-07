//! Bind LDAP (M4) : vérification du mot de passe argon2id SANS divulgation
//! (toutes les issues — utilisateur inconnu, compte inactif, hash absent,
//! mot de passe erroné — renvoient le même résultat). L'audit de la
//! tentative (M6) est journalisé par `audit::audit_bind`.

use crate::directory::Directory;
use crate::error::DirectoryError;
use crate::model::User;
use argon2::password_hash::{PasswordHash, PasswordVerifier};
use argon2::Argon2;
use sqlx::Row;
use uuid::Uuid;

use super::PgDirectory;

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
        // Mot de passe vide : refusé sans consultation de la base.
        if password.is_empty() {
            return Ok((None, None));
        }
        // Une seule requête : utilisateur (insensible à la casse) + état +
        // hash. Toutes les issues suivantes renvoient le même `None` sans
        // distinction : utilisateur inconnu, compte inactif, hash absent,
        // hash illisible ou mot de passe erroné — rien n'est divulgué.
        let row = sqlx::query(
            "SELECT id, active, password_hash FROM users \
             WHERE lower(user_name) = lower($1)",
        )
        .bind(user_name)
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok((None, None));
        };
        let id: Uuid = row.get("id");
        let hash: Option<String> = row.get("password_hash");
        let verified = match hash.as_deref().and_then(|h| PasswordHash::new(h).ok()) {
            Some(parsed) => {
                row.get::<bool, _>("active")
                    && Argon2::default()
                        .verify_password(password.as_bytes(), &parsed)
                        .is_ok()
            }
            None => false,
        };
        if !verified {
            return Ok((None, Some(id)));
        }
        Ok((self.get_user(id).await?, Some(id)))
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
