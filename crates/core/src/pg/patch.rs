//! PATCH (RFC 7644 §3.5.2) côté PostgreSQL : orchestration transaction.
//! La SÉMANTIQUE des opérations vit dans `core::patch` (source de vérité
//! partagée avec le fake) ; ce module charge la ligne sous verrou
//! `FOR UPDATE`, applique les opérations, hache le mot de passe, puis
//! réécrit l'état en une seule requête — c'est ce qui rend le PATCH
//! atomique (toute erreur roule la transaction back).

use crate::directory::Directory;
use crate::error::DirectoryError;
use crate::model::{Email, Group, Name, PatchOp, User};
use crate::patch::{self, GroupState, PasswordChange, UserState};
use sqlx::postgres::PgRow;
use sqlx::types::Json;
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use super::PgDirectory;
use super::write::{audit_write, hash_password, map_write_error, name_parts, notify};

/// Charge un état utilisateur depuis une ligne `users` (chargée sous verrou
/// `FOR UPDATE` par `patch_user`). La sémantique des opérations vit dans
/// `core::patch` ; ici, uniquement le mapping SQL ↔ état.
fn user_state_from_row(row: &PgRow) -> UserState {
    let (formatted, family, given) = (
        row.get::<Option<String>, _>("formatted_name"),
        row.get::<Option<String>, _>("family_name"),
        row.get::<Option<String>, _>("given_name"),
    );
    let name = if formatted.is_none() && family.is_none() && given.is_none() {
        None
    } else {
        Some(Name {
            formatted,
            family_name: family,
            given_name: given,
        })
    };
    UserState {
        external_id: row.get("external_id"),
        user_name: row.get("user_name"),
        name,
        display_name: row.get("display_name"),
        emails: row.get::<Json<Vec<Email>>, _>("emails").0,
        active: row.get("active"),
        // Le hash courant n'entre pas dans l'état : seul l'EFFET des
        // opérations compte, traduit ci-dessous au moment d'écrire.
        password: PasswordChange::Unchanged,
        employee_number: row.get("employee_number"),
        department: row.get("department"),
        manager_id: row.get("manager_id"),
    }
}

/// Traduit l'effet des opérations sur le mot de passe vers la colonne
/// `password_hash`. Le module `patch` ne hache pas : le hash argon2id est
/// calculé ici, à la persistance (invariant : le clair ne transite que
/// vers `hash_password`, jamais en base).
fn password_hash_of(
    change: &PasswordChange,
    current: Option<String>,
) -> Result<Option<String>, DirectoryError> {
    Ok(match change {
        PasswordChange::Unchanged => current,
        PasswordChange::Removed => None,
        PasswordChange::Set(plain) => Some(hash_password(plain)?),
    })
}

impl UserState {
    /// Écrit l'état final (une seule requête, dans la transaction ouverte).
    async fn write(
        &self,
        tx: &mut PgConnection,
        id: Uuid,
        password_hash: &Option<String>,
    ) -> Result<(), DirectoryError> {
        let (formatted, family, given) = name_parts(&self.name);
        let result = sqlx::query(
            "UPDATE users SET external_id = $1, user_name = $2, formatted_name = $3, \
             family_name = $4, given_name = $5, display_name = $6, emails = $7, active = $8, \
             password_hash = $9, employee_number = $10, department = $11, manager_id = $12, \
             updated_at = now() WHERE id = $13",
        )
        .bind(&self.external_id)
        .bind(&self.user_name)
        .bind(&formatted)
        .bind(&family)
        .bind(&given)
        .bind(&self.display_name)
        .bind(Json(&self.emails))
        .bind(self.active)
        .bind(password_hash)
        .bind(&self.employee_number)
        .bind(&self.department)
        .bind(self.manager_id)
        .bind(id)
        .execute(&mut *tx)
        .await;
        match result {
            Ok(r) if r.rows_affected() == 0 => Err(DirectoryError::NotFound),
            Ok(_) => Ok(()),
            Err(e) => Err(map_write_error(e)),
        }
    }
}

impl GroupState {
    /// Écrit l'état final : ligne du groupe, puis membership exacte
    /// (suppression totale puis réinsertion dédoublonnée).
    async fn write(&self, tx: &mut PgConnection, id: Uuid) -> Result<(), DirectoryError> {
        let result = sqlx::query(
            "UPDATE groups SET external_id = $1, display_name = $2, updated_at = now() \
             WHERE id = $3",
        )
        .bind(&self.external_id)
        .bind(&self.display_name)
        .bind(id)
        .execute(&mut *tx)
        .await;
        match result {
            Ok(r) if r.rows_affected() == 0 => return Err(DirectoryError::NotFound),
            Ok(_) => {}
            Err(e) => return Err(map_write_error(e)),
        }
        sqlx::query("DELETE FROM memberships WHERE group_id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        for user_id in &self.members {
            sqlx::query("INSERT INTO memberships (group_id, user_id) VALUES ($1, $2)")
                .bind(id)
                .bind(user_id)
                .execute(&mut *tx)
                .await
                .map_err(map_write_error)?;
        }
        Ok(())
    }
}

    pub(super) async fn patch_user(dir: &PgDirectory, id: Uuid, ops: Vec<PatchOp>) -> Result<User, DirectoryError> {
        // RFC 7644 §3.5.2 + SPEC M2 : atomique. La ligne est verrouillée
        // FOR UPDATE, les opérations s'appliquent en mémoire, l'état final
        // est écrit en une fois ; toute erreur (d'opération ou d'écriture)
        // fait rouler la transaction back : aucune opération appliquée.
        let mut tx = dir.pool.begin().await?;
        let row = sqlx::query(
            "SELECT external_id, user_name, formatted_name, family_name, given_name, \
             display_name, emails, active, password_hash, employee_number, department, \
             manager_id FROM users WHERE id = $1 FOR UPDATE",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else {
            return Err(DirectoryError::NotFound); // tx abandonnée => rollback
        };
        let current_hash: Option<String> = row.get("password_hash");
        let mut state = user_state_from_row(&row);
        // Sémantique RFC 7644 §3.5.2 dans `core::patch` : l'état est
        // modifié en mémoire, persisté en une requête (atomicité).
        patch::apply_user_ops(&mut state, &ops)?;
        if !ops.is_empty() {
            let password_hash = password_hash_of(&state.password, current_hash)?;
            state.write(&mut tx, id, &password_hash).await?;
            // M6 : audit dans la même transaction que l'écriture ; un
            // PATCH en échec (erreur d'opération ou d'écriture) ne laisse
            // AUCUNE trace d'audit, la transaction roule back entière.
            audit_write(
                &mut tx,
                "patch",
                "user",
                id,
                Some(serde_json::json!({
                    "userName": state.user_name,
                    "ops": ops.len(),
                })),
            )
            .await?;
            // A2 : l'annonce part avec l'écriture, dans la même transaction.
            notify(&mut tx, "user", id, "upsert").await?;
        }
        tx.commit().await?;
        tracing::info!(
            resource = "User", id = %id, operation = "patch", ops = ops.len(),
            "utilisateur patché"
        );
        dir.get_user(id).await?.ok_or(DirectoryError::NotFound)
    }

    pub(super) async fn patch_group(dir: &PgDirectory, id: Uuid, ops: Vec<PatchOp>) -> Result<Group, DirectoryError> {
        // Atomique comme patch_user : FOR UPDATE, état en mémoire, une seule
        // réécriture (ligne + membership exacte) avant commit.
        let mut tx = dir.pool.begin().await?;
        let row = sqlx::query("SELECT external_id, display_name FROM groups WHERE id = $1 FOR UPDATE")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
        let Some(row) = row else {
            return Err(DirectoryError::NotFound);
        };
        let members: Vec<Uuid> =
            sqlx::query_scalar("SELECT user_id FROM memberships WHERE group_id = $1")
                .bind(id)
                .fetch_all(&mut *tx)
                .await?;
        let mut state = GroupState {
            external_id: row.get("external_id"),
            display_name: row.get("display_name"),
            members,
        };
        // Sémantique RFC 7644 §3.5.2 dans `core::patch` (mêmes règles que
        // `patch_user` : état en mémoire, une réécriture avant commit).
        patch::apply_group_ops(&mut state, &ops)?;
        if !ops.is_empty() {
            state.write(&mut tx, id).await?;
            // M6 : audit dans la même transaction que l'écriture.
            audit_write(
                &mut tx,
                "patch",
                "group",
                id,
                Some(serde_json::json!({
                    "displayName": state.display_name,
                    "ops": ops.len(),
                })),
            )
            .await?;
            // A2 : l'annonce part avec l'écriture, dans la même transaction.
            notify(&mut tx, "group", id, "upsert").await?;
        }
        tx.commit().await?;
        tracing::info!(
            resource = "Group", id = %id, operation = "patch", ops = ops.len(),
            "groupe patché"
        );
        dir.get_group(id).await?.ok_or(DirectoryError::NotFound)
    }
