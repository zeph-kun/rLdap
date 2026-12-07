//! Écritures CRUD (M2) : create/replace/delete User et Group, hachage
//! argon2id du mot de passe, traduction des erreurs PostgreSQL, et entrée
//! d'audit d'écriture (M6) journalisée DANS LA MÊME TRANSACTION que
//! l'écriture. La sémantique métier (dédoublonnage des membres, PUT
//! conservant password/active) vit dans le modèle et `core::patch` ; ici,
//! uniquement la persistance.

use crate::directory::Directory;
use crate::error::DirectoryError;
use crate::model::{EnterpriseUser, Group, GroupInput, Name, User, UserInput};
use crate::patch;
use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHasher, SaltString};
use argon2::Argon2;
use serde_json::Value;
use sqlx::types::Json;
use sqlx::PgConnection;
use uuid::Uuid;

use super::PgDirectory;

/// L'allocation `uidNumber`/`gidNumber` par séquence peut heurter des lignes
/// existantes si la séquence a été laissée en arrière (ex. seed insérant des
/// numéros explicites sans appeler `nextval`). Le retry borné consomme la
/// valeur suivante à chaque tentative ; toute autre violation d'unicité
/// sort immédiatement.
const POSIX_ID_ATTEMPTS: usize = 16;

/// Hache un mot de passe en argon2id avec un sel aléatoire (16 octets). Le
/// clair n'est persisté nulle part : seule la chaîne PHC (`$argon2id$...`)
/// l'est, et elle ne ressort jamais du Core.
pub(super) fn hash_password(plain: &str) -> Result<String, DirectoryError> {
    // Sel aléatoire fourni par le rand_core d'argon2 (16 octets par défaut).
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(plain.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|_| DirectoryError::Invalid("hachage du mot de passe impossible".into()))
}

/// Traduit une erreur d'écriture PostgreSQL :
/// - violation d'unicité (23505) → [`DirectoryError::Uniqueness`] avec le
///   nom de la contrainte (`users_user_name_ci`, `groups_display_name_ci`) ;
/// - violation de clé étrangère (23503 : manager ou membre inconnu) →
///   [`DirectoryError::Invalid`] ;
/// - le reste → `Internal` (le détail ne sort jamais du Core).
pub(super) fn map_write_error(err: sqlx::Error) -> DirectoryError {
    if let sqlx::Error::Database(db) = &err {
        if db.is_unique_violation() {
            return DirectoryError::Uniqueness(db.constraint().unwrap_or("?").to_string());
        }
        if db.is_foreign_key_violation() {
            return DirectoryError::Invalid(format!(
                "référence vers une ressource inexistante ({})",
                db.constraint().unwrap_or("?")
            ));
        }
    }
    err.into()
}

/// La collision vient-elle d'un `uidNumber`/`gidNumber` déjà pris (retry) ?
fn is_posix_collision(err: &DirectoryError) -> bool {
    matches!(err, DirectoryError::Uniqueness(c)
        if c.contains("uid_number") || c.contains("gid_number"))
}

/// Attributs d'extension présents dans un `UserInput`/`UserState`.
pub(super) fn enterprise_parts(enterprise: &Option<EnterpriseUser>) -> (Option<String>, Option<String>, Option<Uuid>) {
    match enterprise {
        None => (None, None, None),
        Some(e) => (
            e.employee_number.clone(),
            e.department.clone(),
            e.manager.as_ref().map(|m| m.value),
        ),
    }
}

/// Les trois colonnes `name` d'un `Name` optionnel.
pub(super) fn name_parts(name: &Option<Name>) -> (Option<String>, Option<String>, Option<String>) {
    match name {
        None => (None, None, None),
        Some(n) => (n.formatted.clone(), n.family_name.clone(), n.given_name.clone()),
    }
}

/// Annonce une écriture aux autres instances (A2 : synchronisation temps
/// réel multi-instances). CONTRAT FIGÉ, ne pas modifier : canal
/// `ldap_scim_cache`, payload JSON `{"kind","id","op"}`.
///
/// `pg_notify` DANS la transaction, avec l'audit : une écriture commitée
/// est TOUJOURS annoncée, un rollback n'annonce rien (atomicité). Le
/// payload est un pointeur d'invalidation (id), pas un diff : l'auditeur
/// relit la ligne — quelques dizaines d'octets, très loin de la limite
/// NOTIFY de 8000.
pub(super) async fn notify(
    tx: &mut PgConnection,
    kind: &str,
    id: Uuid,
    op: &str,
) -> Result<(), DirectoryError> {
    let payload = format!(r#"{{"kind":"{kind}","id":"{id}","op":"{op}"}}"#);
    sqlx::query("SELECT pg_notify('ldap_scim_cache', $1)")
        .bind(&payload)
        .execute(&mut *tx)
        .await?;
    Ok(())
}

/// Insère une entrée d'audit d'écriture dans la transaction ouverte.
/// Source `scim`, actor `scim-client` : la vue SCIM est le seul auteur
/// d'écritures (l'annuaire LDAP est en lecture seule, invariant SPEC.md),
/// le Core n'a donc pas besoin qu'on lui passe l'auteur.
pub(super) async fn audit_write(
    tx: &mut PgConnection,
    action: &str,
    resource_type: &str,
    resource_id: Uuid,
    detail: Option<Value>,
) -> Result<(), DirectoryError> {
    sqlx::query(
        "INSERT INTO audit_log (source, actor, action, resource_type, resource_id, detail) \
         VALUES ('scim', 'scim-client', $1, $2, $3, $4)",
    )
    .bind(action)
    .bind(resource_type)
    .bind(resource_id)
    .bind(detail.map(Json))
    .execute(&mut *tx)
    .await?;
    Ok(())
}

    pub(super) async fn create_user(dir: &PgDirectory, input: UserInput) -> Result<User, DirectoryError> {
        let id = Uuid::new_v4();
        let active = input.active.unwrap_or(true);
        let password_hash = match &input.password {
            Some(plain) => Some(hash_password(plain)?),
            None => None,
        };
        let (formatted, family, given) = name_parts(&input.name);
        let (employee_number, department, manager_id) = enterprise_parts(&input.enterprise);
        let emails = Json(input.emails);

        let mut created = false;
        for _ in 0..POSIX_ID_ATTEMPTS {
            // Transaction : attribution POSIX, INSERT et entrée d'audit
            // (M6) sont atomiques ; une collision roule tout back.
            let mut tx = dir.pool.begin().await?;
            // uid_number = nextval('uid_number_seq'), gid_number = même
            // valeur (SPEC.md : attribués par le Core, persistés, stables).
            let (n,): (i32,) = sqlx::query_as("SELECT nextval('uid_number_seq')::int")
                .fetch_one(&mut *tx)
                .await?;
            let result = sqlx::query(
                "INSERT INTO users (id, external_id, user_name, formatted_name, family_name, \
                 given_name, display_name, emails, active, password_hash, employee_number, \
                 department, manager_id, uid_number, gid_number, home_directory) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $14, $15)",
            )
            .bind(id)
            .bind(&input.external_id)
            .bind(&input.user_name)
            .bind(&formatted)
            .bind(&family)
            .bind(&given)
            .bind(&input.display_name)
            .bind(&emails)
            .bind(active)
            .bind(&password_hash)
            .bind(&employee_number)
            .bind(&department)
            .bind(manager_id)
            .bind(n)
            .bind(format!("/home/{}", input.user_name))
            .execute(&mut *tx)
            .await;
            match result {
                Ok(_) => {
                    // M6 : l'audit part avec l'écriture, dans la même
                    // transaction. Aucun secret dans `detail`.
                    audit_write(
                        &mut tx,
                        "create",
                        "user",
                        id,
                        Some(serde_json::json!({ "userName": input.user_name })),
                    )
                    .await?;
                    notify(&mut tx, "user", id, "upsert").await?;
                    tx.commit().await?;
                    created = true;
                    break;
                }
                Err(e) => {
                    let mapped = map_write_error(e);
                    if is_posix_collision(&mapped) {
                        continue; // tx abandonnée => rollback, on retente
                    }
                    return Err(mapped);
                }
            }
        }
        if !created {
            return Err(DirectoryError::Uniqueness(
                "allocation uidNumber impossible".into(),
            ));
        }
        tracing::info!(resource = "User", id = %id, operation = "create", "utilisateur créé");
        dir.get_user(id).await?.ok_or(DirectoryError::NotFound)
    }

    pub(super) async fn replace_user(dir: &PgDirectory, id: Uuid, input: UserInput) -> Result<User, DirectoryError> {
        // RFC 7644 §3.5.1 : tout attribut modifiable omis est effacé, SAUF
        // `password` et `active`, conservés quand ils valent `None` (SPEC M2).
        // Transaction : l'UPDATE et l'entrée d'audit (M6) sont atomiques.
        let mut tx = dir.pool.begin().await?;
        let existing: Option<(bool, Option<String>)> =
            sqlx::query_as("SELECT active, password_hash FROM users WHERE id = $1")
                .bind(id)
                .fetch_optional(&mut *tx)
                .await?;
        let Some((current_active, current_hash)) = existing else {
            return Err(DirectoryError::NotFound); // tx abandonnée => rollback
        };
        let active = input.active.unwrap_or(current_active);
        let password_hash = match &input.password {
            Some(plain) => Some(hash_password(plain)?),
            None => current_hash,
        };
        let (formatted, family, given) = name_parts(&input.name);
        let (employee_number, department, manager_id) = enterprise_parts(&input.enterprise);
        let emails = Json(input.emails);

        let result = sqlx::query(
            "UPDATE users SET external_id = $1, user_name = $2, formatted_name = $3, \
             family_name = $4, given_name = $5, display_name = $6, emails = $7, active = $8, \
             password_hash = $9, employee_number = $10, department = $11, manager_id = $12, \
             updated_at = now() WHERE id = $13",
        )
        .bind(&input.external_id)
        .bind(&input.user_name)
        .bind(&formatted)
        .bind(&family)
        .bind(&given)
        .bind(&input.display_name)
        .bind(&emails)
        .bind(active)
        .bind(&password_hash)
        .bind(&employee_number)
        .bind(&department)
        .bind(manager_id)
        .bind(id)
        .execute(&mut *tx)
        .await;
        match result {
            Ok(r) if r.rows_affected() == 0 => return Err(DirectoryError::NotFound),
            Ok(_) => {}
            Err(e) => return Err(map_write_error(e)),
        }
        // M6 : audit dans la même transaction que l'écriture.
        audit_write(
            &mut tx,
            "replace",
            "user",
            id,
            Some(serde_json::json!({ "userName": input.user_name })),
        )
        .await?;
        notify(&mut tx, "user", id, "upsert").await?;
        tx.commit().await?;
        tracing::info!(resource = "User", id = %id, operation = "replace", "utilisateur remplacé");
        dir.get_user(id).await?.ok_or(DirectoryError::NotFound)
    }

    pub(super) async fn delete_user(dir: &PgDirectory, id: Uuid) -> Result<(), DirectoryError> {
        // Transaction : la suppression (memberships en cascade) et
        // l'entrée d'audit (M6) sont atomiques.
        let mut tx = dir.pool.begin().await?;
        let result = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(map_write_error)?;
        if result.rows_affected() == 0 {
            return Err(DirectoryError::NotFound); // tx abandonnée => rollback
        }
        audit_write(&mut tx, "delete", "user", id, None).await?;
        notify(&mut tx, "user", id, "delete").await?;
        tx.commit().await?;
        tracing::info!(resource = "User", id = %id, operation = "delete", "utilisateur supprimé");
        Ok(())
    }

    pub(super) async fn create_group(dir: &PgDirectory, input: GroupInput) -> Result<Group, DirectoryError> {
        let id = Uuid::new_v4();
        let members = patch::dedup_members(input.members.iter().map(|m| m.value).collect());

        let mut created = false;
        for _ in 0..POSIX_ID_ATTEMPTS {
            let (n,): (i32,) = sqlx::query_as("SELECT nextval('gid_number_seq')::int")
                .fetch_one(&dir.pool)
                .await?;
            // Transaction : le groupe et ses membres sont créés ensemble ;
            // un membre inconnu (FK) invalide la création entière.
            let mut tx = dir.pool.begin().await?;
            let result = sqlx::query(
                "INSERT INTO groups (id, external_id, display_name, gid_number) \
                 VALUES ($1, $2, $3, $4)",
            )
            .bind(id)
            .bind(&input.external_id)
            .bind(&input.display_name)
            .bind(n)
            .execute(&mut *tx)
            .await;
            match result {
                Ok(_) => {
                    for user_id in &members {
                        sqlx::query("INSERT INTO memberships (group_id, user_id) VALUES ($1, $2)")
                            .bind(id)
                            .bind(user_id)
                            .execute(&mut *tx)
                            .await
                            .map_err(map_write_error)?;
                    }
                    // M6 : audit dans la même transaction que la création.
                    audit_write(
                        &mut tx,
                        "create",
                        "group",
                        id,
                        Some(serde_json::json!({ "displayName": input.display_name })),
                    )
                    .await?;
                    notify(&mut tx, "group", id, "upsert").await?;
                    tx.commit().await?;
                    created = true;
                    break;
                }
                Err(e) => {
                    let mapped = map_write_error(e);
                    if is_posix_collision(&mapped) {
                        continue; // tx abandonnée => rollback, on retente
                    }
                    return Err(mapped);
                }
            }
        }
        if !created {
            return Err(DirectoryError::Uniqueness(
                "allocation gidNumber impossible".into(),
            ));
        }
        tracing::info!(resource = "Group", id = %id, operation = "create", "groupe créé");
        dir.get_group(id).await?.ok_or(DirectoryError::NotFound)
    }

    pub(super) async fn replace_group(dir: &PgDirectory, id: Uuid, input: GroupInput) -> Result<Group, DirectoryError> {
        let members = patch::dedup_members(input.members.iter().map(|m| m.value).collect());
        // Transaction : la ligne et la membership exacte sont remplacées
        // ensemble ; un membre inconnu (FK) laisse le groupe inchangé.
        let mut tx = dir.pool.begin().await?;
        let result = sqlx::query(
            "UPDATE groups SET external_id = $1, display_name = $2, updated_at = now() \
             WHERE id = $3",
        )
        .bind(&input.external_id)
        .bind(&input.display_name)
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
        for user_id in &members {
            sqlx::query("INSERT INTO memberships (group_id, user_id) VALUES ($1, $2)")
                .bind(id)
                .bind(user_id)
                .execute(&mut *tx)
                .await
                .map_err(map_write_error)?;
        }
        // M6 : audit dans la même transaction que le remplacement.
        audit_write(
            &mut tx,
            "replace",
            "group",
            id,
            Some(serde_json::json!({ "displayName": input.display_name })),
        )
        .await?;
        notify(&mut tx, "group", id, "upsert").await?;
        tx.commit().await?;
        tracing::info!(resource = "Group", id = %id, operation = "replace", "groupe remplacé");
        dir.get_group(id).await?.ok_or(DirectoryError::NotFound)
    }

    pub(super) async fn delete_group(dir: &PgDirectory, id: Uuid) -> Result<(), DirectoryError> {
        // Transaction : la suppression (memberships en cascade) et
        // l'entrée d'audit (M6) sont atomiques.
        let mut tx = dir.pool.begin().await?;
        let result = sqlx::query("DELETE FROM groups WHERE id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(map_write_error)?;
        if result.rows_affected() == 0 {
            return Err(DirectoryError::NotFound); // tx abandonnée => rollback
        }
        audit_write(&mut tx, "delete", "group", id, None).await?;
        notify(&mut tx, "group", id, "delete").await?;
        tx.commit().await?;
        tracing::info!(resource = "Group", id = %id, operation = "delete", "groupe supprimé");
        Ok(())
    }
