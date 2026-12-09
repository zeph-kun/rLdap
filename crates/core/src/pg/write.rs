//! Écritures CRUD (M2) : create/replace/delete User et Group, hachage
//! argon2id du mot de passe, traduction des erreurs PostgreSQL, et entrée
//! d'audit d'écriture (M6) journalisée DANS LA MÊME TRANSACTION que
//! l'écriture. La sémantique métier (dédoublonnage des membres, PUT
//! conservant password/active) vit dans le modèle et `core::patch` ; ici,
//! uniquement la persistance.
//!
//! Règles communes à toutes les écritures (migration 0005) :
//! - chaque ligne écrite reçoit [`BUMP`] : `version + 1` (strictement
//!   croissante sous le verrou de ligne), `change_xid` (filigrane du
//!   resync incrémental, `pg/sync.rs`) et `updated_at` ; un changement
//!   d'appartenance incrémente la version du GROUPE (l'appartenance vit
//!   côté groupe ; `User.groups` est dérivé et ne compte pas) ;
//! - le mot de passe est haché AVANT `BEGIN` : aucune connexion ni
//!   transaction n'est tenue pendant le KDF ;
//! - l'appartenance s'écrit par DELTA, en tableaux (un `INSERT` et un
//!   `DELETE` au plus, quelle que soit la taille du groupe) ;
//! - une suppression laisse une pierre tombale (`directory_tombstones`).

use std::collections::HashSet;

use crate::actor;
use crate::directory::Directory;
use crate::error::DirectoryError;
use crate::kdf::Kdf;
use crate::model::{EnterpriseUser, Group, GroupInput, Name, User, UserInput};
use crate::patch;
use serde_json::Value;
use sqlx::PgConnection;
use sqlx::types::Json;
use uuid::Uuid;

use super::PgDirectory;

/// L'allocation `uidNumber`/`gidNumber` par séquence peut heurter des lignes
/// existantes si la séquence a été laissée en arrière (ex. seed insérant des
/// numéros explicites sans appeler `nextval`). Le retry borné consomme la
/// valeur suivante à chaque tentative ; toute autre violation d'unicité
/// sort immédiatement.
const POSIX_ID_ATTEMPTS: usize = 16;

/// Fragment `SET` commun à toute écriture d'une ligne `users`/`groups` :
/// la version croît de 1 (le verrou de ligne la rend strictement
/// monotone dans l'ordre des commits), `change_xid` reçoit le xid de la
/// transaction (le resync incrémental relira la ligne), `updated_at`
/// donne `meta.lastModified`.
pub(super) const BUMP: &str =
    "version = version + 1, change_xid = pg_current_xact_id(), updated_at = now()";

/// Hache un mot de passe en argon2id avec un sel aléatoire (16 octets), par
/// le KDF de l'adapter (A2) : le calcul s'exécute sur le pool bloquant
/// borné, jamais sur un worker du runtime. Le clair n'est persisté nulle
/// part : seule la chaîne PHC (`$argon2id$...`) l'est, et elle ne ressort
/// jamais du Core.
pub(super) async fn hash_password(
    dir: &PgDirectory,
    plain: &str,
) -> Result<String, DirectoryError> {
    dir.kdf
        .hash(plain)
        .await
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
/// Fait avancer une séquence POSIX au moins jusqu'à `used` : les
/// attributions suivantes ne rencontrent pas un identifiant importé.
/// `setval` n'est pas transactionnel, et ne recule jamais ici.
async fn advance_sequence(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    sequence: &str,
    used: i32,
) -> Result<(), DirectoryError> {
    // Nom de séquence : littéral du code appelant, jamais une entrée.
    let (_,): (i64,) = sqlx::query_as(&format!(
        "SELECT setval('{sequence}', GREATEST((SELECT last_value FROM {sequence}), $1))"
    ))
    .bind(i64::from(used))
    .fetch_one(&mut **tx)
    .await?;
    Ok(())
}

fn is_posix_collision(err: &DirectoryError) -> bool {
    matches!(err, DirectoryError::Uniqueness(c)
        if c.contains("uid_number") || c.contains("gid_number"))
}

/// Attributs d'extension présents dans un `UserInput`/`UserState`.
pub(super) fn enterprise_parts(
    enterprise: &Option<EnterpriseUser>,
) -> (Option<String>, Option<String>, Option<Uuid>) {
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
        Some(n) => (
            n.formatted.clone(),
            n.family_name.clone(),
            n.given_name.clone(),
        ),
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
/// Source et auteur : l'acteur ambiant ([`actor::current`]), posé par la
/// vue autour de la requête ; à défaut, `scim` / `scim-client`.
pub(super) async fn audit_write(
    tx: &mut PgConnection,
    action: &str,
    resource_type: &str,
    resource_id: Uuid,
    detail: Option<Value>,
) -> Result<(), DirectoryError> {
    let actor = actor::current();
    sqlx::query(
        "INSERT INTO audit_log (source, actor, action, resource_type, resource_id, detail) \
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(actor.source.as_str())
    .bind(&actor.name)
    .bind(action)
    .bind(resource_type)
    .bind(resource_id)
    .bind(detail.map(Json))
    .execute(&mut *tx)
    .await?;
    Ok(())
}

/// Membres actuels d'un groupe. À appeler sous le verrou de la ligne du
/// groupe : tout écrivain d'appartenance prend ce verrou d'abord, la
/// liste lue ne peut donc pas changer avant le commit.
pub(super) async fn load_members(
    tx: &mut PgConnection,
    group_id: Uuid,
) -> Result<Vec<Uuid>, DirectoryError> {
    // Un seul tableau plutôt qu'une ligne par membre : sur un groupe de
    // 100 000 membres, c'est le décodage des lignes qui coûte.
    Ok(
        sqlx::query_scalar("SELECT ARRAY(SELECT user_id FROM memberships WHERE group_id = $1)")
            .bind(group_id)
            .fetch_one(&mut *tx)
            .await?,
    )
}

/// Ajoute des membres en UNE requête (tableau `uuid[]`). Un membre déjà
/// présent est ignoré ; un membre inconnu viole la clé étrangère et
/// devient [`DirectoryError::Invalid`] (la transaction entière roule back).
async fn add_members(
    tx: &mut PgConnection,
    group_id: Uuid,
    user_ids: &[Uuid],
) -> Result<(), DirectoryError> {
    if user_ids.is_empty() {
        return Ok(());
    }
    sqlx::query(
        "INSERT INTO memberships (group_id, user_id) \
         SELECT $1, unnest($2::uuid[]) ON CONFLICT DO NOTHING",
    )
    .bind(group_id)
    .bind(user_ids)
    .execute(&mut *tx)
    .await
    .map_err(map_write_error)?;
    Ok(())
}

/// Écrit le passage de `current` à `desired` par delta, calculé avec des
/// `HashSet` (linéaire) : un `DELETE … = ANY` pour les retraits, un
/// `INSERT … unnest` pour les ajouts. Ajouter un membre à un groupe de
/// 100 000 membres écrit une ligne, pas 100 000.
pub(super) async fn write_members_delta(
    tx: &mut PgConnection,
    group_id: Uuid,
    current: &[Uuid],
    desired: &[Uuid],
) -> Result<(), DirectoryError> {
    let current_set: HashSet<Uuid> = current.iter().copied().collect();
    let desired_set: HashSet<Uuid> = desired.iter().copied().collect();
    let removed: Vec<Uuid> = current_set.difference(&desired_set).copied().collect();
    let added: Vec<Uuid> = desired_set.difference(&current_set).copied().collect();
    if !removed.is_empty() {
        sqlx::query("DELETE FROM memberships WHERE group_id = $1 AND user_id = ANY($2)")
            .bind(group_id)
            .bind(&removed)
            .execute(&mut *tx)
            .await?;
    }
    add_members(tx, group_id, &added).await
}

/// Pierre tombale d'une suppression, dans la transaction qui supprime :
/// le resync incrémental n'a plus de ligne à relire, il lit cette trace.
/// Un id déjà enterré (recréé puis resupprimé) reprend le xid courant.
async fn tombstone(tx: &mut PgConnection, kind: &str, id: Uuid) -> Result<(), DirectoryError> {
    sqlx::query(
        "INSERT INTO directory_tombstones (kind, id) VALUES ($1, $2) \
         ON CONFLICT (kind, id) DO UPDATE \
         SET change_xid = pg_current_xact_id(), deleted_at = now()",
    )
    .bind(kind)
    .bind(id)
    .execute(&mut *tx)
    .await?;
    Ok(())
}

pub(super) async fn create_user(
    dir: &PgDirectory,
    input: UserInput,
) -> Result<User, DirectoryError> {
    let id = Uuid::new_v4();
    let active = input.active.unwrap_or(true);
    // Hachage AVANT toute transaction : le KDF ne tient ni connexion ni
    // verrou.
    let password_hash = match (&input.password, &input.imported_hash) {
        (Some(_), Some(_)) => {
            return Err(DirectoryError::Invalid(
                "password et hash importé s'excluent".into(),
            ));
        }
        (Some(plain), None) => Some(hash_password(dir, plain).await?),
        // Stocké tel quel : re-haché au premier bind réussi.
        (None, Some(stored)) if Kdf::accepts_stored(stored) => Some(stored.clone()),
        (None, Some(_)) => {
            return Err(DirectoryError::Invalid(
                "hash importé d'un schéma non pris en charge".into(),
            ));
        }
        (None, None) => None,
    };
    let (formatted, family, given) = name_parts(&input.name);
    let (employee_number, department, manager_id) = enterprise_parts(&input.enterprise);
    let emails = Json(input.emails);
    // Import : identifiants repris tels quels, une collision est une
    // erreur (rien à retenter).
    let explicit = input.posix.clone();

    let mut created = false;
    for _ in 0..POSIX_ID_ATTEMPTS {
        // Transaction : attribution POSIX, INSERT et entrée d'audit
        // (M6) sont atomiques ; une collision roule tout back.
        let mut tx = dir.pool.begin().await?;
        // uid_number = nextval('uid_number_seq'), gid_number = même
        // valeur (SPEC.md : attribués par le Core, persistés, stables).
        let (uid, gid, home) = match &explicit {
            Some(posix) => (
                posix.uid_number,
                posix.gid_number.unwrap_or(posix.uid_number),
                posix
                    .home_directory
                    .clone()
                    .unwrap_or_else(|| format!("/home/{}", input.user_name)),
            ),
            None => {
                let (n,): (i32,) = sqlx::query_as("SELECT nextval('uid_number_seq')::int")
                    .fetch_one(&mut *tx)
                    .await?;
                (n, n, format!("/home/{}", input.user_name))
            }
        };
        // `version` (1) et `change_xid` (xid courant) : valeurs par défaut.
        let result = sqlx::query(
            "INSERT INTO users (id, external_id, user_name, formatted_name, family_name, \
                 given_name, display_name, emails, active, password_hash, employee_number, \
                 department, manager_id, uid_number, gid_number, home_directory) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)",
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
        .bind(uid)
        .bind(gid)
        .bind(home)
        .execute(&mut *tx)
        .await;
        match result {
            Ok(_) => {
                if explicit.is_some() {
                    advance_sequence(&mut tx, "uid_number_seq", uid).await?;
                    advance_sequence(&mut tx, "gid_number_seq", gid).await?;
                }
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
                if is_posix_collision(&mapped) && explicit.is_none() {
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

pub(super) async fn replace_user(
    dir: &PgDirectory,
    id: Uuid,
    input: UserInput,
) -> Result<User, DirectoryError> {
    // RFC 7644 §3.5.1 : tout attribut modifiable omis est effacé, SAUF
    // `password` et `active`, conservés quand ils valent `None` (SPEC M2).
    // Hachage AVANT `BEGIN` : le KDF ne tient ni connexion ni verrou.
    let password_hash = match &input.password {
        Some(plain) => Some(hash_password(dir, plain).await?),
        None => None,
    };
    let (formatted, family, given) = name_parts(&input.name);
    let (employee_number, department, manager_id) = enterprise_parts(&input.enterprise);
    let emails = Json(input.emails);

    // Une seule requête, sans lecture préalable : la conservation de
    // `active` et du hash (`COALESCE`) est évaluée SOUS le verrou de
    // ligne que prend l'UPDATE. Un PUT concurrent attend le premier, puis
    // READ COMMITTED réévalue la ligne commitée : aucune mise à jour
    // perdue (l'ancien code lisait le hash sans verrou, puis le
    // réécrivait). Transaction : l'UPDATE et l'audit (M6) sont atomiques.
    let mut tx = dir.pool.begin().await?;
    let result = sqlx::query(&format!(
        "UPDATE users SET external_id = $1, user_name = $2, formatted_name = $3, \
             family_name = $4, given_name = $5, display_name = $6, emails = $7, \
             active = COALESCE($8, active), password_hash = COALESCE($9, password_hash), \
             employee_number = $10, department = $11, manager_id = $12, {BUMP} \
         WHERE id = $13"
    ))
    .bind(&input.external_id)
    .bind(&input.user_name)
    .bind(&formatted)
    .bind(&family)
    .bind(&given)
    .bind(&input.display_name)
    .bind(&emails)
    .bind(input.active)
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
    // Transaction : la suppression, ses effets sur les lignes voisines,
    // la pierre tombale et l'audit (M6) sont atomiques.
    let mut tx = dir.pool.begin().await?;
    // 1. Verrou de l'utilisateur D'ABORD : une insertion concurrente de
    //    membre (contrôle de clé étrangère, FOR KEY SHARE) attend ce
    //    commit puis échoue proprement ; la liste des groupes lue à
    //    l'étape 2 est donc complète.
    let found: Option<i32> = sqlx::query_scalar("SELECT 1 FROM users WHERE id = $1 FOR UPDATE")
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
    if found.is_none() {
        return Err(DirectoryError::NotFound); // tx abandonnée => rollback
    }
    // 2. La cascade retire l'utilisateur de ses groupes : c'est un
    //    changement d'appartenance, la version de chaque groupe croît.
    //    Verrous pris dans l'ordre des ids : deux suppressions
    //    concurrentes qui partagent des groupes ne s'interbloquent pas.
    sqlx::query(&format!(
        "UPDATE groups SET {BUMP} WHERE id IN ( \
             SELECT g.id FROM groups g JOIN memberships m ON m.group_id = g.id \
             WHERE m.user_id = $1 ORDER BY g.id FOR UPDATE OF g)"
    ))
    .bind(id)
    .execute(&mut *tx)
    .await?;
    // 3. Les personnes encadrées perdent leur manager : `ON DELETE SET
    //    NULL` le ferait sans toucher leur version, on l'écrit donc ici.
    sqlx::query(&format!(
        "UPDATE users SET manager_id = NULL, {BUMP} WHERE manager_id = $1"
    ))
    .bind(id)
    .execute(&mut *tx)
    .await?;
    // 4. Suppression (memberships en cascade), pierre tombale, audit.
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(map_write_error)?;
    tombstone(&mut tx, "user", id).await?;
    audit_write(&mut tx, "delete", "user", id, None).await?;
    notify(&mut tx, "user", id, "delete").await?;
    tx.commit().await?;
    tracing::info!(resource = "User", id = %id, operation = "delete", "utilisateur supprimé");
    Ok(())
}

pub(super) async fn create_group(
    dir: &PgDirectory,
    input: GroupInput,
) -> Result<Group, DirectoryError> {
    let id = Uuid::new_v4();
    let members = patch::dedup_members(input.members.iter().map(|m| m.value).collect());

    let mut created = false;
    for _ in 0..POSIX_ID_ATTEMPTS {
        // Transaction : gidNumber, groupe, membres et audit ensemble ; un
        // membre inconnu (FK) invalide la création entière.
        let mut tx = dir.pool.begin().await?;
        let n = match input.gid_number {
            Some(gid) => gid,
            None => {
                let (n,): (i32,) = sqlx::query_as("SELECT nextval('gid_number_seq')::int")
                    .fetch_one(&mut *tx)
                    .await?;
                n
            }
        };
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
                if input.gid_number.is_some() {
                    advance_sequence(&mut tx, "gid_number_seq", n).await?;
                }
                // Tous les membres en UN seul INSERT.
                add_members(&mut tx, id, &members).await?;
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
                if is_posix_collision(&mapped) && input.gid_number.is_none() {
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

pub(super) async fn replace_group(
    dir: &PgDirectory,
    id: Uuid,
    input: GroupInput,
) -> Result<Group, DirectoryError> {
    let desired = patch::dedup_members(input.members.iter().map(|m| m.value).collect());
    // Transaction : la ligne et l'appartenance exacte sont remplacées
    // ensemble ; un membre inconnu (FK) laisse le groupe inchangé.
    let mut tx = dir.pool.begin().await?;
    // L'UPDATE verrouille la ligne du groupe AVANT la lecture des membres
    // (l'effet d'un `SELECT … FOR UPDATE`, un aller-retour de moins) :
    // deux PUT concurrents se sérialisent, le second calcule son delta
    // sur l'appartenance commitée par le premier.
    let result = sqlx::query(&format!(
        "UPDATE groups SET external_id = $1, display_name = $2, {BUMP} WHERE id = $3"
    ))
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
    let current = load_members(&mut tx, id).await?;
    write_members_delta(&mut tx, id, &current, &desired).await?;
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
    // Transaction : la suppression (memberships en cascade), la pierre
    // tombale et l'entrée d'audit (M6) sont atomiques.
    let mut tx = dir.pool.begin().await?;
    let result = sqlx::query("DELETE FROM groups WHERE id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(map_write_error)?;
    if result.rows_affected() == 0 {
        return Err(DirectoryError::NotFound); // tx abandonnée => rollback
    }
    // `User.groups` est dérivé : les membres perdent ce groupe sans que
    // leur version change ; la pierre tombale suffit au resync.
    tombstone(&mut tx, "group", id).await?;
    audit_write(&mut tx, "delete", "group", id, None).await?;
    notify(&mut tx, "group", id, "delete").await?;
    tx.commit().await?;
    tracing::info!(resource = "Group", id = %id, operation = "delete", "groupe supprimé");
    Ok(())
}
