//! PATCH (RFC 7644 §3.5.2) côté PostgreSQL : orchestration transaction.
//! La SÉMANTIQUE des opérations vit dans `core::patch` (source de vérité
//! partagée avec le fake) ; ce module hache le mot de passe candidat AVANT
//! la transaction, charge la ligne sous verrou `FOR UPDATE`, applique les
//! opérations, puis réécrit l'état en une seule requête — c'est ce qui
//! rend le PATCH atomique (toute erreur roule la transaction back).

use crate::directory::Directory;
use crate::error::DirectoryError;
use crate::filter::AttrPath;
use crate::model::{Email, Group, Name, PatchOp, User};
use crate::patch::{self, GroupState, PasswordChange, UserState};
use serde_json::Value;
use sqlx::postgres::PgRow;
use sqlx::types::Json;
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use super::PgDirectory;
use super::write::{
    BUMP, audit_write, hash_password, load_members, map_write_error, name_parts, notify,
    write_members_delta,
};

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

/// `path` qui vise le mot de passe (`password`, sans sous-attribut ni
/// filtre de valeur : toute autre forme est refusée par `core::patch`).
fn is_password_path(p: &AttrPath) -> bool {
    p.attr == "password" && p.sub_attr.is_none() && p.value_filter.is_none()
}

/// Mot de passe en clair que les opérations poseront si elles réussissent,
/// repéré AVANT la transaction pour hacher hors de toute connexion.
///
/// Suit les deux entrées de `core::patch` qui touchent au mot de passe :
/// la clé `password` (insensible à la casse) d'un objet partiel sans
/// `path`, et un `path` `password`. La dernière opération l'emporte, un
/// `remove` l'annule — comme `apply_user_ops`. Une valeur non textuelle
/// ne donne pas de candidat : `core::patch` refusera l'opération.
fn password_candidate(ops: &[PatchOp]) -> Option<&str> {
    let mut candidate = None;
    for op in ops {
        match op {
            PatchOp::Add { path: None, value } | PatchOp::Replace { path: None, value } => {
                if let Value::Object(map) = value {
                    for (key, v) in map {
                        if key.eq_ignore_ascii_case("password") {
                            candidate = v.as_str();
                        }
                    }
                }
            }
            PatchOp::Add {
                path: Some(p),
                value,
            }
            | PatchOp::Replace {
                path: Some(p),
                value,
            } if is_password_path(p) => candidate = value.as_str(),
            PatchOp::Remove { path: Some(p) } if is_password_path(p) => candidate = None,
            _ => {}
        }
    }
    candidate
}

/// Traduit l'effet des opérations sur le mot de passe vers la colonne
/// `password_hash`. Le hash du candidat a été calculé avant la
/// transaction (`prehashed` : clair candidat, hash) ; aucun KDF ici.
fn password_hash_of(
    change: &PasswordChange,
    current: Option<String>,
    prehashed: Option<(&str, String)>,
) -> Result<Option<String>, DirectoryError> {
    Ok(match change {
        PasswordChange::Unchanged => current,
        PasswordChange::Removed => None,
        PasswordChange::Set(plain) => match prehashed {
            Some((candidate, hash)) if candidate == plain => Some(hash),
            // Impossible tant que `password_candidate` suit `core::patch`
            // (test unitaire ci-dessous) : refuser plutôt que hacher sous
            // verrou ou écrire un hash qui ne correspond pas.
            _ => {
                return Err(DirectoryError::Invalid(
                    "password : opération PATCH non prise en charge".into(),
                ));
            }
        },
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
        let result = sqlx::query(&format!(
            "UPDATE users SET external_id = $1, user_name = $2, formatted_name = $3, \
             family_name = $4, given_name = $5, display_name = $6, emails = $7, active = $8, \
             password_hash = $9, employee_number = $10, department = $11, manager_id = $12, \
             {BUMP} WHERE id = $13"
        ))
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
    /// Écrit l'état final : ligne du groupe (version incrémentée), puis
    /// l'appartenance par delta depuis `current` (les membres lus sous le
    /// verrou de la ligne).
    async fn write(
        &self,
        tx: &mut PgConnection,
        id: Uuid,
        current: &[Uuid],
    ) -> Result<(), DirectoryError> {
        let result = sqlx::query(&format!(
            "UPDATE groups SET external_id = $1, display_name = $2, {BUMP} WHERE id = $3"
        ))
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
        write_members_delta(tx, id, current, &self.members).await
    }
}

pub(super) async fn patch_user(
    dir: &PgDirectory,
    id: Uuid,
    ops: Vec<PatchOp>,
) -> Result<User, DirectoryError> {
    // Hachage AVANT `BEGIN` : aucune connexion ni verrou n'est tenu
    // pendant le KDF.
    let prehashed = match password_candidate(&ops) {
        Some(plain) => Some((plain, hash_password(dir, plain).await?)),
        None => None,
    };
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
        let password_hash = password_hash_of(&state.password, current_hash, prehashed)?;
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

pub(super) async fn patch_group(
    dir: &PgDirectory,
    id: Uuid,
    ops: Vec<PatchOp>,
) -> Result<Group, DirectoryError> {
    // Atomique comme patch_user : FOR UPDATE, état en mémoire, une seule
    // réécriture (ligne + delta d'appartenance) avant commit.
    let mut tx = dir.pool.begin().await?;
    let row = sqlx::query("SELECT external_id, display_name FROM groups WHERE id = $1 FOR UPDATE")
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
    let Some(row) = row else {
        return Err(DirectoryError::NotFound);
    };
    let current = load_members(&mut tx, id).await?;
    let mut state = GroupState {
        external_id: row.get("external_id"),
        display_name: row.get("display_name"),
        members: current.clone(),
    };
    // Sémantique RFC 7644 §3.5.2 dans `core::patch` (mêmes règles que
    // `patch_user` : état en mémoire, une réécriture avant commit).
    patch::apply_group_ops(&mut state, &ops)?;
    if !ops.is_empty() {
        state.write(&mut tx, id, &current).await?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn path(attr: &str) -> Option<AttrPath> {
        Some(AttrPath {
            attr: attr.to_ascii_lowercase(),
            sub_attr: None,
            value_filter: None,
        })
    }

    fn blank_state() -> UserState {
        UserState {
            external_id: None,
            user_name: "u".into(),
            name: None,
            display_name: None,
            emails: vec![],
            active: true,
            password: PasswordChange::Unchanged,
            employee_number: None,
            department: None,
            manager_id: None,
        }
    }

    /// Le candidat repéré avant la transaction est EXACTEMENT le mot de
    /// passe que `core::patch` pose : sinon `password_hash_of` refuserait
    /// un PATCH valide.
    #[test]
    fn le_candidat_suit_la_semantique_de_core_patch() {
        let cases: Vec<Vec<PatchOp>> = vec![
            vec![],
            vec![PatchOp::Replace {
                path: path("password"),
                value: json!("p1"),
            }],
            vec![PatchOp::Add {
                path: None,
                value: json!({ "Password": "p2", "displayName": "x" }),
            }],
            vec![
                PatchOp::Replace {
                    path: path("password"),
                    value: json!("p1"),
                },
                PatchOp::Remove {
                    path: path("password"),
                },
            ],
            vec![
                PatchOp::Remove {
                    path: path("password"),
                },
                PatchOp::Replace {
                    path: None,
                    value: json!({ "PASSWORD": "p3" }),
                },
            ],
            vec![
                PatchOp::Replace {
                    path: path("password"),
                    value: json!("p1"),
                },
                PatchOp::Replace {
                    path: path("displayName"),
                    value: json!("y"),
                },
            ],
        ];
        for ops in cases {
            let mut state = blank_state();
            patch::apply_user_ops(&mut state, &ops).expect("opérations valides");
            let expected = match &state.password {
                PasswordChange::Set(plain) => Some(plain.as_str()),
                _ => None,
            };
            assert_eq!(password_candidate(&ops), expected, "{ops:?}");
        }
    }
}
