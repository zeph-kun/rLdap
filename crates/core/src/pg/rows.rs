//! Mapping lignes PostgreSQL → modèles. `USER_COLUMNS` et les
//! constructeurs `*_from_row` sont le SEUL endroit où une ligne `users` /
//! `groups` devient un [`User`] / [`Group`] ; les chargements groupés
//! (`groups_for_users`, `members_for_groups`) vivent dans `mod.rs`.

use crate::model::{
    Email, EnterpriseUser, Group, GroupRef, ManagerRef, MemberRef, Meta, Name, PosixAccount, User,
};
use sqlx::Row;
use sqlx::postgres::PgRow;
use uuid::Uuid;

/// Construit un [`Group`] depuis une ligne de `groups`. `members` est passé
/// par l'appelant : l'appartenance se modifie par `Group.members` et
/// uniquement là (invariant SPEC.md).
pub(super) fn group_from_row(row: &PgRow, members: Vec<MemberRef>) -> Group {
    Group {
        id: row.get("id"),
        external_id: row.get("external_id"),
        display_name: row.get("display_name"),
        members,
        meta: Meta {
            resource_type: "Group".to_string(),
            created: row.get("created_at"),
            last_modified: row.get("updated_at"),
            location: None,
            version: row.get("version"),
        },
    }
}

/// Colonnes d'un groupe (sans les membres, chargés à part).
pub(super) const GROUP_COLUMNS: &str =
    "g.id, g.external_id, g.display_name, g.created_at, g.updated_at, g.version";

/// Colonnes d'un utilisateur, manager inclus (LEFT JOIN : `manager_name`
/// est NULL quand `manager_id` l'est ou vise une ligne absente).
pub(super) const USER_COLUMNS: &str = "u.id, u.external_id, u.user_name, u.formatted_name, \
     u.family_name, u.given_name, u.display_name, u.emails, u.active, \
     u.employee_number, u.department, u.manager_id, \
     m.user_name AS manager_name, u.created_at, u.updated_at, u.version";

/// Construit un [`User`] depuis une ligne de `users` (jointure manager
/// incluse). `groups` est passé par l'appelant : lecture seule, dérivée de
/// `Group.members` (invariant SPEC.md).
pub(super) fn user_from_row(row: &PgRow, groups: Vec<GroupRef>) -> User {
    let formatted: Option<String> = row.get("formatted_name");
    let family: Option<String> = row.get("family_name");
    let given: Option<String> = row.get("given_name");
    let name = if formatted.is_none() && family.is_none() && given.is_none() {
        None
    } else {
        Some(Name {
            formatted,
            family_name: family,
            given_name: given,
        })
    };

    let employee_number: Option<String> = row.get("employee_number");
    let department: Option<String> = row.get("department");
    let manager_id: Option<Uuid> = row.get("manager_id");
    let manager = manager_id.map(|value| ManagerRef {
        value,
        display: row.get("manager_name"),
    });
    let enterprise = if employee_number.is_none() && department.is_none() && manager.is_none() {
        None
    } else {
        Some(EnterpriseUser {
            employee_number,
            department,
            manager,
        })
    };

    User {
        id: row.get("id"),
        external_id: row.get("external_id"),
        user_name: row.get("user_name"),
        name,
        display_name: row.get("display_name"),
        emails: row.get::<sqlx::types::Json<Vec<Email>>, _>("emails").0,
        active: row.get("active"),
        groups,
        enterprise,
        meta: Meta {
            resource_type: "User".to_string(),
            created: row.get("created_at"),
            last_modified: row.get("updated_at"),
            location: None,
            version: row.get("version"),
        },
    }
}

/// Attributs `posixAccount` d'une ligne `users` (colonnes `uid_number`,
/// `gid_number`, `home_directory`). Attribués par le Core à la création :
/// une ligne sans numéros (seed manuel) n'a rien à exposer.
pub(super) fn posix_from_row(row: &PgRow) -> Option<PosixAccount> {
    let uid_number: Option<i32> = row.get("uid_number");
    let gid_number: Option<i32> = row.get("gid_number");
    match (uid_number, gid_number) {
        (Some(uid), Some(gid)) => Some(PosixAccount {
            uid_number: i64::from(uid),
            gid_number: i64::from(gid),
            home_directory: row.get("home_directory"),
        }),
        _ => None,
    }
}
