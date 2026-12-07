//! Adapter PostgreSQL du trait [`Directory`].
//!
//! Le SQL n'utilise que des paramètres liés : les noms de tables et de
//! colonnes sont des littéraux dans le code, jamais interpolés. Les erreurs
//! `sqlx` remontent en [`DirectoryError::Internal`] via le `#[from]` déjà en
//! place.

use crate::directory::{Directory, Page, PageReq};
use crate::error::DirectoryError;
use crate::model::{
    Email, EnterpriseUser, Group, GroupRef, ManagerRef, MemberRef, Meta, Name, User,
};
use sqlx::postgres::PgRow;
use sqlx::{PgPool, Row};
use std::collections::HashMap;
use uuid::Uuid;

/// Bornes SQL d'une page : `start_index` base 1 (< 1 => 1), `count <= 0`
/// => `LIMIT 0` (aucun item, le total reste calculé séparément).
fn page_bounds(page: PageReq) -> (i64, i64) {
    let start = page.start_index.max(1);
    let limit = if page.count <= 0 { 0 } else { page.count };
    (limit, start - 1)
}

/// Construit un [`Group`] depuis une ligne de `groups`. `members` est passé
/// par l'appelant : l'appartenance se modifie par `Group.members` et
/// uniquement là (invariant SPEC.md).
fn group_from_row(row: &PgRow, members: Vec<MemberRef>) -> Group {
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
        },
    }
}

/// Colonnes d'un utilisateur, manager inclus (LEFT JOIN : `manager_name`
/// est NULL quand `manager_id` l'est ou vise une ligne absente).
const USER_COLUMNS: &str = "u.id, u.external_id, u.user_name, u.formatted_name, \
     u.family_name, u.given_name, u.display_name, u.emails, u.active, \
     u.employee_number, u.department, u.manager_id, \
     m.user_name AS manager_name, u.created_at, u.updated_at";

/// Construit un [`User`] depuis une ligne de `users` (jointure manager
/// incluse). `groups` est passé par l'appelant : lecture seule, dérivée de
/// `Group.members` (invariant SPEC.md).
fn user_from_row(row: &PgRow, groups: Vec<GroupRef>) -> User {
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
        },
    }
}

pub struct PgDirectory {
    pool: PgPool,
}

impl PgDirectory {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// `User.groups` des utilisateurs d'une page, en une requête groupée.
    /// Un attribut multi-valué omis signifierait « non assigné » (RFC 7643
    /// §2.5) : les listes doivent donc charger les références réelles.
    async fn groups_for_users(
        &self,
        ids: &[Uuid],
    ) -> Result<HashMap<Uuid, Vec<GroupRef>>, DirectoryError> {
        let mut map: HashMap<Uuid, Vec<GroupRef>> = ids.iter().map(|id| (*id, vec![])).collect();
        if ids.is_empty() {
            return Ok(map);
        }
        let rows = sqlx::query(
            "SELECT m.user_id, g.id, g.display_name \
             FROM memberships m JOIN groups g ON g.id = m.group_id \
             WHERE m.user_id = ANY($1) ORDER BY g.display_name",
        )
        .bind(ids)
        .fetch_all(&self.pool)
        .await?;
        for r in &rows {
            map.entry(r.get("user_id")).or_default().push(GroupRef {
                value: r.get("id"),
                display: Some(r.get("display_name")),
                ref_: None,
            });
        }
        Ok(map)
    }

    /// `Group.members` des groupes d'une page, en une requête groupée
    /// (même raison que [`Self::groups_for_users`]).
    async fn members_for_groups(
        &self,
        ids: &[Uuid],
    ) -> Result<HashMap<Uuid, Vec<MemberRef>>, DirectoryError> {
        let mut map: HashMap<Uuid, Vec<MemberRef>> = ids.iter().map(|id| (*id, vec![])).collect();
        if ids.is_empty() {
            return Ok(map);
        }
        let rows = sqlx::query(
            "SELECT m.group_id, u.id, u.user_name \
             FROM memberships m JOIN users u ON u.id = m.user_id \
             WHERE m.group_id = ANY($1) ORDER BY u.user_name",
        )
        .bind(ids)
        .fetch_all(&self.pool)
        .await?;
        for r in &rows {
            map.entry(r.get("group_id")).or_default().push(MemberRef {
                value: r.get("id"),
                display: Some(r.get("user_name")),
                ref_: None,
            });
        }
        Ok(map)
    }
}

#[async_trait::async_trait]
impl Directory for PgDirectory {
    async fn list_users(&self, page: PageReq) -> Result<Page<User>, DirectoryError> {
        let (limit, offset) = page_bounds(page);

        let (total,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM users")
            .fetch_one(&self.pool)
            .await?;

        let rows = sqlx::query(&format!(
            "SELECT {USER_COLUMNS} FROM users u \
             LEFT JOIN users m ON m.id = u.manager_id \
             ORDER BY u.user_name LIMIT $1 OFFSET $2"
        ))
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await?;

        let ids: Vec<Uuid> = rows.iter().map(|r| r.get("id")).collect();
        let groups = self.groups_for_users(&ids).await?;

        Ok(Page {
            total_results: total,
            items: rows
                .iter()
                .map(|r| user_from_row(r, groups.get(&r.get::<Uuid, _>("id")).cloned().unwrap_or_default()))
                .collect(),
        })
    }

    async fn get_user(&self, id: Uuid) -> Result<Option<User>, DirectoryError> {
        let row = sqlx::query(&format!(
            "SELECT {USER_COLUMNS} FROM users u \
             LEFT JOIN users m ON m.id = u.manager_id \
             WHERE u.id = $1"
        ))
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;

        let Some(row) = row else {
            return Ok(None);
        };

        // User.groups : lecture seule, dérivée de Group.members (invariant).
        let groups = sqlx::query(
            "SELECT g.id, g.display_name \
             FROM memberships m JOIN groups g ON g.id = m.group_id \
             WHERE m.user_id = $1 ORDER BY g.display_name",
        )
        .bind(id)
        .fetch_all(&self.pool)
        .await?;
        let groups: Vec<GroupRef> = groups
            .iter()
            .map(|r| GroupRef {
                value: r.get("id"),
                display: Some(r.get("display_name")),
                ref_: None,
            })
            .collect();

        Ok(Some(user_from_row(&row, groups)))
    }

    async fn list_groups(&self, page: PageReq) -> Result<Page<Group>, DirectoryError> {
        let (limit, offset) = page_bounds(page);

        let (total,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM groups")
            .fetch_one(&self.pool)
            .await?;

        let rows = sqlx::query(
            "SELECT id, external_id, display_name, created_at, updated_at \
             FROM groups ORDER BY display_name LIMIT $1 OFFSET $2",
        )
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await?;

        let ids: Vec<Uuid> = rows.iter().map(|r| r.get("id")).collect();
        let members = self.members_for_groups(&ids).await?;

        Ok(Page {
            total_results: total,
            items: rows
                .iter()
                .map(|r| group_from_row(r, members.get(&r.get::<Uuid, _>("id")).cloned().unwrap_or_default()))
                .collect(),
        })
    }

    async fn get_group(&self, id: Uuid) -> Result<Option<Group>, DirectoryError> {
        let row = sqlx::query(
            "SELECT id, external_id, display_name, created_at, updated_at \
             FROM groups WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;

        let Some(row) = row else {
            return Ok(None);
        };

        // Group.members : la seule façon de modifier l'appartenance (invariant).
        let members = sqlx::query(
            "SELECT u.id, u.user_name \
             FROM memberships m JOIN users u ON u.id = m.user_id \
             WHERE m.group_id = $1 ORDER BY u.user_name",
        )
        .bind(id)
        .fetch_all(&self.pool)
        .await?;
        let members: Vec<MemberRef> = members
            .iter()
            .map(|r| MemberRef {
                value: r.get("id"),
                display: Some(r.get("user_name")),
                ref_: None,
            })
            .collect();

        Ok(Some(group_from_row(&row, members)))
    }
}
