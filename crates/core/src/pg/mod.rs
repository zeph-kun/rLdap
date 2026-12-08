//! Adapter PostgreSQL du trait [`Directory`].
//!
//! Le SQL n'utilise que des paramètres liés : les noms de tables et de
//! colonnes sont des littéraux dans le code, jamais interpolés. Les erreurs
//! `sqlx` remontent en [`DirectoryError::Internal`] via le `#[from]` déjà en
//! place.
//!
//! Découpage : `rows` (mapping de lignes), `write` (CRUD + audit
//! d'écriture), `patch` (orchestration PATCH), `bind` (vérification des
//! mots de passe LDAP via `crate::kdf`), `audit` (audit des binds, écrit
//! par `crate::audit_sink`, et rétention partitionnée). Les sémantiques métier
//! (PATCH, filtres) vivent dans `core::patch` et `core::filter` ; ce
//! répertoire ne contient que la persistance. L'implémentation du trait
//! [`Directory`] ci-dessous est une table de délégation fine : les
//! lectures vivent ici (mapping via `rows`), chaque écriture/bind/audit
//! délègue à son module.

mod audit;
mod bind;
mod patch;
mod rows;
mod write;

use crate::audit_sink::{AuditSink, AuditSinkConfig};
use crate::directory::{Directory, Page, PageReq};
use crate::error::DirectoryError;
use crate::filter::ScimFilter;
use crate::kdf::Kdf;
use crate::model::{Group, GroupRef, MemberRef, PosixAccount, User};
use sqlx::{PgPool, Row};
use std::collections::HashMap;
use uuid::Uuid;

use rows::{USER_COLUMNS, group_from_row, user_from_row};

/// Bornes SQL d'une page : `start_index` base 1 (< 1 => 1), `count <= 0`
/// => `LIMIT 0` (aucun item, le total reste calculé séparément).
fn page_bounds(page: PageReq) -> (i64, i64) {
    let start = page.start_index.max(1);
    let limit = if page.count <= 0 { 0 } else { page.count };
    (limit, start - 1)
}

/// Lie les valeurs d'un filtre compilé à une requête, dans l'ordre des
/// placeholders `$N` générés par le compilateur.
fn bind_all<'q>(
    mut query: sqlx::query::Query<'q, sqlx::Postgres, sqlx::postgres::PgArguments>,
    binds: &'q [crate::filter::SqlBind],
) -> sqlx::query::Query<'q, sqlx::Postgres, sqlx::postgres::PgArguments> {
    for bind in binds {
        query = match bind {
            crate::filter::SqlBind::Text(value) => query.bind(value),
            crate::filter::SqlBind::Bool(value) => query.bind(value),
        };
    }
    query
}

pub struct PgDirectory {
    pool: PgPool,
    /// A2 : hachage et vérification des mots de passe, hors des workers
    /// du runtime (pool bloquant borné).
    kdf: Kdf,
    /// A2 (R1) : audit des binds, écrit par lots en tâche de fond.
    audit: AuditSink,
}

impl PgDirectory {
    /// Adapter avec les défauts : KDF argon2id (m = 19 MiB, t = 2, p = 1)
    /// et écrivain d'audit sur le même pool.
    pub fn new(pool: PgPool) -> Self {
        let audit = AuditSink::new(pool.clone(), AuditSinkConfig::default());
        Self::with_parts(pool, Kdf::default(), audit)
    }

    /// Adapter avec un KDF et un écrivain d'audit fournis : le binaire
    /// garde un clone de l'écrivain pour le vider à l'arrêt, les tests y
    /// injectent un KDF instrumenté ou des délais courts.
    pub fn with_parts(pool: PgPool, kdf: Kdf, audit: AuditSink) -> Self {
        Self { pool, kdf, audit }
    }

    pub fn kdf(&self) -> &Kdf {
        &self.kdf
    }

    pub fn audit_sink(&self) -> &AuditSink {
        &self.audit
    }

    /// Attend que tous les audits de bind acceptés jusqu'ici soient écrits.
    pub async fn flush_audit(&self) {
        self.audit.flush().await;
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
                .map(|r| {
                    user_from_row(
                        r,
                        groups
                            .get(&r.get::<Uuid, _>("id"))
                            .cloned()
                            .unwrap_or_default(),
                    )
                })
                .collect(),
        })
    }

    /// Liste les utilisateurs selon un filtre compilé (paramètres liés
    /// uniquement, clause issue de la liste blanche du compilateur).
    async fn list_users_filtered(
        &self,
        filter: &ScimFilter,
        page: PageReq,
    ) -> Result<Page<User>, DirectoryError> {
        let (limit, offset) = page_bounds(page);

        let mut binds = Vec::new();
        let clause = crate::filter::compile_user_filter(filter, &mut binds)?;

        let count_row = bind_all(
            sqlx::query(&format!("SELECT COUNT(*) FROM users u WHERE {clause}")),
            &binds,
        )
        .fetch_one(&self.pool)
        .await?;
        let total: i64 = count_row.get(0);

        let rows = bind_all(
            sqlx::query(&format!(
                "SELECT {USER_COLUMNS} FROM users u \
                 LEFT JOIN users m ON m.id = u.manager_id \
                 WHERE {clause} \
                 ORDER BY u.user_name LIMIT ${} OFFSET ${}",
                binds.len() + 1,
                binds.len() + 2
            )),
            &binds,
        )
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
                .map(|r| {
                    user_from_row(
                        r,
                        groups
                            .get(&r.get::<Uuid, _>("id"))
                            .cloned()
                            .unwrap_or_default(),
                    )
                })
                .collect(),
        })
    }

    async fn list_groups_filtered(
        &self,
        filter: &ScimFilter,
        page: PageReq,
    ) -> Result<Page<Group>, DirectoryError> {
        let (limit, offset) = page_bounds(page);

        let mut binds = Vec::new();
        let clause = crate::filter::compile_group_filter(filter, &mut binds)?;

        let count_row = bind_all(
            sqlx::query(&format!("SELECT COUNT(*) FROM groups g WHERE {clause}")),
            &binds,
        )
        .fetch_one(&self.pool)
        .await?;
        let total: i64 = count_row.get(0);

        let rows = bind_all(
            sqlx::query(&format!(
                "SELECT id, external_id, display_name, created_at, updated_at \
                 FROM groups g WHERE {clause} \
                 ORDER BY g.display_name LIMIT ${} OFFSET ${}",
                binds.len() + 1,
                binds.len() + 2
            )),
            &binds,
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
                .map(|r| {
                    group_from_row(
                        r,
                        members
                            .get(&r.get::<Uuid, _>("id"))
                            .cloned()
                            .unwrap_or_default(),
                    )
                })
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
                .map(|r| {
                    group_from_row(
                        r,
                        members
                            .get(&r.get::<Uuid, _>("id"))
                            .cloned()
                            .unwrap_or_default(),
                    )
                })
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

    async fn get_user_by_user_name(&self, user_name: &str) -> Result<Option<User>, DirectoryError> {
        // `userName` unique insensible à la casse (invariant) : lower() = lower($1).
        let row = sqlx::query(&format!(
            "SELECT {USER_COLUMNS} FROM users u \
             LEFT JOIN users m ON m.id = u.manager_id \
             WHERE lower(u.user_name) = lower($1)"
        ))
        .bind(user_name)
        .fetch_optional(&self.pool)
        .await?;

        let Some(row) = row else {
            return Ok(None);
        };
        let id: Uuid = row.get("id");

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

    async fn get_posix_account(&self, id: Uuid) -> Result<Option<PosixAccount>, DirectoryError> {
        let row =
            sqlx::query("SELECT uid_number, gid_number, home_directory FROM users WHERE id = $1")
                .bind(id)
                .fetch_optional(&self.pool)
                .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        // Attributs POSIX attribués par le Core à la création : si la ligne
        // n'en a pas (seed manuel sans numéros), il n'y a rien à exposer.
        let uid_number: Option<i32> = row.get("uid_number");
        let gid_number: Option<i32> = row.get("gid_number");
        Ok(match (uid_number, gid_number) {
            (Some(uid), Some(gid)) => Some(PosixAccount {
                uid_number: i64::from(uid),
                gid_number: i64::from(gid),
                home_directory: row.get("home_directory"),
            }),
            _ => None,
        })
    }

    async fn get_group_gid_number(&self, id: Uuid) -> Result<Option<i64>, DirectoryError> {
        let row: Option<(Option<i32>,)> =
            sqlx::query_as("SELECT gid_number FROM groups WHERE id = $1")
                .bind(id)
                .fetch_optional(&self.pool)
                .await?;
        Ok(row.and_then(|(gid,)| gid.map(i64::from)))
    }

    async fn get_posix_accounts(
        &self,
        ids: &[Uuid],
    ) -> Result<HashMap<Uuid, PosixAccount>, DirectoryError> {
        if ids.is_empty() {
            return Ok(HashMap::new());
        }
        let rows = sqlx::query(
            "SELECT id, uid_number, gid_number, home_directory \
             FROM users WHERE id = ANY($1)",
        )
        .bind(ids)
        .fetch_all(&self.pool)
        .await?;
        let mut map = HashMap::with_capacity(rows.len());
        for row in &rows {
            let uid_number: Option<i32> = row.get("uid_number");
            let gid_number: Option<i32> = row.get("gid_number");
            if let (Some(uid), Some(gid)) = (uid_number, gid_number) {
                map.insert(
                    row.get("id"),
                    PosixAccount {
                        uid_number: i64::from(uid),
                        gid_number: i64::from(gid),
                        home_directory: row.get("home_directory"),
                    },
                );
            }
        }
        Ok(map)
    }

    async fn get_group_gid_numbers(
        &self,
        ids: &[Uuid],
    ) -> Result<HashMap<Uuid, i64>, DirectoryError> {
        if ids.is_empty() {
            return Ok(HashMap::new());
        }
        let rows = sqlx::query("SELECT id, gid_number FROM groups WHERE id = ANY($1)")
            .bind(ids)
            .fetch_all(&self.pool)
            .await?;
        Ok(rows
            .iter()
            .filter_map(|row| {
                let gid: Option<i32> = row.get("gid_number");
                gid.map(|g| (row.get::<Uuid, _>("id"), i64::from(g)))
            })
            .collect())
    }

    // --- M2 : écritures (délégation vers `write` et `patch`) ------------

    async fn create_user(&self, input: crate::model::UserInput) -> Result<User, DirectoryError> {
        write::create_user(self, input).await
    }

    async fn replace_user(
        &self,
        id: Uuid,
        input: crate::model::UserInput,
    ) -> Result<User, DirectoryError> {
        write::replace_user(self, id, input).await
    }

    async fn patch_user(
        &self,
        id: Uuid,
        ops: Vec<crate::model::PatchOp>,
    ) -> Result<User, DirectoryError> {
        patch::patch_user(self, id, ops).await
    }

    async fn delete_user(&self, id: Uuid) -> Result<(), DirectoryError> {
        write::delete_user(self, id).await
    }

    async fn create_group(&self, input: crate::model::GroupInput) -> Result<Group, DirectoryError> {
        write::create_group(self, input).await
    }

    async fn replace_group(
        &self,
        id: Uuid,
        input: crate::model::GroupInput,
    ) -> Result<Group, DirectoryError> {
        write::replace_group(self, id, input).await
    }

    async fn patch_group(
        &self,
        id: Uuid,
        ops: Vec<crate::model::PatchOp>,
    ) -> Result<Group, DirectoryError> {
        patch::patch_group(self, id, ops).await
    }

    async fn delete_group(&self, id: Uuid) -> Result<(), DirectoryError> {
        write::delete_group(self, id).await
    }

    // --- M4/M6 : bind et audit (délégation vers `bind` et `audit`) -------

    async fn verify_bind(
        &self,
        user_name: &str,
        password: &str,
    ) -> Result<Option<User>, DirectoryError> {
        bind::verify_bind(self, user_name, password).await
    }

    async fn audit_service_bind(&self, actor: &str, success: bool) -> Result<(), DirectoryError> {
        audit::audit_service_bind(self, actor, success).await
    }

    async fn audit_bind_attempt(
        &self,
        dn: &str,
        success: bool,
        detail: &str,
    ) -> Result<(), DirectoryError> {
        audit::audit_bind_attempt(self, dn, success, detail).await
    }
}
