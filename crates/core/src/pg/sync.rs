//! Resynchronisation du cache (décision R2) : un snapshot complet, puis
//! les changements depuis un FILIGRANE, sans reload complet.
//!
//! ## Le filigrane : `xmin` du snapshot de lecture
//!
//! Chaque écriture pose `change_xid = pg_current_xact_id()` sur les lignes
//! qu'elle écrit, et une suppression laisse une pierre tombale datée de la
//! même façon (`pg/write.rs`). Une lecture ([`PgDirectory::snapshot`],
//! [`PgDirectory::changes_since`]) se fait dans UNE transaction
//! `REPEATABLE READ READ ONLY`, et capture dans cette même transaction
//! `pg_snapshot_xmin(pg_current_snapshot())` : le plus petit xid encore
//! en cours au moment de la lecture. Ce `xmin` est le nouveau filigrane.
//!
//! Pourquoi `xmin`, et pas le plus grand xid vu :
//! - toute transaction de xid < `xmin` était terminée quand la lecture a
//!   pris son snapshot : si elle a commité, ses lignes sont dans la
//!   lecture ; il n'y a plus rien à attendre d'elle ;
//! - une transaction de xid ≥ `xmin` a pu être EN VOL pendant la lecture
//!   (xid attribué, pas encore commitée) : invisible à cette lecture,
//!   elle pourrait commiter après un écrivain plus récent déjà vu. Avec un
//!   filigrane « plus grand xid vu », son xid, plus petit, serait sous le
//!   filigrane et ses lignes perdues. Avec `xmin`, l'appel suivant relit
//!   `change_xid >= xmin` et la retrouve.
//!
//! Contrepartie : les lignes de xid ≥ `xmin` déjà vues sont relues à
//! l'appel suivant. Le consommateur applique donc les changements de
//! façon idempotente (remplacer l'entrée par la valeur lue, garde sur
//! `meta.version`). Une transaction longue sur la base (même étrangère à
//! l'annuaire) retient `xmin` et fait grossir les relectures, sans jamais
//! rien perdre.
//!
//! ## Pierres tombales et expiration
//!
//! Les pierres tombales sont purgées après un délai
//! ([`PgDirectory::purge_tombstones_older_than`], 7 jours par défaut).
//! La purge retient le plus grand `change_xid` purgé (horizon) : un
//! filigrane inférieur ou égal à cet horizon a pu manquer une suppression,
//! et [`PgDirectory::changes_since`] répond alors [`ChangesSince::Expired`]
//! — le consommateur refait un [`PgDirectory::snapshot`].
//!
//! ## Après une restauration logique
//!
//! Un `change_xid` n'a de sens que dans le cluster qui l'a écrit. Un
//! `pg_upgrade` ou une bascule sur réplica physique conservent le compteur
//! de transactions ; un `pg_dump`/`pg_restore` non : les valeurs
//! restaurées dépassent le nouveau compteur, et chaque
//! [`PgDirectory::changes_since`] relirait tout, ou répondrait `Expired`.
//! Après une telle restauration, avant de redémarrer le serveur :
//!
//! ```sql
//! UPDATE users SET change_xid = pg_current_xact_id();
//! UPDATE groups SET change_xid = pg_current_xact_id();
//! DELETE FROM directory_tombstones;
//! DELETE FROM directory_purge_horizon;
//! ```

use std::fmt;
use std::time::Duration;

use chrono::{DateTime, Utc};
use futures_util::TryStreamExt;
use sqlx::postgres::PgRow;
use sqlx::{PgConnection, Postgres, Row, Transaction};
use uuid::Uuid;

use super::PgDirectory;
use super::rows::{GROUP_COLUMNS, USER_COLUMNS, group_from_row, posix_from_row, user_from_row};
use crate::error::DirectoryError;
use crate::model::{Group, PosixAccount, User};

/// Filigrane de resynchronisation : le `xmin` (xid 64 bits, jamais
/// recyclé) du snapshot de la lecture qui l'a produit. Opaque pour le
/// consommateur, qui le repasse tel quel à
/// [`PgDirectory::changes_since`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Watermark(pub u64);

impl fmt::Display for Watermark {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Type de ressource d'une pierre tombale.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ResourceKind {
    User,
    Group,
}

/// Un utilisateur tel que le cache le charge : `user.groups` est VIDE
/// (l'appartenance arrive par [`GroupRecord::member_ids`]), plus les
/// attributs POSIX et le hash du mot de passe (décision R1 : le bind est
/// servi depuis la RAM). `user.meta.version` porte la version de la ligne.
///
/// `user.enterprise.manager.display` est le userName du manager AU MOMENT
/// de la lecture : renommer le manager ne change pas cette ligne-ci, le
/// consommateur le résout donc depuis son propre index.
#[derive(Debug, Clone)]
pub struct UserRecord {
    pub user: User,
    pub posix: Option<PosixAccount>,
    pub password_hash: Option<String>,
}

/// Un groupe tel que le cache le charge : `group.members` est VIDE, les
/// membres arrivent par ids seuls (`member_ids`, 16 octets par membre ;
/// le consommateur résout les DN et `display` depuis son index).
#[derive(Debug, Clone)]
pub struct GroupRecord {
    pub group: Group,
    pub member_ids: Vec<Uuid>,
    pub gid_number: Option<i64>,
}

/// Trace d'une suppression. Une pierre tombale dont l'id existe de
/// nouveau (ressource recréée avec le même id) n'est pas renvoyée : la
/// ligne visible l'emporte.
#[derive(Debug, Clone, PartialEq)]
pub struct Tombstone {
    pub kind: ResourceKind,
    pub id: Uuid,
    pub deleted_at: DateTime<Utc>,
}

/// Tout l'annuaire, lu dans un seul snapshot, et le filigrane à passer au
/// premier [`PgDirectory::changes_since`].
#[derive(Debug)]
pub struct Snapshot {
    pub users: Vec<UserRecord>,
    pub groups: Vec<GroupRecord>,
    pub watermark: Watermark,
}

/// Lignes écrites et suppressions depuis un filigrane, lues dans un seul
/// snapshot, et le filigrane suivant. Peut contenir des lignes déjà vues
/// (voir l'en-tête du module) : à appliquer de façon idempotente.
#[derive(Debug)]
pub struct Changes {
    pub users: Vec<UserRecord>,
    pub groups: Vec<GroupRecord>,
    pub tombstones: Vec<Tombstone>,
    pub watermark: Watermark,
}

/// Réponse de [`PgDirectory::changes_since`].
#[derive(Debug)]
pub enum ChangesSince {
    Changes(Changes),
    /// Des pierres tombales postérieures au filigrane ont été purgées : des
    /// suppressions ont pu être perdues, refaire un snapshot.
    Expired,
}

/// Erreur de décodage d'un xid8 lu en texte (ne doit jamais arriver :
/// PostgreSQL l'écrit en décimal).
fn bad_xid(raw: &str) -> DirectoryError {
    DirectoryError::Internal(sqlx::Error::Decode(
        format!("xid8 illisible : {raw}").into(),
    ))
}

/// Portée d'une lecture du resync : tout l'annuaire, les lignes écrites
/// depuis un filigrane (`$1`), ou une ligne par id (`$1`).
#[derive(Clone, Copy)]
enum Scope {
    All,
    Since,
    Id,
}

impl Scope {
    fn clause(self, alias: &str) -> String {
        match self {
            Scope::All => String::new(),
            Scope::Since => format!(" WHERE {alias}.change_xid >= $1::text::xid8"),
            Scope::Id => format!(" WHERE {alias}.id = $1"),
        }
    }
}

/// Requête des utilisateurs : colonnes du modèle, POSIX, hash.
fn users_sql(scope: Scope) -> String {
    format!(
        "SELECT {USER_COLUMNS}, u.password_hash, u.uid_number, u.gid_number, \
             u.home_directory \
         FROM users u LEFT JOIN users m ON m.id = u.manager_id{}",
        scope.clause("u")
    )
}

/// Requête des groupes : colonnes du modèle, gidNumber, ids des membres
/// agrégés en tableau par groupe (une ligne par groupe, sous-requête sur
/// la clé primaire de `memberships`).
fn groups_sql(scope: Scope) -> String {
    format!(
        "SELECT {GROUP_COLUMNS}, g.gid_number, \
             ARRAY(SELECT m.user_id FROM memberships m WHERE m.group_id = g.id) AS member_ids \
         FROM groups g{}",
        scope.clause("g")
    )
}

fn user_record_from_row(row: &PgRow) -> UserRecord {
    UserRecord {
        user: user_from_row(row, Vec::new()),
        posix: posix_from_row(row),
        password_hash: row.get("password_hash"),
    }
}

fn group_record_from_row(row: &PgRow) -> GroupRecord {
    let gid: Option<i32> = row.get("gid_number");
    GroupRecord {
        group: group_from_row(row, Vec::new()),
        member_ids: row.get("member_ids"),
        gid_number: gid.map(i64::from),
    }
}

/// Lit les utilisateurs EN FLUX : chaque ligne est convertie dès sa
/// réception, sans matérialiser toutes les lignes brutes (un million
/// d'utilisateurs ne coûte que les enregistrements construits).
async fn read_users(
    conn: &mut PgConnection,
    since: Option<Watermark>,
) -> Result<Vec<UserRecord>, DirectoryError> {
    let sql = users_sql(if since.is_some() {
        Scope::Since
    } else {
        Scope::All
    });
    let mut query = sqlx::query(&sql);
    if let Some(w) = since {
        query = query.bind(w.to_string());
    }
    let mut rows = query.fetch(&mut *conn);
    let mut users = Vec::new();
    while let Some(row) = rows.try_next().await? {
        users.push(user_record_from_row(&row));
    }
    Ok(users)
}

/// Lit les groupes en flux (même principe que [`read_users`]).
async fn read_groups(
    conn: &mut PgConnection,
    since: Option<Watermark>,
) -> Result<Vec<GroupRecord>, DirectoryError> {
    let sql = groups_sql(if since.is_some() {
        Scope::Since
    } else {
        Scope::All
    });
    let mut query = sqlx::query(&sql);
    if let Some(w) = since {
        query = query.bind(w.to_string());
    }
    let mut rows = query.fetch(&mut *conn);
    let mut groups = Vec::new();
    while let Some(row) = rows.try_next().await? {
        groups.push(group_record_from_row(&row));
    }
    Ok(groups)
}

impl PgDirectory {
    /// Délai de conservation par défaut des pierres tombales : 7 jours.
    /// Un consommateur absent plus longtemps refait un snapshot.
    pub const DEFAULT_TOMBSTONE_RETENTION: Duration = Duration::from_secs(7 * 24 * 3600);

    /// Ouvre la transaction de lecture (`REPEATABLE READ READ ONLY` : toutes
    /// les requêtes voient le MÊME snapshot) et y capture le filigrane, à la
    /// première requête — celle qui fixe le snapshot de la transaction.
    async fn begin_sync_read(
        &self,
    ) -> Result<(Transaction<'static, Postgres>, Watermark), DirectoryError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .execute(&mut *tx)
            .await?;
        let raw: String =
            sqlx::query_scalar("SELECT pg_snapshot_xmin(pg_current_snapshot())::text")
                .fetch_one(&mut *tx)
                .await?;
        let xmin = raw.parse().map_err(|_| bad_xid(&raw))?;
        Ok((tx, Watermark(xmin)))
    }

    /// Tout l'annuaire en une transaction de lecture : utilisateurs (sans
    /// `groups`, avec POSIX, hash et version), groupes (ids des membres,
    /// gidNumber, version), et le filigrane du même snapshot. Deux
    /// requêtes lues en flux, aucun aller-retour par ligne.
    pub async fn snapshot(&self) -> Result<Snapshot, DirectoryError> {
        let (mut tx, watermark) = self.begin_sync_read().await?;
        let users = read_users(&mut tx, None).await?;
        let groups = read_groups(&mut tx, None).await?;
        tx.commit().await?;
        Ok(Snapshot {
            users,
            groups,
            watermark,
        })
    }

    /// Changements depuis `watermark` (rendu par le snapshot ou l'appel
    /// précédent), en une transaction de lecture : lignes de
    /// `change_xid >= watermark`, pierres tombales de même filtre, et le
    /// filigrane suivant. [`ChangesSince::Expired`] si la purge des pierres
    /// tombales a dépassé ce filigrane.
    pub async fn changes_since(
        &self,
        watermark: Watermark,
    ) -> Result<ChangesSince, DirectoryError> {
        let (mut tx, next) = self.begin_sync_read().await?;
        let expired: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM directory_purge_horizon \
                            WHERE purged_xid >= $1::text::xid8)",
        )
        .bind(watermark.to_string())
        .fetch_one(&mut *tx)
        .await?;
        if expired {
            return Ok(ChangesSince::Expired); // lecture seule : rollback
        }
        let users = read_users(&mut tx, Some(watermark)).await?;
        let groups = read_groups(&mut tx, Some(watermark)).await?;
        let rows = sqlx::query(
            "SELECT t.kind, t.id, t.deleted_at FROM directory_tombstones t \
             WHERE t.change_xid >= $1::text::xid8 \
               AND NOT EXISTS (SELECT 1 FROM users u WHERE t.kind = 'user' AND u.id = t.id) \
               AND NOT EXISTS (SELECT 1 FROM groups g WHERE t.kind = 'group' AND g.id = t.id)",
        )
        .bind(watermark.to_string())
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        let tombstones = rows
            .iter()
            .map(|r| Tombstone {
                kind: if r.get::<&str, _>("kind") == "group" {
                    ResourceKind::Group
                } else {
                    ResourceKind::User
                },
                id: r.get("id"),
                deleted_at: r.get("deleted_at"),
            })
            .collect();
        Ok(ChangesSince::Changes(Changes {
            users,
            groups,
            tombstones,
            watermark: next,
        }))
    }

    /// Un utilisateur tel que le cache le charge (POSIX, hash, version),
    /// lu par id en une requête. `None` : la ligne n'existe pas (ou plus).
    pub async fn user_record(&self, id: Uuid) -> Result<Option<UserRecord>, DirectoryError> {
        let row = sqlx::query(&users_sql(Scope::Id))
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.as_ref().map(user_record_from_row))
    }

    /// Un groupe tel que le cache le charge (ids des membres, gidNumber,
    /// version), lu par id en une requête.
    pub async fn group_record(&self, id: Uuid) -> Result<Option<GroupRecord>, DirectoryError> {
        let row = sqlx::query(&groups_sql(Scope::Id))
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.as_ref().map(group_record_from_row))
    }

    /// Purge les pierres tombales plus vieilles que `retention`
    /// ([`Self::DEFAULT_TOMBSTONE_RETENTION`] par défaut) et avance
    /// l'horizon de purge, en une requête atomique. Idempotente ; deux
    /// instances qui purgent en même temps convergent (`GREATEST`).
    /// Retourne le nombre de pierres tombales supprimées.
    pub async fn purge_tombstones_older_than(
        &self,
        retention: Duration,
    ) -> Result<u64, DirectoryError> {
        // Borné (~136 ans) : `now() - interval` ne doit jamais déborder.
        let seconds = retention.as_secs().min(u64::from(u32::MAX)) as i64;
        let purged: i64 = sqlx::query_scalar(
            "WITH purged AS ( \
                 DELETE FROM directory_tombstones \
                 WHERE deleted_at < now() - $1::bigint * interval '1 second' \
                 RETURNING change_xid), \
             top AS (SELECT max(change_xid) AS xid, count(*) AS n FROM purged), \
             horizon AS ( \
                 INSERT INTO directory_purge_horizon (singleton, purged_xid) \
                 SELECT true, xid FROM top WHERE xid IS NOT NULL \
                 ON CONFLICT (singleton) DO UPDATE SET purged_xid = \
                     GREATEST(directory_purge_horizon.purged_xid, EXCLUDED.purged_xid)) \
             SELECT n FROM top",
        )
        .bind(seconds)
        .fetch_one(&self.pool)
        .await?;
        Ok(u64::try_from(purged).unwrap_or(0))
    }
}
