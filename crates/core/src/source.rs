//! Le seam sous [`CachedDirectory`](crate::cache::CachedDirectory) : tout ce
//! que le cache demande à sa source de vérité.
//!
//! Le cache sert les lectures depuis la RAM ; il ne parle à la source que
//! pour quatre choses, que [`CacheSource`] nomme :
//!
//! - **charger** : [`snapshot`](CacheSource::snapshot), tout l'annuaire et
//!   son filigrane ;
//! - **rattraper** : [`changes_since`](CacheSource::changes_since) (lignes
//!   écrites et pierres tombales depuis un filigrane),
//!   [`user_record`](CacheSource::user_record) et
//!   [`group_record`](CacheSource::group_record) (une ligne par id, après
//!   une écriture ou un NOTIFY) ;
//! - **écrire** : les écritures de [`Directory`], dont la source reste
//!   seule juge (contraintes, version, audit, notification) ;
//! - **lier** : le KDF, l'audit des binds et le re-hachage d'un hash
//!   hérité, que le bind servi depuis la RAM délègue.
//!
//! Deux adapters : `PgDirectory` (production, `pg/`) et, dans les tests de
//! course, un adapter scripté qui suspend chaque lecture à un point
//! précis (`tests/cache_races.rs`) : l'entrelacement qu'il impose est
//! celui que la base ne produirait que par chance ou par des verrous de
//! lignes.
//!
//! Les types échangés (snapshot, changements, enregistrements) vivent
//! ici, pas dans l'adapter : le cache ne connaît pas PostgreSQL.

use crate::directory::Directory;
use crate::error::DirectoryError;
use crate::kdf::Kdf;
use crate::model::{Group, PosixAccount, User};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use std::fmt;
use uuid::Uuid;

/// La source de vérité d'un [`CachedDirectory`](crate::cache::CachedDirectory).
///
/// Les écritures (`create_user`, `patch_group`…) sont celles de
/// [`Directory`] : le cache les appelle sans verrou, puis relit la ligne
/// écrite par [`user_record`](Self::user_record) /
/// [`group_record`](Self::group_record) pour l'appliquer avec la garde de
/// version. Une lecture ne doit jamais renvoyer une version plus ancienne
/// que celle d'une écriture déjà rendue à l'appelant.
#[async_trait]
pub trait CacheSource: Directory {
    /// Tout l'annuaire en une lecture cohérente (utilisateurs sans
    /// `groups`, avec POSIX, hash et version ; groupes par ids de
    /// membres), et le filigrane de cette lecture.
    async fn snapshot(&self) -> Result<Snapshot, DirectoryError>;

    /// Lignes écrites et suppressions depuis `since` (rendu par le
    /// snapshot ou l'appel précédent), en une lecture cohérente, et le
    /// filigrane suivant. [`ChangesSince::Expired`] si des suppressions
    /// postérieures à `since` ont pu être oubliées : refaire un snapshot.
    async fn changes_since(&self, since: Watermark) -> Result<ChangesSince, DirectoryError>;

    /// Un utilisateur tel que le cache le charge, lu par id. `None` : la
    /// ligne n'existe pas (ou plus).
    async fn user_record(&self, id: Uuid) -> Result<Option<UserRecord>, DirectoryError>;

    /// Un groupe tel que le cache le charge, lu par id.
    async fn group_record(&self, id: Uuid) -> Result<Option<GroupRecord>, DirectoryError>;

    /// KDF des mots de passe : le cache vérifie les binds avec lui, sur son
    /// pool bloquant borné.
    fn kdf(&self) -> &Kdf;

    /// Journalise une tentative de bind d'un utilisateur : `actor` est le
    /// userName tenté, `resource_id` l'utilisateur ciblé s'il existe. Le
    /// mot de passe n'y transite jamais.
    async fn audit_bind(
        &self,
        actor: &str,
        success: bool,
        resource_id: Option<Uuid>,
    ) -> Result<(), DirectoryError>;

    /// Re-hachage d'un hash hérité après un bind réussi, AU MIEUX : un
    /// échec est journalisé et n'empêche rien. Conditionné à l'ancien hash :
    /// un mot de passe changé entre-temps n'est jamais écrasé.
    async fn rehash(&self, id: Uuid, old_hash: &str, password: &str);
}

/// Filigrane de resynchronisation : le `xmin` (xid 64 bits, jamais
/// recyclé) du snapshot de la lecture qui l'a produit. Opaque pour le
/// consommateur, qui le repasse tel quel à
/// [`CacheSource::changes_since`].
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
/// premier [`CacheSource::changes_since`].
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

/// Réponse de [`CacheSource::changes_since`].
#[derive(Debug)]
pub enum ChangesSince {
    Changes(Changes),
    /// Des pierres tombales postérieures au filigrane ont été purgées : des
    /// suppressions ont pu être perdues, refaire un snapshot.
    Expired,
}
