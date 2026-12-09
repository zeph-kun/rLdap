//! Décorateur [`Directory`] : index de l'annuaire en RAM, write-through.
//!
//! Troisième adapter du seam, inspiré de l'import OpenDJ : au démarrage,
//! [`CachedDirectory::load`] charge TOUT l'annuaire en RAM (un snapshot
//! PostgreSQL, deux requêtes lues en flux), puis les lectures non filtrées
//! et les binds sont servis depuis des index en mémoire, sans aller-retour
//! SQL. Les écritures traversent le [`PgDirectory`] interne (source de
//! vérité), puis l'état RAM est mis à jour depuis la valeur écrite.
//!
//! # Pourquoi eager et pas lazy
//!
//! Tout charger supprime tout premier défaut de cache et les états « à
//! moitié chauds » difficiles à tester. Le coût en mémoire est mesuré dans
//! BENCH.md (cible R2 : un million d'utilisateurs).
//!
//! # Filtrage SCIM
//!
//! `list_users_filtered` et `list_groups_filtered` sont servies depuis la
//! RAM. Le filtre est d'abord compilé en SQL sans être exécuté, pour
//! refuser exactement ce que PostgreSQL refuse. Les index donnent ensuite
//! un sur-ensemble des candidats (`id`, `userName` et `displayName` en
//! `eq` ou `sw`, `groups.value`, `members.value`, `manager.value`) : un
//! `and` prend le plus petit côté indexé, un `or` l'union si ses deux
//! côtés le sont. Sinon, tout l'annuaire est parcouru. Chaque candidat est
//! réévalué par `filter::eval`, l'équivalent du SQL compilé, sur son
//! entrée stockée sans la cloner ; seule la page rendue est construite.
//!
//! # Bind servi depuis la RAM (décision R1)
//!
//! L'entrée d'un utilisateur garde le hash de son mot de passe.
//! [`Directory::verify_bind`] le lit sous le verrou lecture, le vérifie sur
//! le pool du KDF, puis audite par l'écrivain asynchrone : aucun
//! aller-retour PostgreSQL, et l'authentification survit à une panne de la
//! base. Les règles de `pg::bind` sont reprises à l'identique : un seul
//! calcul KDF quel que soit le cas, `active` testé après la vérification.
//! Le re-hachage d'un hash hérité part en tâche de fond. Le hash ne sort
//! ni par une lecture, ni par la [`CacheView`].
//!
//! # Concurrence : écritures sans verrou, garde de version
//!
//! Un seul `tokio::sync::RwLock<State>`. Aucun `.await` réseau n'est fait
//! sous le verrou écriture : une écriture locale passe d'abord par
//! PostgreSQL sans verrou, puis applique le résultat (relu, ou renvoyé par
//! l'écriture) sous le verrou, par le même chemin que la synchronisation.
//! Une écriture lente, ou une base qui ne répond plus, ne retarde donc
//! aucune lecture.
//!
//! L'ordre n'est plus garanti par le verrou mais par `meta.version`
//! (strictement croissante sous le verrou de ligne PostgreSQL) : une
//! valeur dont la version n'est pas plus grande que celle de l'index est
//! ignorée. Deux écritures concurrentes, un NOTIFY et un resync convergent
//! donc vers la version la plus récente, dans n'importe quel ordre.
//!
//! Une suppression n'a pas de version. Une lecture faite avant la
//! suppression et appliquée après la ressusciterait : chaque lecture prend
//! un ticket de l'horloge logique ([`Clock`]) avant d'interroger
//! PostgreSQL, chaque suppression laisse une pierre tombale tamponnée, et
//! une valeur lue avant la pierre tombale de son id est ignorée. La pierre
//! tombale est purgée dès qu'aucune lecture en vol ne la précède.
//!
//! Lecture de ses propres écritures : l'écriture rend la main après
//! application dans l'index. Si cette application échoue (relecture
//! impossible après le commit), l'écriture réussit quand même et l'index
//! suit au NOTIFY ou au resync suivant.
//!
//! # Synchronisation multi-instances
//!
//! L'annuaire cible remplace un IBM SDS multi-serveurs : N instances
//! derrière un load-balancer, chacune avec son index RAM. Chaque écriture
//! (de N'IMPORTE QUELLE instance) émet `pg_notify('ldap_scim_cache', …)`
//! DANS sa transaction (voir `pg::write::notify`, contrat figé :
//! `{"kind":"user"|"group","id":"<uuid>","op":"upsert"|"delete"}`).
//! [`CachedDirectory::watch`] écoute ce canal : upsert = relire la ligne
//! par id (une requête) et l'appliquer avec la garde de version ; delete =
//! retirer. L'événement est un pointeur d'invalidation, pas un diff : le
//! rejeu, la perte d'ordre ou le coalescing convergent.
//!
//! Resynchronisation incrémentale (décision R2) : le chargement est un
//! snapshot PostgreSQL qui rend un filigrane, et chaque resync
//! ([`CachedDirectory::resync`]) ne relit que les lignes écrites et les
//! pierres tombales depuis ce filigrane (`PgDirectory::changes_since`).
//! Elle sert au branchement de `watch()` (LISTEN d'abord, puis resync :
//! aucun trou), après une perte de la connexion LISTEN (PostgreSQL ne file
//! pas les NOTIFY), et périodiquement
//! ([`CachedDirectory::DEFAULT_RESYNC_INTERVAL`]). Seul un filigrane
//! expiré (pierres tombales purgées) déclenche un snapshot complet
//! ([`CachedDirectory::reload`]). Une écriture SQL directe est donc
//! rattrapée si elle met à jour `change_xid` (un `INSERT` le fait par
//! défaut) ; un `DELETE` direct, qui ne laisse pas de pierre tombale,
//! n'est vu que par `reload()`.
//!
//! Le snapshot complet est construit hors verrou, puis échangé. Les
//! écritures appliquées pendant sa lecture sont notées dans un journal et
//! reportées dans le nouvel état si elles sont plus récentes : l'échange
//! ne fait jamais reculer une entrée.
//!
//! # Observateurs (index dérivés des vues)
//!
//! Une vue peut tenir un index dérivé du cache ([`CacheObserver`], par
//! exemple les entrées LDAP précalculées). Chaque mutation note les
//! ressources dont l'APPARENCE a pu changer ([`Dirty`]) — l'entrée écrite
//! et ses voisines (renommer un utilisateur change le `member` de ses
//! groupes) — et l'observateur les relit dans la [`CacheView`], sous le
//! même verrou d'écriture : l'index suit le cache sans fenêtre.
//!
//! # Ordre des listes (équivalence pg exacte)
//!
//! Les listes non filtrées doivent être EXACTEMENT équivalentes à celles
//! de `PgDirectory`, ordre compris. Or la base (`postgres:*-alpine`,
//! musl) réduit sa collation `en_US.utf8` à la comparaison OCTET des
//! chaînes brutes : `ORDER BY user_name` met « Mike » et « Zulu » avant
//! « alice ». Les index d'ordre (`user_order`, `group_order`) sont donc
//! clé = nom BRUT, ordre octet, et les tris dérivés (`User.groups`,
//! re-tri des membres après renommage) comparent les noms bruts aussi.
//! L'index `uid_index` (clé `lower(user_name)`) ne sert qu'à la RECHERCHE
//! insensible à la casse, qui est la sémantique de l'unicité en base.
//! Limite documentée : si la base déménageait un jour sur une image
//! glibc avec collation linguistique réelle, l'ordre RAM (octet) pourrait
//! diverger de l'ordre SQL pour des noms mélangant les cas — les tests
//! d'équivalence l'attraperaient immédiatement.

use crate::directory::{Directory, Page, PageReq};
use crate::error::DirectoryError;
use crate::filter::{AttrPath, ScimFilter, ScimValue, eval};
use crate::model::{
    Group, GroupInput, GroupRef, MemberRef, PatchOp, PosixAccount, User, UserInput,
};
use crate::pg::{
    Changes, ChangesSince, GroupRecord, PgDirectory, ResourceKind, Snapshot, UserRecord, Watermark,
};
use serde::Deserialize;
use sqlx::PgPool;
use sqlx::postgres::PgListener;
use std::any::Any;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ops::{Bound, Deref, DerefMut};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use uuid::Uuid;
use zeroize::Zeroizing;

/// Utilisateur en RAM. Le champ `User.groups` est laissé vide en stockage :
/// il est DÉRIVÉ à la lecture de l'index inverse d'appartenance (seule
/// source de vérité de la relation), donc jamais périmé — même après un
/// renommage ou une suppression de groupe.
struct CachedUser {
    user: User,
    posix: Option<PosixAccount>,
    /// Hash du mot de passe (décision R1) : ne sort que vers le KDF du
    /// bind, jamais par une lecture ni par la [`CacheView`].
    password_hash: Option<String>,
}

/// Groupe en RAM. `Group.members` est stocké tel que renvoyé par pg (ordre
/// = `user_name`, comme `ORDER BY u.user_name`) et maintenu lors des
/// suppressions d'utilisateurs et des renommages.
struct CachedGroup {
    group: Group,
    gid: Option<i64>,
}

/// État indexé de l'annuaire.
///
/// Un seul `RwLock` : les lectures dominent, une acquisition lecture coûte
/// une nanoseconde, et un verrou unique exclut les deadlocks.
#[derive(Default)]
struct State {
    users: HashMap<Uuid, CachedUser>,
    /// `lower(user_name)` → id : RECHERCHE insensible à la casse (comme
    /// l'unicité `users_user_name_ci`). Unicité CI ⇒ clé unique.
    uid_index: BTreeMap<String, Uuid>,
    /// `user_name` BRUT → id : ORDRE des listes (ordre octet, celui de
    /// `ORDER BY u.user_name` — voir l'en-tête du module).
    user_order: BTreeMap<String, Uuid>,
    groups: HashMap<Uuid, CachedGroup>,
    /// `display_name` BRUT → id : ordre de `list_groups` (même raison que
    /// `user_order`).
    group_order: BTreeMap<String, Uuid>,
    /// `lower(display_name)` → id : RECHERCHE insensible à la casse
    /// (`displayName sw "x"`, même sémantique que le SQL
    /// `lower(display_name) LIKE 'x%'`). Distinct de `group_order`,
    /// dont les clés brutes (ordre octet) ne peuvent PAS être parcourues
    /// avec un préfixe lower().
    group_lower_index: BTreeMap<String, Uuid>,
    /// Index inverse d'appartenance : user → groupes dont il est membre.
    /// Source de vérité des `User.groups` dérivés.
    memberships: HashMap<Uuid, Vec<Uuid>>,
    /// Index inverse d'encadrement : manager → personnes encadrées (leur
    /// apparence dépend de son nom).
    reports: HashMap<Uuid, HashSet<Uuid>>,
    /// Pierres tombales : id supprimé → tampon de l'horloge logique à
    /// l'application de la suppression (voir [`Clock`]).
    user_tombstones: HashMap<Uuid, u64>,
    group_tombstones: HashMap<Uuid, u64>,
    /// Filigrane de la dernière lecture appliquée (snapshot ou resync).
    watermark: Option<Watermark>,
    /// Ressources touchées par la mutation en cours, pour les
    /// observateurs ; vidé à la fin de chaque mutation.
    dirty: Dirty,
}

/// Ressources dont l'apparence a pu changer lors d'une mutation : à relire
/// dans la [`CacheView`] (absente de la vue = supprimée).
#[derive(Debug, Default)]
pub struct Dirty {
    pub users: HashSet<Uuid>,
    pub groups: HashSet<Uuid>,
}

impl Dirty {
    fn is_empty(&self) -> bool {
        self.users.is_empty() && self.groups.is_empty()
    }
}

/// Horloge logique des lectures et des suppressions (voir l'en-tête du
/// module, « Concurrence »).
///
/// Une lecture PostgreSQL prend un [`Ticket`] AVANT d'interroger la base ;
/// une suppression appliquée reçoit un tampon ([`Clock::stamp`]). Un
/// ticket antérieur au tampon de la pierre tombale d'un id a pu lire la
/// ligne avant sa suppression. Un ticket postérieur l'a lue après : le
/// tampon n'est pris qu'une fois la suppression commitée.
#[derive(Default)]
struct Clock {
    now: AtomicU64,
    /// Début des lectures en vol.
    inflight: Mutex<BTreeSet<u64>>,
}

impl Clock {
    fn ticket(&self) -> Ticket<'_> {
        // Tirage et inscription sous le même verrou : une purge ne peut
        // pas voir le tirage sans l'inscription.
        let mut inflight = lock(&self.inflight);
        let start = self.now.fetch_add(1, Ordering::SeqCst);
        inflight.insert(start);
        Ticket { clock: self, start }
    }

    fn stamp(&self) -> u64 {
        self.now.fetch_add(1, Ordering::SeqCst)
    }

    /// Début de la plus ancienne lecture en vol, `u64::MAX` si aucune.
    fn oldest(&self) -> u64 {
        lock(&self.inflight).first().copied().unwrap_or(u64::MAX)
    }
}

/// Lecture en vol : se désinscrit en se relâchant.
struct Ticket<'a> {
    clock: &'a Clock,
    start: u64,
}

impl Drop for Ticket<'_> {
    fn drop(&mut self) {
        lock(&self.clock.inflight).remove(&self.start);
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Lecture seule du cache, offerte aux observateurs.
#[derive(Clone, Copy)]
pub struct CacheView<'a> {
    state: &'a State,
}

impl<'a> CacheView<'a> {
    pub fn user_ids(self) -> impl Iterator<Item = Uuid> + 'a {
        self.state.users.keys().copied()
    }

    pub fn group_ids(self) -> impl Iterator<Item = Uuid> + 'a {
        self.state.groups.keys().copied()
    }

    /// Utilisateur et attributs POSIX. `User.groups` est VIDE : voir
    /// [`CacheView::group_names_of`].
    pub fn user(self, id: Uuid) -> Option<(&'a User, Option<&'a PosixAccount>)> {
        self.state
            .users
            .get(&id)
            .map(|c| (&c.user, c.posix.as_ref()))
    }

    /// Groupe (membres compris) et `gidNumber`.
    pub fn group(self, id: Uuid) -> Option<(&'a Group, Option<i64>)> {
        self.state.groups.get(&id).map(|c| (&c.group, c.gid))
    }

    /// `displayName` des groupes d'un utilisateur, dans l'ordre de
    /// `User.groups`.
    pub fn group_names_of(self, user: Uuid) -> Vec<&'a str> {
        let mut names: Vec<&str> = self
            .state
            .memberships
            .get(&user)
            .into_iter()
            .flatten()
            .filter_map(|gid| self.state.groups.get(gid))
            .map(|c| c.group.display_name.as_str())
            .collect();
        names.sort_unstable();
        names
    }
}

/// Index dérivé du cache, tenu par une vue (voir l'en-tête du module).
///
/// Les deux méthodes sont appelées sans qu'aucune écriture du cache puisse
/// s'intercaler. Elles ne doivent ni bloquer ni rappeler l'annuaire.
pub trait CacheObserver: Any + Send + Sync {
    /// Identité de l'index : deux abonnements de même clé partagent le
    /// premier observateur (deux listeners, un seul index).
    fn key(&self) -> String;

    /// État complet (abonnement, rechargement) : construit sans publier ;
    /// la fermeture renvoyée publie.
    fn prepare(&self, view: CacheView<'_>) -> Box<dyn FnOnce() + Send + '_>;

    /// Mise à jour ciblée après une mutation.
    fn apply(&self, view: CacheView<'_>, dirty: &Dirty);
}

/// Aperçu d'un groupe avant une écriture (delta des membres, renommage).
struct GroupSnapshot {
    member_ids: Vec<Uuid>,
    display_name: String,
}

/// Bornes d'une page en RAM, sémantique IDENTIQUE à `pg::page_bounds` :
/// `start_index < 1` → page 1 ; `count <= 0` → aucun item ; le total,
/// calculé séparément, reste exact dans tous les cas.
/// Chemin simple (`userName`, `groups.value`), sans filtre de valeur.
fn is_plain(path: &AttrPath, attr: &str, sub: Option<&str>) -> bool {
    path.attr == attr && path.sub_attr.as_deref() == sub && path.value_filter.is_none()
}

/// Clés d'un index `lower(nom)` qui commencent par `prefix`.
fn prefix_range<'a>(
    index: &'a BTreeMap<String, Uuid>,
    prefix: &'a str,
) -> impl Iterator<Item = Uuid> + 'a {
    index
        .range::<str, _>((Bound::Included(prefix), Bound::Unbounded))
        .take_while(move |(k, _)| k.starts_with(prefix))
        .map(|(_, id)| *id)
}

/// Candidats d'un `and` : le plus petit des côtés indexés.
fn smallest(a: Option<HashSet<Uuid>>, b: Option<HashSet<Uuid>>) -> Option<HashSet<Uuid>> {
    match (a, b) {
        (Some(a), Some(b)) => Some(if a.len() <= b.len() { a } else { b }),
        (a, b) => a.or(b),
    }
}

/// Candidats d'un `or` : l'union, si les deux côtés sont indexés.
fn union(mut a: HashSet<Uuid>, b: HashSet<Uuid>) -> Option<HashSet<Uuid>> {
    a.extend(b);
    Some(a)
}

fn page_slice(page: PageReq) -> (usize, usize) {
    let skip = usize::try_from(page.start_index.max(1).saturating_sub(1)).unwrap_or(usize::MAX);
    let take = usize::try_from(page.count.max(0)).unwrap_or(usize::MAX);
    (skip, take)
}

impl State {
    /// Utilisateurs qui satisfont `filter`, dans l'ordre de
    /// `ORDER BY u.user_name`. Les candidats viennent des index quand le
    /// filtre le permet, sinon de tout l'annuaire ; chacun est réévalué
    /// par `filter::eval` sur son entrée stockée.
    fn users_matching(&self, filter: &ScimFilter) -> Result<Vec<Uuid>, DirectoryError> {
        let no_groups = Vec::new();
        let keep = |id: Uuid| -> Result<bool, DirectoryError> {
            let Some(cached) = self.users.get(&id) else {
                return Ok(false);
            };
            let groups = self.memberships.get(&id).unwrap_or(&no_groups);
            eval::eval_user_in_groups(filter, &cached.user, groups)
        };
        let mut matched = Vec::new();
        match self.user_candidates(filter) {
            Some(candidates) => {
                for id in candidates {
                    if keep(id)? {
                        matched.push(id);
                    }
                }
                matched.sort_by(|a, b| {
                    self.users[a]
                        .user
                        .user_name
                        .cmp(&self.users[b].user.user_name)
                });
            }
            None => {
                for id in self.user_order.values() {
                    if keep(*id)? {
                        matched.push(*id);
                    }
                }
            }
        }
        Ok(matched)
    }

    /// Sur-ensemble, tiré des index, des utilisateurs qui satisfont
    /// `filter` ; `None` quand seul un parcours complet le garantit.
    fn user_candidates(&self, filter: &ScimFilter) -> Option<HashSet<Uuid>> {
        match filter {
            ScimFilter::And(a, b) => smallest(self.user_candidates(a), self.user_candidates(b)),
            ScimFilter::Or(a, b) => union(self.user_candidates(a)?, self.user_candidates(b)?),
            ScimFilter::Eq(p, ScimValue::Str(v)) if is_plain(p, "id", None) => {
                let id = Uuid::parse_str(v).ok()?;
                Some(HashSet::from([id]))
            }
            ScimFilter::Eq(p, ScimValue::Str(v)) if is_plain(p, "username", None) => Some(
                self.uid_index
                    .get(&v.to_lowercase())
                    .copied()
                    .into_iter()
                    .collect(),
            ),
            ScimFilter::Sw(p, ScimValue::Str(v)) if is_plain(p, "username", None) => {
                Some(prefix_range(&self.uid_index, &v.to_lowercase()).collect())
            }
            ScimFilter::Eq(p, ScimValue::Str(v)) if is_plain(p, "groups", Some("value")) => {
                let gid = Uuid::parse_str(v).ok()?;
                let members = self.groups.get(&gid).map(|cg| &cg.group.members);
                Some(members.into_iter().flatten().map(|m| m.value).collect())
            }
            ScimFilter::Eq(p, ScimValue::Str(v)) if is_plain(p, "manager", Some("value")) => {
                let manager = Uuid::parse_str(v).ok()?;
                Some(self.reports.get(&manager).cloned().unwrap_or_default())
            }
            _ => None,
        }
    }

    /// Groupes qui satisfont `filter`, dans l'ordre de
    /// `ORDER BY display_name` (même méthode que [`State::users_matching`]).
    fn groups_matching(&self, filter: &ScimFilter) -> Result<Vec<Uuid>, DirectoryError> {
        let keep = |id: Uuid| -> Result<bool, DirectoryError> {
            match self.groups.get(&id) {
                Some(cg) => eval::eval_group(filter, &cg.group),
                None => Ok(false),
            }
        };
        let mut matched = Vec::new();
        match self.group_candidates(filter) {
            Some(candidates) => {
                for id in candidates {
                    if keep(id)? {
                        matched.push(id);
                    }
                }
                matched.sort_by(|a, b| {
                    self.groups[a]
                        .group
                        .display_name
                        .cmp(&self.groups[b].group.display_name)
                });
            }
            None => {
                for id in self.group_order.values() {
                    if keep(*id)? {
                        matched.push(*id);
                    }
                }
            }
        }
        Ok(matched)
    }

    /// Sur-ensemble, tiré des index, des groupes qui satisfont `filter`.
    fn group_candidates(&self, filter: &ScimFilter) -> Option<HashSet<Uuid>> {
        match filter {
            ScimFilter::And(a, b) => smallest(self.group_candidates(a), self.group_candidates(b)),
            ScimFilter::Or(a, b) => union(self.group_candidates(a)?, self.group_candidates(b)?),
            ScimFilter::Eq(p, ScimValue::Str(v)) if is_plain(p, "id", None) => {
                let id = Uuid::parse_str(v).ok()?;
                Some(HashSet::from([id]))
            }
            ScimFilter::Eq(p, ScimValue::Str(v)) if is_plain(p, "displayname", None) => Some(
                self.group_lower_index
                    .get(&v.to_lowercase())
                    .copied()
                    .into_iter()
                    .collect(),
            ),
            ScimFilter::Sw(p, ScimValue::Str(v)) if is_plain(p, "displayname", None) => {
                Some(prefix_range(&self.group_lower_index, &v.to_lowercase()).collect())
            }
            ScimFilter::Eq(p, ScimValue::Str(v)) if is_plain(p, "members", Some("value")) => {
                let uid = Uuid::parse_str(v).ok()?;
                Some(
                    self.memberships
                        .get(&uid)
                        .into_iter()
                        .flatten()
                        .copied()
                        .collect(),
                )
            }
            _ => None,
        }
    }

    /// `User.groups` dérivé de l'index inverse, ordonné par `display_name`
    /// brut (équivalent de `ORDER BY g.display_name`).
    fn groups_of(&self, uid: Uuid) -> Vec<GroupRef> {
        let mut keyed: Vec<(String, GroupRef)> = self
            .memberships
            .get(&uid)
            .into_iter()
            .flatten()
            .filter_map(|gid| self.groups.get(gid))
            .map(|cg| {
                (
                    cg.group.display_name.clone(),
                    GroupRef {
                        value: cg.group.id,
                        display: Some(cg.group.display_name.clone()),
                        ref_: None,
                    },
                )
            })
            .collect();
        keyed.sort_by(|a, b| a.0.cmp(&b.0));
        keyed.into_iter().map(|(_, r)| r).collect()
    }

    /// Utilisateur servi depuis la RAM, `groups` dérivés, nom du manager
    /// résolu depuis l'index : renommer le manager n'écrit pas la ligne de
    /// ses subordonnés, leur entrée stockée garde l'ancien nom.
    fn user_with_groups(&self, id: Uuid) -> Option<User> {
        let cached = self.users.get(&id)?;
        let mut user = cached.user.clone();
        user.groups = self.groups_of(id);
        if let Some(manager) = user.enterprise.as_mut().and_then(|e| e.manager.as_mut())
            && let Some(current) = self.users.get(&manager.value)
        {
            manager.display = Some(current.user.user_name.clone());
        }
        Some(user)
    }

    /// Stocke/remplace une entrée utilisateur : les index suivent le nom
    /// courant (le retrait des anciennes clés en cas de renommage
    /// incombe à l'appelant, qui connaît l'ancien nom).
    fn put_user(&mut self, mut user: User, posix: Option<PosixAccount>, hash: Option<String>) {
        if let Some(manager) = manager_of(&user) {
            self.reports.entry(manager).or_default().insert(user.id);
        }
        self.uid_index
            .insert(user.user_name.to_lowercase(), user.id);
        self.user_order.insert(user.user_name.clone(), user.id);
        user.groups = Vec::new();
        self.users.insert(
            user.id,
            CachedUser {
                user,
                posix,
                password_hash: hash,
            },
        );
    }

    /// Écriture ciblée d'une entrée utilisateur : remplace l'entrée et
    /// suit un éventuel renommage (index lower + ordre, MemberRef des
    /// groupes contenant l'utilisateur). UN code path partagé par le
    /// write-through local et la synchronisation inter-instances.
    fn upsert_user(&mut self, user: User, posix: Option<PosixAccount>, hash: Option<String>) {
        let id = user.id;
        let old = self
            .users
            .get(&id)
            .map(|c| (c.user.user_name.clone(), manager_of(&c.user)));
        let renamed = old.as_ref().is_none_or(|(name, _)| *name != user.user_name);
        if let Some((name, manager)) = old {
            if renamed {
                self.drop_user_name(&name);
            }
            self.drop_report(manager, id);
        }
        // Aussi pour une entrée nouvelle : un groupe appliqué avant elle a
        // pu la référencer sans connaître son nom.
        if renamed {
            self.refresh_member(id, &user.user_name);
        }
        self.dirty.users.insert(id);
        if renamed {
            self.mark_neighbours(id);
        }
        self.put_user(user, posix, hash);
    }

    /// Les entrées qui affichent le nom de cet utilisateur : ses groupes
    /// et les personnes qu'il encadre.
    fn mark_neighbours(&mut self, id: Uuid) {
        if let Some(gids) = self.memberships.get(&id) {
            self.dirty.groups.extend(gids.iter().copied());
        }
        if let Some(ids) = self.reports.get(&id) {
            self.dirty.users.extend(ids.iter().copied());
        }
    }

    fn drop_report(&mut self, manager: Option<Uuid>, report: Uuid) {
        let Some(manager) = manager else {
            return;
        };
        if let Some(ids) = self.reports.get_mut(&manager) {
            ids.remove(&report);
            if ids.is_empty() {
                self.reports.remove(&manager);
            }
        }
    }

    /// Retire un utilisateur supprimé et pose sa pierre tombale.
    fn remove_user(&mut self, id: Uuid, stamp: u64) {
        self.user_tombstones.insert(id, stamp);
        self.forget_user(id);
    }

    /// Retire un utilisateur de TOUT l'état : entrée, index userName,
    /// index inverse, et `MemberRef` dans chaque groupe le contenant
    /// (l'ordre des membres restants est préservé).
    fn forget_user(&mut self, id: Uuid) {
        self.dirty.users.insert(id);
        self.mark_neighbours(id);
        if let Some(cached) = self.users.remove(&id) {
            self.drop_report(manager_of(&cached.user), id);
            let name = cached.user.user_name.clone();
            self.uid_index.remove(&name.to_lowercase());
            self.user_order.remove(&name);
        }
        if let Some(gids) = self.memberships.remove(&id) {
            for gid in gids {
                if let Some(cg) = self.groups.get_mut(&gid) {
                    cg.group.members.retain(|m| m.value != id);
                }
            }
        }
    }

    /// Retire les clés d'index d'un ancien `userName` après renommage.
    fn drop_user_name(&mut self, old: &str) {
        self.uid_index.remove(&old.to_lowercase());
        self.user_order.remove(old);
    }

    /// Après le renommage d'un utilisateur : le `display` des `MemberRef`
    /// qui le référencent suit le nouveau `userName`, et les membres du
    /// groupe sont retriés (l'ordre dépend de `user_name`).
    fn refresh_member(&mut self, uid: Uuid, new_user_name: &str) {
        let Some(gids) = self.memberships.get(&uid).cloned() else {
            return;
        };
        for gid in gids {
            if let Some(cg) = self.groups.get_mut(&gid) {
                for m in cg.group.members.iter_mut() {
                    if m.value == uid {
                        m.display = Some(new_user_name.to_string());
                    }
                }
                // Ordre des membres = user_name brut (le `display` est
                // toujours Some ici : posé par pg ou par ce remplacement).
                cg.group.members.sort_by(|a, b| a.display.cmp(&b.display));
            }
        }
    }

    /// Stocke un groupe créé : index d'ordre + index inverse.
    fn put_group(&mut self, group: Group, gid: Option<i64>) {
        self.dirty.groups.insert(group.id);
        self.dirty
            .users
            .extend(group.members.iter().map(|m| m.value));
        for m in &group.members {
            self.memberships.entry(m.value).or_default().push(group.id);
        }
        self.group_order
            .insert(group.display_name.clone(), group.id);
        self.group_lower_index
            .insert(group.display_name.to_lowercase(), group.id);
        self.groups.insert(group.id, CachedGroup { group, gid });
    }

    /// Aperçu d'un groupe avant une écriture déléguée.
    fn snapshot_group(&self, id: Uuid) -> Option<GroupSnapshot> {
        self.groups.get(&id).map(|cg| GroupSnapshot {
            member_ids: cg.group.members.iter().map(|m| m.value).collect(),
            display_name: cg.group.display_name.clone(),
        })
    }

    /// Retire un groupe de l'index inverse d'un utilisateur (et l'entrée
    /// vide éventuelle, pour ne pas accumuler de clés mortes).
    fn remove_membership(&mut self, uid: Uuid, gid: Uuid) {
        if let Some(gids) = self.memberships.get_mut(&uid) {
            gids.retain(|g| *g != gid);
            if gids.is_empty() {
                self.memberships.remove(&uid);
            }
        }
    }

    /// Stocke un groupe remplacé/patché : l'index inverse suit le DELTA
    /// des membres (ajouts, retraits), l'index d'ordre suit le renommage.
    /// `old` vaut `None` si le groupe n'était pas en RAM.
    fn swap_group(&mut self, old: Option<GroupSnapshot>, group: Group, gid: Option<i64>) {
        // Ensembles : un `Vec::contains` en boucle coûterait O(n × m)
        // sous le verrou pour un groupe de 100 000 membres.
        let old_members: HashSet<Uuid> = old
            .as_ref()
            .map(|s| s.member_ids.iter().copied().collect())
            .unwrap_or_default();
        let new_members: HashSet<Uuid> = group.members.iter().map(|m| m.value).collect();
        for uid in old_members.difference(&new_members) {
            self.remove_membership(*uid, group.id);
            self.dirty.users.insert(*uid);
        }
        for uid in new_members.difference(&old_members) {
            self.memberships.entry(*uid).or_default().push(group.id);
            self.dirty.users.insert(*uid);
        }
        self.dirty.groups.insert(group.id);
        // Renommage : le `memberOf` de TOUS les membres change.
        if old.as_ref().map(|s| s.display_name.as_str()) != Some(group.display_name.as_str()) {
            self.dirty.users.extend(new_members.iter().copied());
        }
        if old.as_ref().map(|s| s.display_name.as_str()) != Some(group.display_name.as_str()) {
            if let Some(s) = &old {
                self.group_order.remove(&s.display_name);
                self.group_lower_index
                    .remove(&s.display_name.to_lowercase());
            }
            self.group_order
                .insert(group.display_name.clone(), group.id);
            self.group_lower_index
                .insert(group.display_name.to_lowercase(), group.id);
        }
        self.groups.insert(group.id, CachedGroup { group, gid });
    }

    /// Retire un groupe supprimé et pose sa pierre tombale.
    fn remove_group(&mut self, id: Uuid, stamp: u64) {
        self.group_tombstones.insert(id, stamp);
        self.forget_group(id);
    }

    /// Retire un groupe : entrée, index d'ordre, index inverse de tous les
    /// anciens membres.
    fn forget_group(&mut self, id: Uuid) {
        let old = self.snapshot_group(id);
        self.dirty.groups.insert(id);
        if let Some(s) = old {
            self.dirty.users.extend(s.member_ids.iter().copied());
            for uid in &s.member_ids {
                self.remove_membership(*uid, id);
            }
            self.group_order.remove(&s.display_name);
            self.group_lower_index
                .remove(&s.display_name.to_lowercase());
        }
        self.groups.remove(&id);
    }

    // ------------------------------------------- application des lectures

    /// Vrai si l'utilisateur a été supprimé après le début de la lecture
    /// `start` : la valeur lue peut précéder la suppression.
    fn user_deleted_after(&self, id: Uuid, start: u64) -> bool {
        self.user_tombstones
            .get(&id)
            .is_some_and(|stamp| *stamp > start)
    }

    fn group_deleted_after(&self, id: Uuid, start: u64) -> bool {
        self.group_tombstones
            .get(&id)
            .is_some_and(|stamp| *stamp > start)
    }

    /// Vrai si une valeur de groupe lue à `start` n'apporte rien : groupe
    /// supprimé depuis, ou version déjà en RAM au moins aussi récente.
    fn group_is_stale(&self, id: Uuid, version: i64, start: u64) -> bool {
        self.group_deleted_after(id, start)
            || self
                .groups
                .get(&id)
                .is_some_and(|c| c.group.meta.version >= version)
    }

    /// Applique un utilisateur lu dans PostgreSQL par une lecture commencée
    /// à `start`, avec la garde de version (voir l'en-tête du module).
    fn apply_user(&mut self, record: UserRecord, start: u64) {
        let id = record.user.id;
        let stale = self.user_deleted_after(id, start)
            || self
                .users
                .get(&id)
                .is_some_and(|c| c.user.meta.version >= record.user.meta.version);
        if !stale {
            self.upsert_user(record.user, record.posix, record.password_hash);
        }
    }

    /// Applique un groupe lu à `start`, membres déjà résolus (valeur rendue
    /// par une écriture), avec la garde de version. Les membres supprimés
    /// depuis la lecture sont écartés.
    fn apply_group(&mut self, mut group: Group, gid: Option<i64>, start: u64) {
        if self.group_is_stale(group.id, group.meta.version, start) {
            return;
        }
        group
            .members
            .retain(|m| !self.user_deleted_after(m.value, start));
        let old = self.snapshot_group(group.id);
        self.swap_group(old, group, gid);
    }

    /// Applique un groupe lu par le resync (ids des membres seuls).
    fn apply_group_record(&mut self, record: GroupRecord, start: u64) {
        if self.group_is_stale(record.group.id, record.group.meta.version, start) {
            return;
        }
        let mut group = record.group;
        group.members = self.member_refs(&record.member_ids);
        self.apply_group(group, record.gid_number, start);
    }

    /// `MemberRef` d'une liste d'ids : `display` = `userName` courant,
    /// ordre de `ORDER BY u.user_name` (octet). Un id encore inconnu garde
    /// `display` vide : son application le renseignera (`upsert_user`).
    fn member_refs(&self, ids: &[Uuid]) -> Vec<MemberRef> {
        let mut members: Vec<MemberRef> = ids
            .iter()
            .map(|id| MemberRef {
                value: *id,
                display: self.users.get(id).map(|c| c.user.user_name.clone()),
                ref_: None,
            })
            .collect();
        members.sort_by(|a, b| a.display.cmp(&b.display));
        members
    }

    /// Applique les changements d'un resync incrémental lus à `start`.
    /// Les suppressions reçoivent le tampon `stamp`. Utilisateurs d'abord :
    /// les groupes résolvent le nom de leurs membres.
    fn apply_changes(&mut self, changes: Changes, start: u64, stamp: u64) {
        for record in changes.users {
            self.apply_user(record, start);
        }
        for record in changes.groups {
            self.apply_group_record(record, start);
        }
        for tombstone in changes.tombstones {
            match tombstone.kind {
                ResourceKind::User => self.remove_user(tombstone.id, stamp),
                ResourceKind::Group => self.remove_group(tombstone.id, stamp),
            }
        }
        self.watermark = self.watermark.max(Some(changes.watermark));
    }

    /// Purge les pierres tombales qu'aucune lecture en vol ne précède
    /// (`oldest` : début de la plus ancienne, voir [`Clock::oldest`]).
    fn purge_tombstones(&mut self, oldest: u64) {
        self.user_tombstones.retain(|_, stamp| *stamp > oldest);
        self.group_tombstones.retain(|_, stamp| *stamp > oldest);
    }

    /// État complet depuis un snapshot PostgreSQL (hors verrou).
    fn from_snapshot(snapshot: Snapshot) -> State {
        let mut state = State::default();
        for record in snapshot.users {
            state.put_user(record.user, record.posix, record.password_hash);
        }
        for record in snapshot.groups {
            let mut group = record.group;
            group.members = state.member_refs(&record.member_ids);
            state.put_group(group, record.gid_number);
        }
        state.watermark = Some(snapshot.watermark);
        state.dirty = Dirty::default();
        state
    }

    /// Reporte dans un état neuf, lu par un snapshot commencé à `start`, ce
    /// que l'état courant a appris pendant cette lecture : les entrées du
    /// `journal` plus récentes que le snapshot, et les suppressions
    /// postérieures à `start`. Les pierres tombales sont toutes reprises.
    fn carry_over(&mut self, current: &State, journal: &Dirty, start: u64) {
        self.user_tombstones = current.user_tombstones.clone();
        self.group_tombstones = current.group_tombstones.clone();
        for id in &journal.users {
            let Some(cached) = current.users.get(id) else {
                continue;
            };
            let newer = self
                .users
                .get(id)
                .is_none_or(|c| c.user.meta.version < cached.user.meta.version);
            if newer {
                self.upsert_user(
                    cached.user.clone(),
                    cached.posix.clone(),
                    cached.password_hash.clone(),
                );
            }
        }
        for id in &journal.groups {
            if let Some(cached) = current.groups.get(id) {
                self.apply_group(cached.group.clone(), cached.gid, start);
            }
        }
        let deleted_users: Vec<Uuid> = current
            .user_tombstones
            .iter()
            .filter(|(_, stamp)| **stamp > start)
            .map(|(id, _)| *id)
            .collect();
        for id in deleted_users {
            self.forget_user(id);
        }
        let deleted_groups: Vec<Uuid> = current
            .group_tombstones
            .iter()
            .filter(|(_, stamp)| **stamp > start)
            .map(|(id, _)| *id)
            .collect();
        for id in deleted_groups {
            self.forget_group(id);
        }
        self.watermark = self.watermark.max(current.watermark);
    }
}

fn manager_of(user: &User) -> Option<Uuid> {
    user.enterprise
        .as_ref()
        .and_then(|e| e.manager.as_ref())
        .map(|m| m.value)
}

type Observers = std::sync::RwLock<Vec<Arc<dyn CacheObserver>>>;

struct Inner {
    pg: PgDirectory,
    state: tokio::sync::RwLock<State>,
    /// Abonnements : modifiés seulement sous le verrou écriture de
    /// `state`.
    observers: Observers,
    clock: Clock,
    /// Sérialise les resynchronisations (incrémentales et complètes) : le
    /// filigrane n'a qu'un consommateur à la fois.
    sync: tokio::sync::Mutex<()>,
    /// Ids mutés pendant la lecture d'un snapshot complet (`Some` le temps
    /// d'un [`CachedDirectory::reload`]).
    journal: Mutex<Option<Dirty>>,
    stats: Counters,
}

/// Compteurs d'exploitation du cache (exposés par [`CachedDirectory::stats`]).
#[derive(Default)]
struct Counters {
    users: AtomicU64,
    groups: AtomicU64,
    resyncs_incremental: AtomicU64,
    resyncs_full: AtomicU64,
    resync_failures: AtomicU64,
    events_applied: AtomicU64,
    events_failed: AtomicU64,
    events_ignored: AtomicU64,
    listen_losses: AtomicU64,
    event_apply_nanos: AtomicU64,
    /// Secondes Unix de la dernière synchronisation réussie (0 : jamais).
    last_sync: AtomicU64,
}

impl Counters {
    fn count_entries(&self, state: &State) {
        self.users
            .store(state.users.len() as u64, Ordering::Relaxed);
        self.groups
            .store(state.groups.len() as u64, Ordering::Relaxed);
    }

    fn synced(&self) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        self.last_sync.store(now, Ordering::Relaxed);
    }
}

/// Instantané des compteurs d'exploitation du cache.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CacheStats {
    /// Entrées en RAM.
    pub users: u64,
    pub groups: u64,
    /// Resynchronisations réussies : incrémentales, et snapshots complets
    /// (démarrage exclu).
    pub resyncs_incremental: u64,
    pub resyncs_full: u64,
    /// Resynchronisations et rechargements échoués.
    pub resync_failures: u64,
    /// Événements NOTIFY appliqués, abandonnés après réessais, ou ignorés
    /// (payload ou type inconnu).
    pub events_applied: u64,
    pub events_failed: u64,
    pub events_ignored: u64,
    /// Coupures de la connexion LISTEN (chacune force un resync).
    pub listen_losses: u64,
    /// Temps cumulé à relire et appliquer les événements appliqués.
    pub event_apply: Duration,
    /// Âge de la dernière synchronisation réussie (chargement, resync ou
    /// rechargement) ; un chiffre qui dépasse l'intervalle de resync
    /// signale un cache qui ne suit plus.
    pub last_sync_age: Duration,
}

impl Inner {
    fn observers(&self) -> Vec<Arc<dyn CacheObserver>> {
        self.observers
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

/// Verrou écriture qui prévient les observateurs en se relâchant : aucune
/// mutation ne peut l'oublier.
struct Mutation<'a> {
    state: tokio::sync::RwLockWriteGuard<'a, State>,
    inner: &'a Inner,
}

impl Deref for Mutation<'_> {
    type Target = State;
    fn deref(&self) -> &State {
        &self.state
    }
}

impl DerefMut for Mutation<'_> {
    fn deref_mut(&mut self) -> &mut State {
        &mut self.state
    }
}

impl Mutation<'_> {
    fn delete_user(&mut self, id: Uuid) {
        let stamp = self.inner.clock.stamp();
        self.state.remove_user(id, stamp);
    }

    fn delete_group(&mut self, id: Uuid) {
        let stamp = self.inner.clock.stamp();
        self.state.remove_group(id, stamp);
    }
}

impl Drop for Mutation<'_> {
    fn drop(&mut self) {
        let oldest = self.inner.clock.oldest();
        self.state.purge_tombstones(oldest);
        self.inner.stats.count_entries(&self.state);
        let dirty = std::mem::take(&mut self.state.dirty);
        if dirty.is_empty() {
            return;
        }
        if let Some(journal) = lock(&self.inner.journal).as_mut() {
            journal.users.extend(dirty.users.iter().copied());
            journal.groups.extend(dirty.groups.iter().copied());
        }
        for observer in self.inner.observers() {
            observer.apply(CacheView { state: &self.state }, &dirty);
        }
    }
}

/// [`Directory`] avec index RAM : lectures servies depuis la mémoire,
/// écritures déléguées à PostgreSQL puis répercutées dans les index.
///
/// Clonable : le clone PARTAGE l'état interne (`Arc` sur le verrou et le
/// pool — un pool `sqlx` est lui-même un handle). Les deux vues du binaire
/// (SCIM et LDAP) partagent UNE instance de l'annuaire via des clones.
///
/// Plusieurs instances peuvent servir derrière un load-balancer : les
/// écritures locales ANNONCENT les autres instances par `pg_notify`, dans
/// la même transaction. Pour voir les écritures des AUTRES instances,
/// appeler [`CachedDirectory::watch`] une fois après le chargement. Une
/// écriture SQL directe n'est visible qu'au resync suivant (si elle met à
/// jour `change_xid`) ou après [`CachedDirectory::reload`].
#[derive(Clone)]
pub struct CachedDirectory {
    inner: Arc<Inner>,
}

impl CachedDirectory {
    /// Intervalle par défaut du resync incrémental périodique (filet
    /// anti-NOTIFY perdus) : 5 minutes. Paramétrable via
    /// [`CachedDirectory::watch_with`] (les tests passent ex. 50 ms).
    pub const DEFAULT_RESYNC_INTERVAL: Duration = Duration::from_secs(5 * 60);

    /// Eager load de tout l'annuaire (voir l'en-tête du module) : un
    /// snapshot PostgreSQL (utilisateurs avec POSIX, hash et version,
    /// groupes avec les ids de leurs membres) et son filigrane.
    pub async fn load(pg: PgDirectory) -> Result<Self, DirectoryError> {
        let state = State::from_snapshot(pg.snapshot().await?);
        let stats = Counters::default();
        stats.count_entries(&state);
        stats.synced();
        Ok(Self {
            inner: Arc::new(Inner {
                pg,
                state: tokio::sync::RwLock::new(state),
                observers: Observers::default(),
                clock: Clock::default(),
                sync: tokio::sync::Mutex::new(()),
                journal: Mutex::new(None),
                stats,
            }),
        })
    }

    /// Compteurs d'exploitation, sans verrou : à lire à chaque scrape.
    pub fn stats(&self) -> CacheStats {
        let c = &self.inner.stats;
        let get = |a: &AtomicU64| a.load(Ordering::Relaxed);
        let last_sync = get(&c.last_sync);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        CacheStats {
            users: get(&c.users),
            groups: get(&c.groups),
            resyncs_incremental: get(&c.resyncs_incremental),
            resyncs_full: get(&c.resyncs_full),
            resync_failures: get(&c.resync_failures),
            events_applied: get(&c.events_applied),
            events_failed: get(&c.events_failed),
            events_ignored: get(&c.events_ignored),
            listen_losses: get(&c.listen_losses),
            event_apply: Duration::from_nanos(get(&c.event_apply_nanos)),
            last_sync_age: Duration::from_secs(now.saturating_sub(last_sync)),
        }
    }

    /// Recharge TOUT l'annuaire depuis un snapshot PostgreSQL et remplace
    /// l'état RAM d'un bloc (les lecteurs concurrents voient l'ancien ou le
    /// nouveau, jamais un mélange). L'état neuf est construit hors verrou ;
    /// les écritures appliquées pendant la lecture y sont reportées (voir
    /// [`State::carry_over`]) : l'échange ne fait reculer aucune entrée.
    ///
    /// Sert quand le filigrane a expiré, et aux tests (écriture SQL directe
    /// sans pierre tombale).
    pub async fn reload(&self) -> Result<(), DirectoryError> {
        let _sync = self.inner.sync.lock().await;
        let result = self.reload_serialized().await;
        if result.is_err() {
            self.inner
                .stats
                .resync_failures
                .fetch_add(1, Ordering::Relaxed);
        }
        result
    }

    /// [`Self::reload`], le verrou `sync` déjà pris.
    async fn reload_serialized(&self) -> Result<(), DirectoryError> {
        *lock(&self.inner.journal) = Some(Dirty::default());
        let result = self.swap_in_snapshot().await;
        *lock(&self.inner.journal) = None;
        if result.is_ok() {
            self.inner
                .stats
                .resyncs_full
                .fetch_add(1, Ordering::Relaxed);
            self.inner.stats.synced();
        }
        result
    }

    async fn swap_in_snapshot(&self) -> Result<(), DirectoryError> {
        // Le journal est ouvert AVANT le ticket : toute écriture appliquée
        // après le début de la lecture y figure.
        let ticket = self.inner.clock.ticket();
        let mut state = State::from_snapshot(self.inner.pg.snapshot().await?);
        // Les index dérivés se construisent HORS verrou, comme l'état.
        let observers = self.inner.observers();
        let late;
        let mut publish: Vec<_> = observers
            .iter()
            .map(|o| o.prepare(CacheView { state: &state }))
            .collect();
        let mut current = self.inner.state.write().await;
        // Abonné pendant la construction : le rattraper sous le verrou.
        late = self.inner.observers();
        for observer in late.iter().skip(observers.len()) {
            publish.push(observer.prepare(CacheView { state: &state }));
        }
        // Sous le verrou écriture, aucune mutation n'est en cours : le
        // journal est complet.
        let journal = lock(&self.inner.journal).take().unwrap_or_default();
        state.carry_over(&current, &journal, ticket.start);
        let previous = std::mem::replace(&mut *current, state);
        self.inner.stats.count_entries(&current);
        for commit in publish {
            commit();
        }
        // Les index publiés précèdent le report : le leur appliquer.
        let dirty = std::mem::take(&mut current.dirty);
        if !dirty.is_empty() {
            for observer in &late {
                observer.apply(CacheView { state: &current }, &dirty);
            }
        }
        drop(current);
        drop(previous);
        Ok(())
    }

    /// Resynchronisation incrémentale : applique les lignes écrites et les
    /// suppressions depuis le filigrane courant, avec la garde de version
    /// (relire une ligne déjà vue ne coûte qu'une comparaison). Bascule sur
    /// [`Self::reload`] si le filigrane a expiré. Le verrou écriture n'est
    /// pris que pour appliquer, jamais pendant la lecture PostgreSQL.
    pub async fn resync(&self) -> Result<(), DirectoryError> {
        let _sync = self.inner.sync.lock().await;
        let result = self.resync_serialized().await;
        if result.is_err() {
            self.inner
                .stats
                .resync_failures
                .fetch_add(1, Ordering::Relaxed);
        }
        result
    }

    /// [`Self::resync`], le verrou `sync` déjà pris.
    async fn resync_serialized(&self) -> Result<(), DirectoryError> {
        let since = self.inner.state.read().await.watermark;
        let Some(since) = since else {
            return self.reload_serialized().await;
        };
        let ticket = self.inner.clock.ticket();
        match self.inner.pg.changes_since(since).await? {
            ChangesSince::Expired => {
                drop(ticket);
                tracing::info!(watermark = %since, "filigrane expiré : snapshot complet");
                self.reload_serialized().await
            }
            ChangesSince::Changes(changes) => {
                let mut state = self.mutate().await;
                let stamp = self.inner.clock.stamp();
                state.apply_changes(changes, ticket.start, stamp);
                drop(state);
                self.inner
                    .stats
                    .resyncs_incremental
                    .fetch_add(1, Ordering::Relaxed);
                self.inner.stats.synced();
                Ok(())
            }
        }
    }

    async fn mutate(&self) -> Mutation<'_> {
        Mutation {
            state: self.inner.state.write().await,
            inner: &self.inner,
        }
    }

    /// Relit un utilisateur et l'applique (garde de version) ; le retire
    /// s'il n'existe plus. Chemin commun des écritures locales, des NOTIFY
    /// et du re-hachage.
    async fn refresh_user(&self, id: Uuid) -> Result<(), DirectoryError> {
        let ticket = self.inner.clock.ticket();
        let record = self.inner.pg.user_record(id).await?;
        let mut state = self.mutate().await;
        match record {
            Some(record) => state.apply_user(record, ticket.start),
            None => state.delete_user(id),
        }
        Ok(())
    }

    /// Relit un groupe et l'applique (garde de version) ; le retire s'il
    /// n'existe plus.
    async fn refresh_group(&self, id: Uuid) -> Result<(), DirectoryError> {
        let ticket = self.inner.clock.ticket();
        let record = self.inner.pg.group_record(id).await?;
        let mut state = self.mutate().await;
        match record {
            Some(record) => state.apply_group_record(record, ticket.start),
            None => state.delete_group(id),
        }
        Ok(())
    }

    /// Après une écriture utilisateur commitée : l'appliquer dans l'index.
    /// Un échec ne fait pas échouer l'écriture (déjà commitée) : l'index
    /// suivra au NOTIFY ou au resync.
    async fn after_user_write(&self, id: Uuid) {
        if let Err(err) = self.refresh_user(id).await {
            tracing::warn!(id = %id, error = %err, "écriture commitée, index RAM en retard");
        }
    }

    /// Après une écriture de groupe commitée : applique la valeur rendue
    /// par l'écriture (membres résolus), lue sous le ticket `start`. Le
    /// `gidNumber`, stable, vient de la RAM, ou de la base pour un groupe
    /// nouveau.
    async fn after_group_write(&self, group: &Group, start: u64) {
        let cached = self
            .inner
            .state
            .read()
            .await
            .groups
            .get(&group.id)
            .map(|c| c.gid);
        let gid = match cached {
            Some(gid) => Ok(gid),
            None => self.inner.pg.get_group_gid_number(group.id).await,
        };
        match gid {
            Ok(gid) => self.mutate().await.apply_group(group.clone(), gid, start),
            Err(err) => {
                tracing::warn!(id = %group.id, error = %err, "écriture commitée, index RAM en retard");
            }
        }
    }

    /// Re-hachage d'un hash hérité après un bind réussi, en tâche de fond :
    /// le bind ne dépend pas de PostgreSQL. L'index suit par relecture.
    fn spawn_rehash(&self, id: Uuid, old_hash: String, password: &str) {
        let directory = self.clone();
        let password = Zeroizing::new(password.to_owned());
        tokio::spawn(async move {
            directory.inner.pg.rehash(id, &old_hash, &password).await;
            if let Err(err) = directory.refresh_user(id).await {
                tracing::debug!(id = %id, error = %err, "relecture après re-hachage");
            }
        });
    }
}

#[async_trait::async_trait]
impl Directory for CachedDirectory {
    // ---------------------------------------------------------- lectures

    /// Page d'utilisateurs : itération ordonnée de l'index `user_order`
    /// (ordre octet = `ORDER BY u.user_name`), `groups` dérivés de
    /// l'index inverse. Aucun SQL.
    async fn list_users(&self, page: PageReq) -> Result<Page<User>, DirectoryError> {
        let state = self.inner.state.read().await;
        let (skip, take) = page_slice(page);
        let items = state
            .user_order
            .values()
            .skip(skip)
            .take(take)
            .filter_map(|id| state.user_with_groups(*id))
            .collect();
        Ok(Page {
            total_results: state.users.len() as i64,
            items,
        })
    }

    /// Utilisateur par id depuis la HashMap RAM ; `groups` dérivés.
    async fn get_user(&self, id: Uuid) -> Result<Option<User>, DirectoryError> {
        let state = self.inner.state.read().await;
        Ok(state.user_with_groups(id))
    }

    /// Page de groupes : itération ordonnée de l'index `group_order`
    /// (ordre octet = `ORDER BY display_name`), membres stockés dans
    /// l'entrée RAM. Aucun SQL.
    async fn list_groups(&self, page: PageReq) -> Result<Page<Group>, DirectoryError> {
        let state = self.inner.state.read().await;
        let (skip, take) = page_slice(page);
        let items = state
            .group_order
            .values()
            .skip(skip)
            .take(take)
            .filter_map(|id| state.groups.get(id).map(|cg| cg.group.clone()))
            .collect();
        Ok(Page {
            total_results: state.groups.len() as i64,
            items,
        })
    }

    /// Groupe par id : les membres sont stockés dans l'entrée RAM.
    async fn get_group(&self, id: Uuid) -> Result<Option<Group>, DirectoryError> {
        let state = self.inner.state.read().await;
        Ok(state.groups.get(&id).map(|cg| cg.group.clone()))
    }

    /// Par `userName`, insensible à la casse (index `lower(user_name)`),
    /// comme l'unicité en base.
    async fn get_user_by_user_name(&self, user_name: &str) -> Result<Option<User>, DirectoryError> {
        let state = self.inner.state.read().await;
        let id = state.uid_index.get(&user_name.to_lowercase()).copied();
        Ok(id.and_then(|id| state.user_with_groups(id)))
    }

    /// Attributs POSIX stockés dans l'entrée RAM à l'écriture.
    async fn get_posix_account(&self, id: Uuid) -> Result<Option<PosixAccount>, DirectoryError> {
        let state = self.inner.state.read().await;
        Ok(state.users.get(&id).and_then(|cu| cu.posix.clone()))
    }

    /// `posixAccount` d'un lot : servis depuis la RAM en une passe.
    async fn get_posix_accounts(
        &self,
        ids: &[Uuid],
    ) -> Result<HashMap<Uuid, PosixAccount>, DirectoryError> {
        let state = self.inner.state.read().await;
        Ok(ids
            .iter()
            .filter_map(|id| {
                state
                    .users
                    .get(id)
                    .and_then(|cu| cu.posix.clone())
                    .map(|posix| (*id, posix))
            })
            .collect())
    }

    /// `gidNumber` stocké dans l'entrée RAM du groupe.
    async fn get_group_gid_number(&self, id: Uuid) -> Result<Option<i64>, DirectoryError> {
        let state = self.inner.state.read().await;
        Ok(state.groups.get(&id).and_then(|cg| cg.gid))
    }

    /// `gidNumber` d'un lot : servis depuis la RAM en une passe.
    async fn get_group_gid_numbers(
        &self,
        ids: &[Uuid],
    ) -> Result<HashMap<Uuid, i64>, DirectoryError> {
        let state = self.inner.state.read().await;
        Ok(ids
            .iter()
            .filter_map(|id| {
                state
                    .groups
                    .get(id)
                    .and_then(|cg| cg.gid)
                    .map(|gid| (*id, gid))
            })
            .collect())
    }

    /// Abonne un index dérivé (voir [`CacheObserver`]). Il est construit
    /// ici, sous le verrou écriture : à l'ouverture d'une vue, pas en
    /// charge.
    async fn observe(&self, observer: Arc<dyn CacheObserver>) -> Option<Arc<dyn CacheObserver>> {
        let state = self.inner.state.write().await;
        let key = observer.key();
        if let Some(known) = self.inner.observers().into_iter().find(|o| o.key() == key) {
            return Some(known);
        }
        observer.prepare(CacheView { state: &state })();
        self.inner
            .observers
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(Arc::clone(&observer));
        Some(observer)
    }

    // ------------------------------------------------------------ filtres
    // Servis depuis la RAM (voir « Filtrage SCIM » dans l'en-tête).

    async fn list_users_filtered(
        &self,
        filter: &ScimFilter,
        page: PageReq,
    ) -> Result<Page<User>, DirectoryError> {
        // Validation par le compilateur SQL : mêmes refus que PostgreSQL,
        // même quand aucun candidat n'est évalué.
        crate::filter::compile_user_filter(filter, &mut Vec::new())?;
        let state = self.inner.state.read().await;
        let ids = state.users_matching(filter)?;
        let (skip, take) = page_slice(page);
        let items = ids
            .iter()
            .skip(skip)
            .take(take)
            .filter_map(|id| state.user_with_groups(*id))
            .collect();
        Ok(Page {
            total_results: ids.len() as i64,
            items,
        })
    }

    async fn list_groups_filtered(
        &self,
        filter: &ScimFilter,
        page: PageReq,
    ) -> Result<Page<Group>, DirectoryError> {
        crate::filter::compile_group_filter(filter, &mut Vec::new())?;
        let state = self.inner.state.read().await;
        let ids = state.groups_matching(filter)?;
        let (skip, take) = page_slice(page);
        let items = ids
            .iter()
            .skip(skip)
            .take(take)
            .filter_map(|id| state.groups.get(id).map(|cg| cg.group.clone()))
            .collect();
        Ok(Page {
            total_results: ids.len() as i64,
            items,
        })
    }

    /// Bind servi depuis la RAM (voir l'en-tête du module) : mêmes issues
    /// et même coût que `pg::bind`, sans aller-retour PostgreSQL. Chaque
    /// tentative est auditée par l'écrivain asynchrone.
    async fn verify_bind(
        &self,
        user_name: &str,
        password: &str,
    ) -> Result<Option<User>, DirectoryError> {
        let pg = &self.inner.pg;
        // Mot de passe vide : refusé sans consulter de compte ni le KDF
        // (RFC 4513 §5.1.2), comme `pg::bind`.
        if password.is_empty() {
            pg.audit_bind(user_name, false, None).await?;
            return Ok(None);
        }
        let account = {
            let state = self.inner.state.read().await;
            state
                .uid_index
                .get(&user_name.to_lowercase())
                .and_then(|id| state.users.get(id))
                .map(|c| (c.user.id, c.user.active, c.password_hash.clone()))
        };
        let stored = account.as_ref().and_then(|(_, _, hash)| hash.as_deref());
        // TOUJOURS un calcul : compte inconnu ou sans hash => vérification
        // factice aux paramètres courants.
        let verdict = pg.kdf().verify(stored, password).await;
        let Some((id, active, hash)) = account else {
            pg.audit_bind(user_name, false, None).await?;
            return Ok(None);
        };
        // `active` APRÈS la vérification : même coût pour un compte inactif.
        if !(verdict.ok && active) {
            pg.audit_bind(user_name, false, Some(id)).await?;
            return Ok(None);
        }
        if verdict.needs_rehash
            && let Some(old) = hash
        {
            self.spawn_rehash(id, old, password);
        }
        // Supprimé pendant la vérification : échec.
        let user = self.inner.state.read().await.user_with_groups(id);
        pg.audit_bind(user_name, user.is_some(), Some(id)).await?;
        Ok(user)
    }

    async fn audit_bind_attempt(
        &self,
        dn: &str,
        success: bool,
        detail: &str,
    ) -> Result<(), DirectoryError> {
        self.inner.pg.audit_bind_attempt(dn, success, detail).await
    }

    async fn audit_service_bind(&self, actor: &str, success: bool) -> Result<(), DirectoryError> {
        self.inner.pg.audit_service_bind(actor, success).await
    }

    // --------------------------------------------------------- écritures
    // Chaque écriture passe par PostgreSQL (source de vérité, audit,
    // transactions, KDF) SANS verrou, puis applique le résultat sous le
    // verrou écriture, avec la garde de version (voir l'en-tête du module).
    // En cas d'erreur PostgreSQL, la RAM est intacte.

    async fn create_user(&self, input: UserInput) -> Result<User, DirectoryError> {
        let user = self.inner.pg.create_user(input).await?;
        self.after_user_write(user.id).await;
        Ok(user)
    }

    async fn replace_user(&self, id: Uuid, input: UserInput) -> Result<User, DirectoryError> {
        let user = self.inner.pg.replace_user(id, input).await?;
        self.after_user_write(id).await;
        Ok(user)
    }

    async fn patch_user(&self, id: Uuid, ops: Vec<PatchOp>) -> Result<User, DirectoryError> {
        let user = self.inner.pg.patch_user(id, ops).await?;
        self.after_user_write(id).await;
        Ok(user)
    }

    async fn delete_user(&self, id: Uuid) -> Result<(), DirectoryError> {
        self.inner.pg.delete_user(id).await?;
        self.mutate().await.delete_user(id);
        Ok(())
    }

    async fn create_group(&self, input: GroupInput) -> Result<Group, DirectoryError> {
        let ticket = self.inner.clock.ticket();
        let group = self.inner.pg.create_group(input).await?;
        self.after_group_write(&group, ticket.start).await;
        Ok(group)
    }

    async fn replace_group(&self, id: Uuid, input: GroupInput) -> Result<Group, DirectoryError> {
        let ticket = self.inner.clock.ticket();
        let group = self.inner.pg.replace_group(id, input).await?;
        self.after_group_write(&group, ticket.start).await;
        Ok(group)
    }

    async fn patch_group(&self, id: Uuid, ops: Vec<PatchOp>) -> Result<Group, DirectoryError> {
        let ticket = self.inner.clock.ticket();
        let group = self.inner.pg.patch_group(id, ops).await?;
        self.after_group_write(&group, ticket.start).await;
        Ok(group)
    }

    async fn delete_group(&self, id: Uuid) -> Result<(), DirectoryError> {
        self.inner.pg.delete_group(id).await?;
        self.mutate().await.delete_group(id);
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// A2 : synchronisation temps réel inter-instances (LISTEN/NOTIFY).
// ---------------------------------------------------------------------------

/// Événement du canal `ldap_scim_cache` — CONTRAT FIGÉ inter-instances,
/// voir l'en-tête du module : un pointeur d'invalidation, pas un diff.
#[derive(Debug, Deserialize)]
struct CacheEvent {
    kind: String,
    id: Uuid,
    op: String,
}

/// Nom du canal NOTIFY (contrat figé, même littéral que dans `pg::write`).
const NOTIFY_CHANNEL: &str = "ldap_scim_cache";

/// Handle de la tâche d'écoute du canal de synchronisation. Le garder
/// vivant aussi longtemps que l'instance sert : le drop ferme le canal
/// et la tâche s'arrête proprement (les autres instances continuent
/// sans celle-ci). [`WatchHandle::stop`] pour un arrêt explicite
/// (tests, arrêt contrôlé).
pub struct WatchHandle {
    shutdown: tokio::sync::watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl WatchHandle {
    /// Arrête l'écoute et attend la fin effective de la tâche.
    pub async fn stop(self) {
        let _ = self.shutdown.send(true);
        let _ = self.task.await;
    }
}

impl CachedDirectory {
    /// Écoute `ldap_scim_cache` avec l'intervalle de resync périodique
    /// par défaut ([`CachedDirectory::DEFAULT_RESYNC_INTERVAL`]).
    pub async fn watch(&self, pool: PgPool) -> Result<WatchHandle, DirectoryError> {
        self.watch_with(pool, Self::DEFAULT_RESYNC_INTERVAL).await
    }

    /// Écoute `ldap_scim_cache` et maintient l'index à jour en temps
    /// réel. À appeler UNE fois après [`CachedDirectory::load`].
    ///
    /// LISTEN d'abord, PUIS resync incrémental depuis le filigrane du
    /// chargement : ce qui a été commité avant le branchement est relu, ce
    /// qui arrive pendant est en file. L'application est idempotente (garde
    /// de version), ce recouvrement ne corrompt rien : aucun trou.
    ///
    /// Filets de sécurité contre les NOTIFY perdus (PostgreSQL ne les
    /// file pas en cas de coupure de la connexion LISTEN) :
    /// - `try_recv()` renvoie `Ok(None)` quand la connexion est morte
    ///   (sqlx reconnecte alors tout seul) : resync AVANT de reprendre ;
    /// - un resync périodique toutes les `resync` (défaut 5 min ;
    ///   `watch_with(pool, 50ms)` dans les tests).
    ///
    /// Chaque événement coûte une relecture par id ; un resync ne relit que
    /// ce qui a changé depuis le filigrane.
    pub async fn watch_with(
        &self,
        pool: PgPool,
        resync: Duration,
    ) -> Result<WatchHandle, DirectoryError> {
        // LISTEN actif AVANT le resync : les événements émis pendant la
        // resynchronisation sont en file, aucun trou.
        let mut listener = PgListener::connect_with(&pool).await?;
        listener.listen(NOTIFY_CHANNEL).await?;
        self.resync().await?;

        let directory = self.clone();
        let (shutdown, mut shutdown_rx) = tokio::sync::watch::channel(false);
        let task = tokio::spawn(async move {
            let mut ticks = tokio::time::interval(resync);
            // Le premier tick d'un interval tokio est immédiat : on le
            // consomme (le resync de branchement vient d'être fait).
            ticks.tick().await;
            loop {
                tokio::select! {
                    // stop() ou drop du handle : sortie propre.
                    _ = shutdown_rx.changed() => return,
                    // Filet de sécurité périodique : rattrape les NOTIFY
                    // perdus et les écritures SQL directes.
                    _ = ticks.tick() => {
                        if let Err(e) = directory.resync().await {
                            tracing::warn!(error = %e, "resync périodique échoué");
                        }
                    }
                    // try_recv (et PAS recv) : recv() masque la perte de
                    // connexion (reconnexion transparente) ; try_recv()
                    // renvoie Ok(None) quand la connexion est morte, ce
                    // qui est notre signal de resync.
                    event = listener.try_recv() => match event {
                        Ok(Some(notification)) => {
                            directory
                                .apply_notification(notification.payload())
                                .await
                        }
                        Ok(None) => {
                            // Connexion LISTEN perdue : les NOTIFY de
                            // l'intervalle sont perdus => resync AVANT de
                            // reprendre. sqlx a déjà reconnecté + re-LISTEN.
                            tracing::warn!("connexion LISTEN perdue : resync");
                            directory
                                .inner
                                .stats
                                .listen_losses
                                .fetch_add(1, Ordering::Relaxed);
                            if let Err(e) = directory.resync().await {
                                tracing::warn!(error = %e, "resync post-coupure échoué");
                            }
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, "réception NOTIFY interrompue");
                            tokio::time::sleep(Duration::from_millis(100)).await;
                        }
                    }
                }
            }
        });
        Ok(WatchHandle { shutdown, task })
    }

    /// Applique UN événement : parse puis mise à jour ciblée avec retry
    /// borné (la ligne annoncée est commitée — NOTIFY part après le
    /// commit — donc un échec de lecture est transitoire). Ne panique
    /// jamais : la tâche d'écoute doit survivre à un événement malade.
    async fn apply_notification(&self, payload: &str) {
        let event: CacheEvent = match serde_json::from_str(payload) {
            Ok(event) => event,
            Err(e) => {
                // Compatibilité descendante : un payload inconnu est
                // ignoré, l'écoute continue.
                tracing::warn!(payload = %payload, error = %e, "payload NOTIFY ignoré");
                self.inner
                    .stats
                    .events_ignored
                    .fetch_add(1, Ordering::Relaxed);
                return;
            }
        };
        const ATTEMPTS: u32 = 3;
        let started = std::time::Instant::now();
        for attempt in 1..=ATTEMPTS {
            match self.apply_event(&event).await {
                Ok(()) => {
                    let stats = &self.inner.stats;
                    stats.events_applied.fetch_add(1, Ordering::Relaxed);
                    stats.event_apply_nanos.fetch_add(
                        u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX),
                        Ordering::Relaxed,
                    );
                    return;
                }
                Err(e) if attempt == ATTEMPTS => {
                    self.inner
                        .stats
                        .events_failed
                        .fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(
                        kind = %event.kind, id = %event.id, error = %e,
                        "événement non appliqué : l'entrée restera périmée \
                         jusqu'au prochain événement la concernant ou au \
                         prochain resync"
                    );
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(25)).await,
            }
        }
    }

    /// Mise à jour CIBLÉE de l'index pour un événement : relecture de la
    /// ligne par id (verrou écriture pris APRÈS la lecture), application
    /// avec la garde de version. Rejouer un événement ou l'appliquer hors
    /// ordre converge toujours vers l'état de la base.
    async fn apply_event(&self, event: &CacheEvent) -> Result<(), DirectoryError> {
        match (event.kind.as_str(), event.op.as_str()) {
            ("user", "upsert") => self.refresh_user(event.id).await,
            ("group", "upsert") => self.refresh_group(event.id).await,
            // Pas de lecture : la suppression est idempotente.
            ("user", "delete") => {
                self.mutate().await.delete_user(event.id);
                Ok(())
            }
            ("group", "delete") => {
                self.mutate().await.delete_group(event.id);
                Ok(())
            }
            _ => {
                tracing::warn!(
                    kind = %event.kind, op = %event.op,
                    "événement hors contrat ignoré (contrat figé : \
                     user|group × upsert|delete)"
                );
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    //! Garde de version, pierres tombales et report du journal, sur l'état
    //! seul (sans PostgreSQL). Les tests d'intégration sont dans
    //! `tests/cache*.rs`.

    use super::*;
    use crate::model::Meta;
    use chrono::{TimeZone, Utc};

    fn meta(kind: &str, version: i64, second: u32) -> Meta {
        let at = Utc.with_ymd_and_hms(2026, 12, 8, 12, 0, second).unwrap();
        Meta {
            resource_type: kind.into(),
            created: at,
            last_modified: at,
            location: None,
            version,
        }
    }

    fn user(id: Uuid, name: &str, version: i64, second: u32) -> UserRecord {
        UserRecord {
            user: User {
                id,
                external_id: None,
                user_name: name.into(),
                name: None,
                display_name: None,
                emails: Vec::new(),
                active: true,
                groups: Vec::new(),
                enterprise: None,
                meta: meta("User", version, second),
            },
            posix: None,
            password_hash: Some(format!("hash-{version}")),
        }
    }

    fn group(id: Uuid, name: &str, version: i64, members: &[Uuid]) -> GroupRecord {
        GroupRecord {
            group: Group {
                id,
                external_id: None,
                display_name: name.into(),
                members: Vec::new(),
                meta: meta("Group", version, 0),
            },
            member_ids: members.to_vec(),
            gid_number: Some(5000),
        }
    }

    fn name_of(state: &State, id: Uuid) -> Option<&str> {
        state.users.get(&id).map(|c| c.user.user_name.as_str())
    }

    #[test]
    fn la_version_decide_et_pas_last_modified() {
        let mut state = State::default();
        let id = Uuid::new_v4();
        // v3 a commencé plus tôt (last_modified plus ancien) mais a commité
        // après v2 : c'est le scénario qui trompait la garde `last_modified`.
        state.apply_user(user(id, "v3", 3, 0), 0);
        state.apply_user(user(id, "v2", 2, 30), 0);
        assert_eq!(name_of(&state, id), Some("v3"));
        assert_eq!(
            state.users[&id].password_hash.as_deref(),
            Some("hash-3"),
            "le hash suit la version retenue"
        );
        // Rejouer la même version ne change rien ; une plus récente gagne.
        state.apply_user(user(id, "v3-bis", 3, 0), 0);
        assert_eq!(name_of(&state, id), Some("v3"));
        state.apply_user(user(id, "v4", 4, 1), 0);
        assert_eq!(name_of(&state, id), Some("v4"));
        assert_eq!(state.uid_index.get("v4"), Some(&id));
        assert!(!state.uid_index.contains_key("v3"), "ancien nom désindexé");
    }

    #[test]
    fn une_lecture_anterieure_a_la_suppression_ne_ressuscite_rien() {
        let clock = Clock::default();
        let mut state = State::default();
        let id = Uuid::new_v4();
        state.apply_user(user(id, "alice", 1, 0), 0);

        let before = clock.ticket();
        state.remove_user(id, clock.stamp());
        // La lecture a commencé avant la suppression : ignorée.
        state.apply_user(user(id, "alice", 2, 1), before.start);
        assert!(name_of(&state, id).is_none());
        // Une lecture commencée après la suppression fait foi.
        let after = clock.ticket();
        state.apply_user(user(id, "alice", 1, 2), after.start);
        assert_eq!(name_of(&state, id), Some("alice"));
    }

    #[test]
    fn un_groupe_lu_avant_la_suppression_d_un_membre_ne_le_reference_plus() {
        let clock = Clock::default();
        let mut state = State::default();
        let (kept, gone, gid) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        state.apply_user(user(kept, "kept", 1, 0), 0);
        state.apply_user(user(gone, "gone", 1, 0), 0);
        let read = clock.ticket();
        state.remove_user(gone, clock.stamp());
        state.apply_group_record(group(gid, "team", 1, &[gone, kept]), read.start);
        let members: Vec<Uuid> = state.groups[&gid]
            .group
            .members
            .iter()
            .map(|m| m.value)
            .collect();
        assert_eq!(members, vec![kept]);
        assert!(!state.memberships.contains_key(&gone));
    }

    #[test]
    fn un_membre_inconnu_recoit_son_nom_a_son_arrivee() {
        let mut state = State::default();
        let (early, late, gid) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        state.apply_user(user(early, "zed", 1, 0), 0);
        state.apply_group_record(group(gid, "team", 1, &[early, late]), 0);
        state.apply_user(user(late, "amy", 1, 0), 0);
        let members: Vec<(Uuid, Option<&str>)> = state.groups[&gid]
            .group
            .members
            .iter()
            .map(|m| (m.value, m.display.as_deref()))
            .collect();
        assert_eq!(members, vec![(late, Some("amy")), (early, Some("zed"))]);
    }

    #[test]
    fn une_pierre_tombale_vit_tant_qu_une_lecture_la_precede() {
        let clock = Clock::default();
        let mut state = State::default();
        let id = Uuid::new_v4();
        let reading = clock.ticket();
        state.remove_user(id, clock.stamp());
        state.purge_tombstones(clock.oldest());
        assert!(state.user_tombstones.contains_key(&id), "lecture en vol");
        drop(reading);
        state.purge_tombstones(clock.oldest());
        assert!(state.user_tombstones.is_empty());
    }

    #[test]
    fn le_report_du_journal_ne_fait_reculer_aucune_entree() {
        let clock = Clock::default();
        let (fresh, deleted, untouched) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let mut current = State::default();
        current.apply_user(user(fresh, "fresh", 1, 0), 0);
        current.apply_user(user(deleted, "deleted", 1, 0), 0);
        current.apply_user(user(untouched, "old-name", 1, 0), 0);

        // Snapshot commencé ici : il lit v1 de `fresh`, `deleted` encore
        // présent, et une version de `untouched` plus récente que la RAM.
        let read = clock.ticket();
        let mut journal = Dirty::default();
        current.apply_user(user(fresh, "fresh-v2", 2, 1), read.start);
        current.remove_user(deleted, clock.stamp());
        journal.users.extend([fresh, deleted]);

        let mut next = State::from_snapshot(Snapshot {
            users: vec![
                user(fresh, "fresh", 1, 0),
                user(deleted, "deleted", 1, 0),
                user(untouched, "new-name", 2, 0),
            ],
            groups: Vec::new(),
            watermark: Watermark(10),
        });
        next.carry_over(&current, &journal, read.start);
        assert_eq!(name_of(&next, fresh), Some("fresh-v2"));
        assert!(name_of(&next, deleted).is_none());
        assert_eq!(name_of(&next, untouched), Some("new-name"));
        assert!(next.user_tombstones.contains_key(&deleted));
    }
}
