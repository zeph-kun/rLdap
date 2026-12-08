//! Décorateur [`Directory`] : index de l'annuaire en RAM, write-through.
//!
//! Troisième adapter du seam, inspiré de l'import OpenDJ : au démarrage,
//! [`CachedDirectory::load`] charge TOUT l'annuaire en RAM (quelques
//! dizaines de milliers d'entrées au plus — chargées en quatre requêtes),
//! puis les lectures non filtrées sont servies depuis des index en
//! mémoire, sans aller-retour SQL. Les écritures traversent le
//! [`PgDirectory`] interne (source de vérité) et l'état RAM est mis à
//! jour depuis la valeur RENVOYÉE par l'écriture : jamais re-lue, donc
//! cohérente par construction.
//!
//! # Pourquoi eager et pas lazy
//!
//! La base est petite (dizaines de milliers d'entrées max, invariant de
//! taille du projet) : tout charger coûte quelques centaines de
//! millisecondes au démarrage et supprime TOUT premier défaut de cache.
//! Un chargement paresseux ajouterait un chemin SQL par lecture et des
//! états « à moitié chauds » difficiles à tester — mauvais compromis à
//! cette échelle. `reload()` reste le mécanisme de rafraîchissement
//! complet (tests, re-import).
//!
//! # Ce que le cache ne fait PAS
//!
//! - `list_users_filtered` / `list_groups_filtered` : déléguées à
//!   PostgreSQL. Le planner gère les index composés mieux que nous ne le
//!   ferions en RAM ; le cache n'a pas vocation à rivaliser avec lui.
//! - `verify_bind` / `audit_service_bind` : déléguées. Le hash du mot de
//!   passe ne quitte jamais la base (aucun secret en RAM, invariant de
//!   sécurité SPEC.md) et argon2 domine le coût d'un bind : rien à
//!   gagner à le servir en RAM.
//!
//! # Concurrence
//!
//! Un seul `tokio::sync::RwLock<State>` partagé : les lectures (qui
//! dominent très largement) prennent un verrou lecture (~nanoseconde) et
//! restent concurrentes entre elles. Les écritures prennent le verrou
//! écriture PENDANT la délégation à PostgreSQL : elles sont sérialisées
//! entre elles, ce qui garantit que l'ordre des mises à jour RAM est
//! l'ordre de commit en base. Aucune imbrication de verrous : pas de
//! deadlock possible.
//!
//! # Synchronisation multi-instances (A2)
//!
//! L'annuaire cible remplace un IBM SDS multi-serveurs : N instances
//! derrière un load-balancer, chacune avec son index RAM. Chaque écriture
//! (de N'IMPORTE QUELLE instance) émet `pg_notify('ldap_scim_cache', …)`
//! DANS sa transaction (voir `pg::write::notify`, contrat figé :
//! `{"kind":"user"|"group","id":"<uuid>","op":"upsert"|"delete"}`).
//! [`CachedDirectory::watch`] écoute ce canal et met à jour l'index de
//! manière CIBLÉE : upsert = relire la ligne par id et remplacer dans
//! les index ; delete = retirer. Jamais un reload par événement.
//!
//! Sémantique : l'événement est un POINTEUR D'INVALIDATION, pas un diff —
//! l'application relit l'état courant de la ligne, donc le rejeu, la
//! perte d'ordre inter-sessions ou le coalescing NOTIFY convergent
//! toujours vers l'état de la base. `watch()` écoute D'ABORD puis
//! resynchronise (LISTEN avant snapshot) : aucun trou au branchement.
//! Une instance qui était down rattrape tout à son démarrage (eager
//! load) puis vit en temps réel.
//!
//! Filets de sécurité contre les NOTIFY perdus (PostgreSQL ne les file
//! pas si la connexion LISTEN tombe) : `try_recv()` signale la perte de
//! connexion (`Ok(None)`) → `reload()` complet avant de reprendre, et un
//! `reload()` périodique de sécurité ([`CachedDirectory::DEFAULT_RESYNC_INTERVAL`],
//! 5 min par défaut, paramétrable via `watch_with` pour les tests).
//! Le reload ne prend le verrou écriture que pour l'échange de l'état
//! (le snapshot se fait HORS verrou) : les lectures ne sont bloquées que
//! pendant un swap de pointeurs, et un resync toutes les 5 minutes est
//! invisible dans un bench de 10 s.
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
use crate::filter::{ScimFilter, ScimValue};
use crate::model::{Group, GroupInput, GroupRef, PatchOp, PosixAccount, User, UserInput};
use crate::pg::PgDirectory;
use serde::Deserialize;
use sqlx::PgPool;
use sqlx::postgres::PgListener;
use std::any::Any;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ops::{Deref, DerefMut};
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

/// Utilisateur en RAM. Le champ `User.groups` est laissé vide en stockage :
/// il est DÉRIVÉ à la lecture de l'index inverse d'appartenance (seule
/// source de vérité de la relation), donc jamais périmé — même après un
/// renommage ou une suppression de groupe.
struct CachedUser {
    user: User,
    posix: Option<PosixAccount>,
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
/// Deux familles d'index, un seul `RwLock` : les lectures dominent, une
/// acquisition lecture coûte une nanoseconde, et un verrou unique exclut
/// les deadlocks.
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
    gid: Option<i64>,
}

/// Bornes d'une page en RAM, sémantique IDENTIQUE à `pg::page_bounds` :
/// `start_index < 1` → page 1 ; `count <= 0` → aucun item ; le total,
/// calculé séparément, reste exact dans tous les cas.
fn page_slice(page: PageReq) -> (usize, usize) {
    let skip = usize::try_from(page.start_index.max(1).saturating_sub(1)).unwrap_or(usize::MAX);
    let take = usize::try_from(page.count.max(0)).unwrap_or(usize::MAX);
    (skip, take)
}

impl State {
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

    /// Utilisateur servi depuis la RAM, `groups` dérivés.
    fn user_with_groups(&self, id: Uuid) -> Option<User> {
        let cached = self.users.get(&id)?;
        let mut user = cached.user.clone();
        user.groups = self.groups_of(id);
        Some(user)
    }

    /// Stocke/remplace une entrée utilisateur : les index suivent le nom
    /// courant (le retrait des anciennes clés en cas de renommage
    /// incombe à l'appelant, qui connaît l'ancien nom).
    fn put_user(&mut self, mut user: User, posix: Option<PosixAccount>) {
        if let Some(manager) = manager_of(&user) {
            self.reports.entry(manager).or_default().insert(user.id);
        }
        self.uid_index
            .insert(user.user_name.to_lowercase(), user.id);
        self.user_order.insert(user.user_name.clone(), user.id);
        user.groups = Vec::new();
        self.users.insert(user.id, CachedUser { user, posix });
    }

    /// Écriture ciblée d'une entrée utilisateur : remplace l'entrée et
    /// suit un éventuel renommage (index lower + ordre, MemberRef des
    /// groupes contenant l'utilisateur). UN code path partagé par le
    /// write-through local et la synchronisation inter-instances.
    fn upsert_user(&mut self, user: User, posix: Option<PosixAccount>) {
        let id = user.id;
        let old = self
            .users
            .get(&id)
            .map(|c| (c.user.user_name.clone(), manager_of(&c.user)));
        let renamed = old.as_ref().is_none_or(|(name, _)| *name != user.user_name);
        if let Some((name, manager)) = old {
            if renamed {
                self.drop_user_name(&name);
                self.refresh_member(id, &user.user_name);
            }
            self.drop_report(manager, id);
        }
        self.dirty.users.insert(id);
        if renamed {
            self.mark_neighbours(id);
        }
        self.put_user(user, posix);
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

    /// Retire un utilisateur de TOUT l'état : entrée, index userName,
    /// index inverse, et `MemberRef` dans chaque groupe le contenant
    /// (l'ordre des membres restants est préservé).
    fn remove_user(&mut self, id: Uuid) {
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
            gid: cg.gid,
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

    /// Retire un groupe supprimé : entrée, index d'ordre, index inverse
    /// de tous les anciens membres.
    fn remove_group(&mut self, id: Uuid, old: Option<GroupSnapshot>) {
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

impl Drop for Mutation<'_> {
    fn drop(&mut self) {
        let dirty = std::mem::take(&mut self.state.dirty);
        if dirty.is_empty() {
            return;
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
/// A2 — l'invariant « un seul processus écrit » est LEVÉ : plusieurs
/// instances derrière un load-balancer. Les écritures locales restent
/// write-through (RAM mise à jour depuis la valeur renvoyée) et
/// ANNONCENT les autres instances par `pg_notify`, dans la même
/// transaction. Pour voir les écritures des AUTRES instances, appeler
/// [`CachedDirectory::watch`] une fois après le chargement. Une écriture
/// SQL directe derrière le dos du cache n'est visible qu'au
/// branchement de `watch` (resynchronisation) ou après
/// [`CachedDirectory::reload`].
#[derive(Clone)]
pub struct CachedDirectory {
    inner: Arc<Inner>,
}

impl CachedDirectory {
    /// Intervalle par défaut du resync périodique de sécurité
    /// (filet anti-NOTIFY perdus) : 5 minutes. Paramétrable via
    /// [`CachedDirectory::watch_with`] (les tests passent ex. 50 ms).
    pub const DEFAULT_RESYNC_INTERVAL: Duration = Duration::from_secs(5 * 60);

    /// Eager load de tout l'annuaire (voir l'en-tête du module) : tous
    /// les groupes avec leurs membres, tous les utilisateurs avec leurs
    /// attributs POSIX, l'index inverse d'appartenance. Quatre requêtes.
    pub async fn load(pg: PgDirectory) -> Result<Self, DirectoryError> {
        let state = Self::load_state(&pg).await?;
        Ok(Self {
            inner: Arc::new(Inner {
                pg,
                state: tokio::sync::RwLock::new(state),
                observers: Observers::default(),
            }),
        })
    }

    /// Recharge TOUT l'annuaire depuis PostgreSQL et remplace l'état RAM
    /// d'un bloc (les lecteurs concurrents voient l'ancien ou le nouveau,
    /// jamais un mélange). Utilisé par les tests pour prouver le
    /// rafraîchissement après une modification SQL directe.
    pub async fn reload(&self) -> Result<(), DirectoryError> {
        let state = Self::load_state(&self.inner.pg).await?;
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
        let previous = std::mem::replace(&mut *current, state);
        for commit in publish {
            commit();
        }
        drop(current);
        drop(previous);
        Ok(())
    }

    async fn mutate(&self) -> Mutation<'_> {
        Mutation {
            state: self.inner.state.write().await,
            inner: &self.inner,
        }
    }

    /// Snapshot complet de la base vers un `State` frais : groupes d'abord
    /// (leurs membres remplissent l'index inverse), puis utilisateurs.
    async fn load_state(pg: &PgDirectory) -> Result<State, DirectoryError> {
        let mut state = State::default();

        let groups = pg.list_groups(PageReq::new(1, i64::MAX)).await?;
        let ids: Vec<Uuid> = groups.items.iter().map(|g| g.id).collect();
        let gids = pg.get_group_gid_numbers(&ids).await?;
        for group in groups.items {
            let gid = gids.get(&group.id).copied();
            state.put_group(group, gid);
        }

        let users = pg.list_users(PageReq::new(1, i64::MAX)).await?;
        let ids: Vec<Uuid> = users.items.iter().map(|u| u.id).collect();
        let posix = pg.get_posix_accounts(&ids).await?;
        for user in users.items {
            let cached_posix = posix.get(&user.id).cloned();
            state.put_user(user, cached_posix);
        }
        state.dirty = Dirty::default();
        Ok(state)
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

    // -------------------------------------------------- délégations pures
    // Filtrage composé : le planner PostgreSQL garde l'avantage (index
    // composites) ; binds : le hash reste en base et argon2 domine le
    // coût. Aucun de ces chemins ne touche l'état RAM.

    async fn list_users_filtered(
        &self,
        filter: &ScimFilter,
        page: PageReq,
    ) -> Result<Page<User>, DirectoryError> {
        // Chemin rapide RAM : userName sw "x" → parcours de plage du B-tree
        // (équivalent de l'index préfixe d'un annuaire natif).
        if let ScimFilter::Sw(path, ScimValue::Str(prefix)) = filter
            && path.attr == "username"
            && path.sub_attr.is_none()
            && path.value_filter.is_none()
        {
            let state = self.inner.state.read().await;
            let lower = prefix.to_lowercase();
            let total = state
                .uid_index
                .range(lower.clone()..)
                .take_while(|(k, _)| k.starts_with(&lower))
                .count() as i64;
            let (skip, take) = page_slice(page);
            let items = state
                .uid_index
                .range(lower.clone()..)
                .filter(|(k, _)| k.starts_with(&lower))
                .map(|(_, id)| *id)
                .skip(skip)
                .take(take)
                .filter_map(|id| state.user_with_groups(id))
                .collect();
            return Ok(Page {
                total_results: total,
                items,
            });
        }
        self.inner.pg.list_users_filtered(filter, page).await
    }

    async fn list_groups_filtered(
        &self,
        filter: &ScimFilter,
        page: PageReq,
    ) -> Result<Page<Group>, DirectoryError> {
        // Chemin rapide RAM : displayName sw "x" → plage du B-tree
        // group_lower_index (clés lower : sémantique identique au SQL
        // `lower(display_name) LIKE 'x%'` — l'index d'ordre, aux clés
        // brutes, ne serait PAS filtrable par un préfixe lower()).
        if let ScimFilter::Sw(path, ScimValue::Str(prefix)) = filter
            && path.attr == "displayname"
            && path.sub_attr.is_none()
            && path.value_filter.is_none()
        {
            let state = self.inner.state.read().await;
            let lower = prefix.to_lowercase();
            let total = state
                .group_lower_index
                .range(lower.clone()..)
                .take_while(|(k, _)| k.starts_with(&lower))
                .count() as i64;
            let (skip, take) = page_slice(page);
            let items = state
                .group_lower_index
                .range(lower.clone()..)
                .filter(|(k, _)| k.starts_with(&lower))
                .map(|(_, id)| *id)
                .skip(skip)
                .take(take)
                .filter_map(|id| state.groups.get(&id).map(|cg| cg.group.clone()))
                .collect();
            return Ok(Page {
                total_results: total,
                items,
            });
        }
        self.inner.pg.list_groups_filtered(filter, page).await
    }

    async fn verify_bind(
        &self,
        user_name: &str,
        password: &str,
    ) -> Result<Option<User>, DirectoryError> {
        self.inner.pg.verify_bind(user_name, password).await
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
    // Chaque écriture délègue à PostgreSQL (source de vérité, audit,
    // transactions, argon2) PUIS met à jour la RAM depuis la valeur
    // renvoyée. Le verrou écriture est pris AVANT la délégation : les
    // écritures sont sérialisées et l'ordre des mises à jour RAM est
    // l'ordre de commit. En cas d'erreur pg, la RAM est intacte.

    async fn create_user(&self, input: UserInput) -> Result<User, DirectoryError> {
        let mut state = self.mutate().await;
        let user = self.inner.pg.create_user(input).await?;
        let posix = self.inner.pg.get_posix_account(user.id).await?;
        state.upsert_user(user.clone(), posix);
        Ok(user)
    }

    async fn replace_user(&self, id: Uuid, input: UserInput) -> Result<User, DirectoryError> {
        let mut state = self.mutate().await;
        let user = self.inner.pg.replace_user(id, input).await?;
        let posix = self.inner.pg.get_posix_account(id).await?;
        // Renommage, index et MemberRef : code path unique d'upsert.
        state.upsert_user(user.clone(), posix);
        Ok(user)
    }

    async fn patch_user(&self, id: Uuid, ops: Vec<PatchOp>) -> Result<User, DirectoryError> {
        let mut state = self.mutate().await;
        let user = self.inner.pg.patch_user(id, ops).await?;
        let posix = self.inner.pg.get_posix_account(id).await?;
        state.upsert_user(user.clone(), posix);
        Ok(user)
    }

    async fn delete_user(&self, id: Uuid) -> Result<(), DirectoryError> {
        let mut state = self.mutate().await;
        self.inner.pg.delete_user(id).await?;
        state.remove_user(id);
        Ok(())
    }

    async fn create_group(&self, input: GroupInput) -> Result<Group, DirectoryError> {
        let mut state = self.mutate().await;
        let group = self.inner.pg.create_group(input).await?;
        let gid = self.inner.pg.get_group_gid_number(group.id).await?;
        state.put_group(group.clone(), gid);
        Ok(group)
    }

    async fn replace_group(&self, id: Uuid, input: GroupInput) -> Result<Group, DirectoryError> {
        let mut state = self.mutate().await;
        let old = state.snapshot_group(id);
        let group = self.inner.pg.replace_group(id, input).await?;
        // gidNumber : attribué à la création et stable (invariant) — on
        // garde la valeur déjà en RAM, et on ne va le chercher que si le
        // groupe n'y était pas.
        let gid = match &old {
            Some(snapshot) => snapshot.gid,
            None => self.inner.pg.get_group_gid_number(id).await?,
        };
        state.swap_group(old, group.clone(), gid);
        Ok(group)
    }

    async fn patch_group(&self, id: Uuid, ops: Vec<PatchOp>) -> Result<Group, DirectoryError> {
        let mut state = self.mutate().await;
        let old = state.snapshot_group(id);
        let group = self.inner.pg.patch_group(id, ops).await?;
        let gid = match &old {
            Some(snapshot) => snapshot.gid,
            None => self.inner.pg.get_group_gid_number(id).await?,
        };
        state.swap_group(old, group.clone(), gid);
        Ok(group)
    }

    async fn delete_group(&self, id: Uuid) -> Result<(), DirectoryError> {
        let mut state = self.mutate().await;
        let old = state.snapshot_group(id);
        self.inner.pg.delete_group(id).await?;
        state.remove_group(id, old);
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
    /// Écoute `ldap_scim_cache` et maintient l'index à jour en temps
    /// réel (A2). À appeler UNE fois après [`CachedDirectory::load`].
    ///
    /// LISTEN d'abord, PUIS resynchronisation (snapshot complet via
    /// [`CachedDirectory::reload`]) : les événements émis avant le
    /// branchement n'existent pas pour cette instance, le snapshot les
    /// rattrape tous ; ceux qui arrivent PENDANT le snapshot sont en
    /// file et appliqués après. L'application est idempotente (elle
    /// relit la ligne), donc ce recouvrement ne peut rien corrompre :
    /// aucun trou au branchement.
    ///
    /// Chaque événement coûte une mise à jour CIBLÉE (une relecture par
    /// id + remplacement dans les index), jamais un reload complet.
    /// Écoute `ldap_scim_cache` avec l'intervalle de resync périodique
    /// par défaut ([`CachedDirectory::DEFAULT_RESYNC_INTERVAL`]).
    pub async fn watch(&self, pool: PgPool) -> Result<WatchHandle, DirectoryError> {
        self.watch_with(pool, Self::DEFAULT_RESYNC_INTERVAL).await
    }

    /// Écoute `ldap_scim_cache` et maintient l'index à jour en temps
    /// réel (A2). À appeler UNE fois après [`CachedDirectory::load`].
    ///
    /// LISTEN d'abord, PUIS resynchronisation (snapshot complet via
    /// [`CachedDirectory::reload`]) : les événements émis avant le
    /// branchement n'existent pas pour cette instance, le snapshot les
    /// rattrape tous ; ceux émis pendant le snapshot sont en file et
    /// appliqués après — l'application est idempotente (elle relit la
    /// ligne), donc ce recouvrement ne peut rien corrompre : aucun trou
    /// au branchement.
    ///
    /// Filets de sécurité contre les NOTIFY perdus (PostgreSQL ne les
    /// file pas en cas de coupure de la connexion LISTEN) :
    /// - `try_recv()` renvoie `Ok(None)` quand la connexion est morte
    ///   (sqlx reconnecte alors tout seul) : on fait un `reload()`
    ///   complet AVANT de reprendre le traitement des événements ;
    /// - un `reload()` périodique toutes les `resync` (défaut 5 min ;
    ///   `watch_with(pool, 50ms)` dans les tests).
    ///
    /// Chaque événement coûte une mise à jour CIBLÉE (relecture par id),
    /// jamais un reload ; le reload ne sert qu'aux filets de sécurité.
    pub async fn watch_with(
        &self,
        pool: PgPool,
        resync: Duration,
    ) -> Result<WatchHandle, DirectoryError> {
        // LISTEN actif AVANT le snapshot : les événements émis pendant
        // la resynchronisation sont en file, aucun trou.
        let mut listener = PgListener::connect_with(&pool).await?;
        listener.listen(NOTIFY_CHANNEL).await?;
        self.reload().await?;

        let directory = self.clone();
        let (shutdown, mut shutdown_rx) = tokio::sync::watch::channel(false);
        let task = tokio::spawn(async move {
            let mut ticks = tokio::time::interval(resync);
            // Le premier tick d'un interval tokio est immédiat : on le
            // consomme (le snapshot de branchement vient d'être fait).
            ticks.tick().await;
            loop {
                tokio::select! {
                    // stop() ou drop du handle : sortie propre.
                    _ = shutdown_rx.changed() => return,
                    // Filet de sécurité périodique : rattrape les NOTIFY
                    // perdus (coupure LISTEN, événement jamais émis…).
                    _ = ticks.tick() => {
                        if let Err(e) = directory.reload().await {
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
                            // l'intervalle sont perdus (PostgreSQL ne les
                            // file pas) => reload complet AVANT de
                            // reprendre. sqlx a déjà reconnecté + re-LISTEN.
                            tracing::warn!("connexion LISTEN perdue : resync complet");
                            if let Err(e) = directory.reload().await {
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
                return;
            }
        };
        const ATTEMPTS: u32 = 3;
        for attempt in 1..=ATTEMPTS {
            match self.apply_event(&event).await {
                Ok(()) => return,
                Err(e) if attempt == ATTEMPTS => {
                    tracing::warn!(
                        kind = %event.kind, id = %event.id, error = %e,
                        "événement non appliqué : l'entrée restera périmée \
                         jusqu'au prochain événement la concernant ou au \
                         prochain branchement de watch()"
                    );
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(25)).await,
            }
        }
    }

    /// Mise à jour CIBLÉE de l'index pour un événement. L'application
    /// RELIT l'état courant de la ligne : rejouer un événement ou
    /// l'appliquer hors ordre converge toujours vers l'état de la base.
    ///
    /// DISCIPLINE DE VERROU (perf, invariant absolu) : TOUTES les
    /// lectures PostgreSQL (get_user, get_posix_account, get_group,
    /// get_group_gid_number) sont faites AVANT de prendre le verrou
    /// écriture. Le write lock ne couvre QUE la mutation d'index en
    /// mémoire — jamais un `.await` réseau — donc une relecture en
    /// cours ne bloque aucune lecture RAM.
    async fn apply_event(&self, event: &CacheEvent) -> Result<(), DirectoryError> {
        match (event.kind.as_str(), event.op.as_str()) {
            ("user", "upsert") => {
                // Relectures pg AVANT le verrou.
                let user = self.inner.pg.get_user(event.id).await?;
                let posix = self.inner.pg.get_posix_account(event.id).await?;
                // Verrou seulement pour la mutation en mémoire.
                let mut state = self.mutate().await;
                match user {
                    Some(user) => {
                        // Garde anti-régression : si une version plus
                        // récente est déjà dans l'index (écriture locale
                        // commitée entre la relecture et le verrou), elle
                        // gagne — on n'écrase pas avec une lecture périmée.
                        if let Some(cached) = state.users.get(&user.id)
                            && cached.user.meta.last_modified >= user.meta.last_modified
                        {
                            return Ok(());
                        }
                        state.upsert_user(user, posix);
                    }
                    None => {
                        // Ligne déjà supprimée (événement périmé) : retirer.
                        state.remove_user(event.id);
                    }
                }
                Ok(())
            }
            ("user", "delete") => {
                // Pas de lecture pg : la suppression est idempotente.
                let mut state = self.mutate().await;
                state.remove_user(event.id);
                Ok(())
            }
            ("group", "upsert") => {
                // Relectures pg AVANT le verrou.
                let group = self.inner.pg.get_group(event.id).await?;
                let gid = self.inner.pg.get_group_gid_number(event.id).await?;
                let mut state = self.mutate().await;
                match group {
                    Some(group) => {
                        if let Some(cached) = state.groups.get(&group.id)
                            && cached.group.meta.last_modified >= group.meta.last_modified
                        {
                            return Ok(());
                        }
                        let old = state.snapshot_group(event.id);
                        state.swap_group(old, group, gid);
                    }
                    None => {
                        let old = state.snapshot_group(event.id);
                        state.remove_group(event.id, old);
                    }
                }
                Ok(())
            }
            ("group", "delete") => {
                let mut state = self.mutate().await;
                let old = state.snapshot_group(event.id);
                state.remove_group(event.id, old);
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
