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
use crate::model::{
    Group, GroupInput, GroupRef, PatchOp, PosixAccount, User, UserInput,
};
use crate::pg::PgDirectory;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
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
    /// `user_order`). Aucune méthode du seam ne cherche un groupe par
    /// nom : pas d'index lower() inutile ici.
    group_order: BTreeMap<String, Uuid>,
    /// Index inverse d'appartenance : user → groupes dont il est membre.
    /// Source de vérité des `User.groups` dérivés.
    memberships: HashMap<Uuid, Vec<Uuid>>,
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
        self.uid_index
            .insert(user.user_name.to_lowercase(), user.id);
        self.user_order.insert(user.user_name.clone(), user.id);
        user.groups = Vec::new();
        self.users.insert(user.id, CachedUser { user, posix });
    }

    /// Retire un utilisateur de TOUT l'état : entrée, index userName,
    /// index inverse, et `MemberRef` dans chaque groupe le contenant
    /// (l'ordre des membres restants est préservé).
    fn remove_user(&mut self, id: Uuid) {
        if let Some(cached) = self.users.remove(&id) {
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
        for m in &group.members {
            self.memberships.entry(m.value).or_default().push(group.id);
        }
        self.group_order
            .insert(group.display_name.clone(), group.id);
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
    fn swap_group(
        &mut self,
        old: Option<GroupSnapshot>,
        group: Group,
        gid: Option<i64>,
    ) {
        let old_members: Vec<Uuid> =
            old.as_ref().map(|s| s.member_ids.clone()).unwrap_or_default();
        let new_members: Vec<Uuid> = group.members.iter().map(|m| m.value).collect();
        for uid in &old_members {
            if !new_members.contains(uid) {
                self.remove_membership(*uid, group.id);
            }
        }
        for uid in &new_members {
            if !old_members.contains(uid) {
                self.memberships.entry(*uid).or_default().push(group.id);
            }
        }
        if old.as_ref().map(|s| s.display_name.as_str()) != Some(group.display_name.as_str()) {
            if let Some(s) = &old {
                self.group_order.remove(&s.display_name);
            }
            self.group_order
                .insert(group.display_name.clone(), group.id);
        }
        self.groups.insert(group.id, CachedGroup { group, gid });
    }

    /// Retire un groupe supprimé : entrée, index d'ordre, index inverse
    /// de tous les anciens membres.
    fn remove_group(&mut self, id: Uuid, old: Option<GroupSnapshot>) {
        if let Some(s) = old {
            for uid in &s.member_ids {
                self.remove_membership(*uid, id);
            }
            self.group_order.remove(&s.display_name);
        }
        self.groups.remove(&id);
    }
}

struct Inner {
    pg: PgDirectory,
    state: tokio::sync::RwLock<State>,
}

/// [`Directory`] avec index RAM : lectures servies depuis la mémoire,
/// écritures déléguées à PostgreSQL puis répercutées dans les index.
///
/// Clonable : le clone PARTAGE l'état interne (`Arc` sur le verrou et le
/// pool — un pool `sqlx` est lui-même un handle). Les deux vues du binaire
/// (SCIM et LDAP) partagent UNE instance de l'annuaire via des clones.
///
/// Cohérence par construction (invariant SPEC.md : un seul processus
/// écrit, LDAP est en lecture seule) : toutes les écritures passent par
/// CE décorateur, donc l'état RAM suit chaque écriture au plus près.
/// Une modification faite en SQL directement derrière le dos du cache
/// n'est visible qu'après [`CachedDirectory::reload`].
#[derive(Clone)]
pub struct CachedDirectory {
    inner: Arc<Inner>,
}

impl CachedDirectory {
    /// Eager load de tout l'annuaire (voir l'en-tête du module) : tous
    /// les groupes avec leurs membres, tous les utilisateurs avec leurs
    /// attributs POSIX, l'index inverse d'appartenance. Quatre requêtes.
    pub async fn load(pg: PgDirectory) -> Result<Self, DirectoryError> {
        let state = Self::load_state(&pg).await?;
        Ok(Self {
            inner: Arc::new(Inner {
                pg,
                state: tokio::sync::RwLock::new(state),
            }),
        })
    }

    /// Recharge TOUT l'annuaire depuis PostgreSQL et remplace l'état RAM
    /// d'un bloc (les lecteurs concurrents voient l'ancien ou le nouveau,
    /// jamais un mélange). Utilisé par les tests pour prouver le
    /// rafraîchissement après une modification SQL directe.
    pub async fn reload(&self) -> Result<(), DirectoryError> {
        let state = Self::load_state(&self.inner.pg).await?;
        *self.inner.state.write().await = state;
        Ok(())
    }

    /// Snapshot complet de la base vers un `State` frais : groupes d'abord
    /// (leurs membres remplissent l'index inverse), puis utilisateurs.
    async fn load_state(pg: &PgDirectory) -> Result<State, DirectoryError> {
        let mut state = State::default();

        let groups = pg.list_groups(PageReq::new(1, i64::MAX)).await?;
        let ids: Vec<Uuid> = groups.items.iter().map(|g| g.id).collect();
        let gids = pg.get_group_gid_numbers(&ids).await?;
        for group in groups.items {
            for m in &group.members {
                state.memberships.entry(m.value).or_default().push(group.id);
            }
            let gid = gids.get(&group.id).copied();
            state
                .group_order
                .insert(group.display_name.clone(), group.id);
            state.groups.insert(group.id, CachedGroup { group, gid });
        }

        let users = pg.list_users(PageReq::new(1, i64::MAX)).await?;
        let ids: Vec<Uuid> = users.items.iter().map(|u| u.id).collect();
        let posix = pg.get_posix_accounts(&ids).await?;
        for mut user in users.items {
            let cached_posix = posix.get(&user.id).cloned();
            user.groups = Vec::new();
            state
                .uid_index
                .insert(user.user_name.to_lowercase(), user.id);
            state.user_order.insert(user.user_name.clone(), user.id);
            state.users.insert(
                user.id,
                CachedUser {
                    user,
                    posix: cached_posix,
                },
            );
        }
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
    async fn get_user_by_user_name(
        &self,
        user_name: &str,
    ) -> Result<Option<User>, DirectoryError> {
        let state = self.inner.state.read().await;
        let id = state.uid_index.get(&user_name.to_lowercase()).copied();
        Ok(id.and_then(|id| state.user_with_groups(id)))
    }

    /// Attributs POSIX stockés dans l'entrée RAM à l'écriture.
    async fn get_posix_account(
        &self,
        id: Uuid,
    ) -> Result<Option<PosixAccount>, DirectoryError> {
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
        if let ScimFilter::Sw(path, ScimValue::Str(prefix)) = filter {
            if path.attr == "username" && path.sub_attr.is_none() && path.value_filter.is_none()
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
                return Ok(Page { total_results: total, items });
            }
        }
        self.inner.pg.list_users_filtered(filter, page).await
    }

    async fn list_groups_filtered(
        &self,
        filter: &ScimFilter,
        page: PageReq,
    ) -> Result<Page<Group>, DirectoryError> {
        // Chemin rapide RAM : displayName sw "x" → plage du B-tree group_order.
        if let ScimFilter::Sw(path, ScimValue::Str(prefix)) = filter {
            if path.attr == "displayname" && path.sub_attr.is_none() && path.value_filter.is_none()
            {
                let state = self.inner.state.read().await;
                let lower = prefix.to_lowercase();
                let total = state
                    .group_order
                    .range(lower.clone()..)
                    .take_while(|(k, _)| k.starts_with(&lower))
                    .count() as i64;
                let (skip, take) = page_slice(page);
                let items = state
                    .group_order
                    .range(lower.clone()..)
                    .filter(|(k, _)| k.starts_with(&lower))
                    .map(|(_, id)| *id)
                    .skip(skip)
                    .take(take)
                    .filter_map(|id| state.groups.get(&id).map(|cg| cg.group.clone()))
                    .collect();
                return Ok(Page { total_results: total, items });
            }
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
        let mut state = self.inner.state.write().await;
        let user = self.inner.pg.create_user(input).await?;
        let posix = self.inner.pg.get_posix_account(user.id).await?;
        state.put_user(user.clone(), posix);
        Ok(user)
    }

    async fn replace_user(
        &self,
        id: Uuid,
        input: UserInput,
    ) -> Result<User, DirectoryError> {
        let mut state = self.inner.state.write().await;
        let old_name = state.users.get(&id).map(|cu| cu.user.user_name.clone());
        let user = self.inner.pg.replace_user(id, input).await?;
        let posix = self.inner.pg.get_posix_account(id).await?;
        if let Some(old) = &old_name {
            if old != &user.user_name {
                // Renommage : les anciennes clés disparaissent, les
                // nouvelles sont posées par put_user ; les MemberRef des
                // groupes contenant l'utilisateur suivent.
                state.drop_user_name(old);
                state.refresh_member(id, &user.user_name);
            }
        }
        state.put_user(user.clone(), posix);
        Ok(user)
    }

    async fn patch_user(
        &self,
        id: Uuid,
        ops: Vec<PatchOp>,
    ) -> Result<User, DirectoryError> {
        let mut state = self.inner.state.write().await;
        let old_name = state.users.get(&id).map(|cu| cu.user.user_name.clone());
        let user = self.inner.pg.patch_user(id, ops).await?;
        let posix = self.inner.pg.get_posix_account(id).await?;
        if let Some(old) = &old_name {
            if old != &user.user_name {
                state.drop_user_name(old);
                state.refresh_member(id, &user.user_name);
            }
        }
        state.put_user(user.clone(), posix);
        Ok(user)
    }

    async fn delete_user(&self, id: Uuid) -> Result<(), DirectoryError> {
        let mut state = self.inner.state.write().await;
        self.inner.pg.delete_user(id).await?;
        state.remove_user(id);
        Ok(())
    }

    async fn create_group(&self, input: GroupInput) -> Result<Group, DirectoryError> {
        let mut state = self.inner.state.write().await;
        let group = self.inner.pg.create_group(input).await?;
        let gid = self.inner.pg.get_group_gid_number(group.id).await?;
        state.put_group(group.clone(), gid);
        Ok(group)
    }

    async fn replace_group(
        &self,
        id: Uuid,
        input: GroupInput,
    ) -> Result<Group, DirectoryError> {
        let mut state = self.inner.state.write().await;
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

    async fn patch_group(
        &self,
        id: Uuid,
        ops: Vec<PatchOp>,
    ) -> Result<Group, DirectoryError> {
        let mut state = self.inner.state.write().await;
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
        let mut state = self.inner.state.write().await;
        let old = state.snapshot_group(id);
        self.inner.pg.delete_group(id).await?;
        state.remove_group(id, old);
        Ok(())
    }
}
