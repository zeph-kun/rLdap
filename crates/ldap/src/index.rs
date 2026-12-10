//! Index d'entrées LDAP et planificateur de recherche (P0).
//!
//! Chaque utilisateur et chaque groupe a son [`LdapEntry`] PRÉCALCULÉE
//! (`member`, `memberOf` et `manager` déjà résolus en DN), tenue à jour par
//! le cache du Core ([`CacheObserver`]). Une recherche ne construit rien et
//! ne parcourt que ce que le filtre ne permet pas d'écarter.
//!
//! Le planificateur travaille branche par branche (utilisateurs, groupes) :
//! 1. le filtre est réduit avec le schéma de la branche — un attribut que
//!    ses entrées n'ont jamais, ou un `objectClass`, se décide sans lire
//!    une seule entrée, ce qui écarte souvent la branche entière ;
//! 2. les index d'égalité et de préfixe donnent un sur-ensemble de
//!    candidats ; sans cela, ou s'il est trop large, la branche est
//!    parcourue dans son ordre ;
//! 3. chaque candidat est vérifié contre le filtre entier.
//!
//! Le résultat est TOUJOURS celui d'un parcours naïf, ordre compris (test
//! de propriété en fin de module).
//!
//! Verrou : un `RwLock` propre à l'index, jamais tenu à travers un `.await`
//! ni pendant un accès PostgreSQL. Une écriture SCIM en cours ne retarde
//! donc aucune recherche LDAP.

use crate::dn::Dn;
use crate::entry::{LdapAttr, LdapEntry, build_group_entry, build_user_entry};
use crate::filter::{Node, PreparedFilter};
use ldap_scim_core::cache::{CacheObserver, CacheView, Dirty};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ops::Bound;
use std::sync::{Arc, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};
use uuid::Uuid;

/// Entrées examinées par prise de verrou lors d'un parcours : au-delà, la
/// recherche rend la main (écrivains, limite de temps, autres tâches).
const SCAN_CHUNK: usize = if cfg!(test) { 7 } else { 4096 };

/// Au-delà de `max(CANDIDATE_FLOOR, entrées / 8)` candidats, parcourir la
/// branche dans son ordre (arrêt dès la limite) coûte moins que trier.
const CANDIDATE_FLOOR: usize = if cfg!(test) { 3 } else { 256 };

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    User,
    Group,
}

/// Ce que les entrées d'une branche peuvent contenir (mapping SPEC.md,
/// noms en minuscules). Tout attribut construit doit y figurer.
struct Schema {
    classes: &'static [&'static str],
    attrs: &'static [&'static str],
    indexed: &'static [&'static str],
}

const USERS: Schema = Schema {
    classes: &["inetorgperson", "posixaccount"],
    attrs: &[
        "objectclass",
        "uid",
        "cn",
        "sn",
        "givenname",
        "displayname",
        "mail",
        "employeenumber",
        "departmentnumber",
        "manager",
        "memberof",
        "uidnumber",
        "gidnumber",
        "homedirectory",
        "entryuuid",
        "pwdaccountlockedtime",
    ],
    indexed: &[
        "uid",
        "cn",
        "mail",
        "memberof",
        "entryuuid",
        "uidnumber",
        "gidnumber",
        "employeenumber",
    ],
};

const GROUPS: Schema = Schema {
    classes: &["groupofnames", "posixgroup"],
    attrs: &["objectclass", "cn", "gidnumber", "member", "entryuuid"],
    indexed: &["cn", "member", "entryuuid", "gidnumber"],
};

/// Ids portant une même valeur indexée : presque toujours un seul.
enum Ids {
    One(Uuid),
    Many(BTreeSet<Uuid>),
}

impl Ids {
    fn insert(&mut self, id: Uuid) {
        match self {
            Ids::One(only) if *only != id => *self = Ids::Many(BTreeSet::from([*only, id])),
            Ids::One(_) => {}
            Ids::Many(set) => {
                set.insert(id);
            }
        }
    }

    /// `true` quand il ne reste personne.
    fn remove(&mut self, id: Uuid) -> bool {
        match self {
            Ids::One(only) => *only == id,
            Ids::Many(set) => {
                set.remove(&id);
                set.is_empty()
            }
        }
    }

    fn contains(&self, id: Uuid) -> bool {
        match self {
            Ids::One(only) => *only == id,
            Ids::Many(set) => set.contains(&id),
        }
    }

    fn len(&self) -> usize {
        match self {
            Ids::One(_) => 1,
            Ids::Many(set) => set.len(),
        }
    }

    fn iter(&self) -> impl Iterator<Item = Uuid> + '_ {
        let (one, many) = match self {
            Ids::One(only) => (Some(*only), None),
            Ids::Many(set) => (None, Some(set)),
        };
        one.into_iter().chain(many.into_iter().flatten().copied())
    }
}

/// Filtre réduit pour UNE branche.
enum Plan<'f> {
    /// Décidé par le schéma seul.
    Const(bool),
    /// Égalité sur l'index `n` (valeur en minuscules).
    Eq(usize, &'f str),
    /// Sous-chaîne dont le préfixe est indexé ; vérifiée sur l'entrée.
    Prefix(usize, &'f str, &'f PreparedFilter),
    /// Évalué sur l'entrée.
    Eval(&'f PreparedFilter),
    And(Vec<Plan<'f>>),
    Or(Vec<Plan<'f>>),
    Not(Box<Plan<'f>>),
}

/// `&` (`neutral = true`) ou `|` (`neutral = false`) : les constantes
/// disparaissent ou l'emportent.
fn junction<'f>(parts: impl Iterator<Item = Plan<'f>>, neutral: bool) -> Plan<'f> {
    let mut kept = Vec::new();
    for part in parts {
        match part {
            Plan::Const(b) if b == neutral => {}
            Plan::Const(b) => return Plan::Const(b),
            other => kept.push(other),
        }
    }
    match kept.len() {
        0 => Plan::Const(neutral),
        1 => kept.remove(0),
        _ if neutral => Plan::And(kept),
        _ => Plan::Or(kept),
    }
}

fn plan<'f>(schema: &Schema, filter: &'f PreparedFilter) -> Plan<'f> {
    let known = |attr: &str| schema.attrs.iter().any(|a| a.eq_ignore_ascii_case(attr));
    let indexed = |attr: &str| {
        schema
            .indexed
            .iter()
            .position(|a| a.eq_ignore_ascii_case(attr))
    };
    let object_class = |attr: &str| attr.eq_ignore_ascii_case("objectclass");
    match &filter.node {
        Node::And(v) => junction(v.iter().map(|f| plan(schema, f)), true),
        Node::Or(v) => junction(v.iter().map(|f| plan(schema, f)), false),
        Node::Not(inner) => match plan(schema, inner) {
            Plan::Const(b) => Plan::Const(!b),
            other => Plan::Not(Box::new(other)),
        },
        Node::Present(attr) if !known(attr) => Plan::Const(false),
        Node::Present(attr) if object_class(attr) => Plan::Const(true),
        Node::Present(_) => Plan::Eval(filter),
        Node::Equality(attr, _) if !known(attr) => Plan::Const(false),
        Node::Equality(attr, want) if object_class(attr) => {
            Plan::Const(schema.classes.contains(&want.as_str()))
        }
        Node::Equality(attr, want) => match indexed(attr) {
            Some(index) => Plan::Eq(index, want),
            None => Plan::Eval(filter),
        },
        Node::Substring { attr, .. } if !known(attr) => Plan::Const(false),
        Node::Substring { attr, initial, .. } => match (indexed(attr), initial) {
            (Some(index), Some(prefix)) if !prefix.is_empty() => {
                Plan::Prefix(index, prefix, filter)
            }
            _ => Plan::Eval(filter),
        },
        Node::Unsupported => Plan::Const(false),
    }
}

/// Sur-ensemble des entrées qui peuvent satisfaire un plan.
enum Candidates<'a> {
    Empty,
    Borrowed(&'a Ids),
    Owned(HashSet<Uuid>),
}

impl Candidates<'_> {
    fn len(&self) -> usize {
        match self {
            Candidates::Empty => 0,
            Candidates::Borrowed(ids) => ids.len(),
            Candidates::Owned(set) => set.len(),
        }
    }

    fn to_vec(&self) -> Vec<Uuid> {
        match self {
            Candidates::Empty => Vec::new(),
            Candidates::Borrowed(ids) => ids.iter().collect(),
            Candidates::Owned(set) => set.iter().copied().collect(),
        }
    }
}

/// Position de reprise d'un parcours : dernière clé d'ordre examinée.
pub(crate) type Cursor = (String, Uuid);

/// Curseur d'une entrée de l'index : son rang dans l'ordre de la branche
/// (nom brut du RDN, puis id = `entryUUID`). `None` pour une entrée qui
/// n'en vient pas (entrée statique).
pub(crate) fn cursor_of(entry: &LdapEntry) -> Option<Cursor> {
    let id = entry.strings_of("entryUUID").first()?.parse().ok()?;
    Some((sort_key(entry).to_string(), id))
}

/// Remplacement d'une entrée, prêt à appliquer.
struct Change {
    id: Uuid,
    new: Option<Arc<LdapEntry>>,
    /// Clés (n° d'index, valeur) à retirer puis à ajouter.
    removed: Vec<(usize, String)>,
    added: Vec<(usize, String)>,
}

struct Branch {
    schema: &'static Schema,
    entries: HashMap<Uuid, Arc<LdapEntry>>,
    /// Ordre des résultats : nom BRUT (RDN), ordre octet — celui des
    /// listes du Core.
    order: BTreeSet<Cursor>,
    /// Un index par attribut de `schema.indexed` : valeur en minuscules →
    /// ids. Trié : sert l'égalité et le préfixe.
    indexes: Vec<BTreeMap<String, Ids>>,
}

fn sort_key(entry: &LdapEntry) -> &str {
    entry.dn.rdns().first().map_or("", |rdn| &rdn.value)
}

/// Clé d'index : la forme que compare le filtre (caseIgnore).
fn key_of(value: &[u8]) -> String {
    String::from_utf8_lossy(value).to_lowercase()
}

impl Branch {
    fn new(schema: &'static Schema) -> Self {
        Branch {
            schema,
            entries: HashMap::new(),
            order: BTreeSet::new(),
            indexes: schema.indexed.iter().map(|_| BTreeMap::new()).collect(),
        }
    }

    /// Ce que le remplacement (`Some`) ou le retrait (`None`) d'une entrée
    /// change dans les index. Lecture seule : comparer les 100 000
    /// `member` d'un groupe se fait ainsi sans arrêter les recherches.
    fn diff(&self, id: Uuid, new: Option<Arc<LdapEntry>>) -> Change {
        debug_assert!(new.as_ref().is_none_or(|e| e.attrs.iter().all(|a| {
            self.schema
                .attrs
                .iter()
                .any(|s| s.eq_ignore_ascii_case(a.name))
        })));
        let old = self.entries.get(&id);
        let mut removed = Vec::new();
        let mut added = Vec::new();
        for (index, attr) in self.schema.indexed.iter().enumerate() {
            let was = old.and_then(|e| e.get(attr));
            let is = new.as_deref().and_then(|e| e.get(attr));
            if was.map(|a| &a.vals) == is.map(|a| &a.vals) {
                continue;
            }
            let keys = |attr: Option<&LdapAttr>| -> HashSet<String> {
                attr.into_iter()
                    .flat_map(|a| &a.vals)
                    .map(|v| key_of(v))
                    .collect()
            };
            let (before, after) = (keys(was), keys(is));
            removed.extend(before.difference(&after).map(|k| (index, k.clone())));
            added.extend(after.difference(&before).map(|k| (index, k.clone())));
        }
        Change {
            id,
            new,
            removed,
            added,
        }
    }

    /// Applique un changement calculé sur l'état actuel de la branche.
    /// Rend l'ancienne entrée, à libérer hors verrou.
    fn commit(&mut self, change: Change) -> Option<Arc<LdapEntry>> {
        let Change {
            id,
            new,
            removed,
            added,
        } = change;
        let old = match &new {
            Some(entry) => self.entries.insert(id, Arc::clone(entry)),
            None => self.entries.remove(&id),
        };
        let before = old.as_deref().map(sort_key);
        let after = new.as_deref().map(sort_key);
        if before != after {
            if let Some(name) = before {
                self.order.remove(&(name.to_string(), id));
            }
            if let Some(name) = after {
                self.order.insert((name.to_string(), id));
            }
        }
        for (index, key) in removed {
            let values = &mut self.indexes[index];
            if values.get_mut(&key).is_some_and(|ids| ids.remove(id)) {
                values.remove(&key);
            }
        }
        for (index, key) in added {
            self.indexes[index]
                .entry(key)
                .and_modify(|ids| ids.insert(id))
                .or_insert(Ids::One(id));
        }
        old
    }

    fn put(&mut self, id: Uuid, new: Option<Arc<LdapEntry>>) {
        let change = self.diff(id, new);
        self.commit(change);
    }

    /// `None` : pas de sur-ensemble assez étroit, parcourir la branche.
    fn candidates(&self, plan: &Plan<'_>) -> Option<Candidates<'_>> {
        let cap = (self.entries.len() / 8).max(CANDIDATE_FLOOR);
        match plan {
            Plan::Const(false) => Some(Candidates::Empty),
            Plan::Eq(index, key) => match self.indexes[*index].get(*key) {
                None => Some(Candidates::Empty),
                Some(ids) => (ids.len() <= cap).then_some(Candidates::Borrowed(ids)),
            },
            Plan::Prefix(index, prefix, _) => {
                let mut found = HashSet::new();
                let range = self.indexes[*index]
                    .range::<str, _>((Bound::Included(*prefix), Bound::Unbounded));
                for (key, ids) in range {
                    if !key.starts_with(prefix) {
                        break;
                    }
                    found.extend(ids.iter());
                    if found.len() > cap {
                        return None;
                    }
                }
                Some(Candidates::Owned(found))
            }
            // Le plus petit ensemble connu suffit : le filtre entier est
            // vérifié ensuite.
            Plan::And(parts) => {
                let mut best: Option<Candidates<'_>> = None;
                for part in parts {
                    if let Some(found) = self.candidates(part)
                        && best.as_ref().is_none_or(|b| found.len() < b.len())
                    {
                        best = Some(found);
                        if best.as_ref().is_some_and(|b| b.len() <= 1) {
                            break;
                        }
                    }
                }
                best
            }
            // Union, seulement si TOUTES les branches sont bornées.
            Plan::Or(parts) => {
                let mut union = HashSet::new();
                for part in parts {
                    union.extend(self.candidates(part)?.to_vec());
                    if union.len() > cap {
                        return None;
                    }
                }
                Some(Candidates::Owned(union))
            }
            Plan::Const(true) | Plan::Eval(_) | Plan::Not(_) => None,
        }
    }

    fn matches(&self, plan: &Plan<'_>, id: Uuid, entry: &LdapEntry) -> bool {
        match plan {
            Plan::Const(b) => *b,
            // Par l'index : un `member` parmi 100 000 coûte un logarithme.
            Plan::Eq(index, key) => self.indexes[*index]
                .get(*key)
                .is_some_and(|ids| ids.contains(id)),
            Plan::Prefix(_, _, filter) | Plan::Eval(filter) => filter.matches(entry),
            Plan::And(parts) => parts.iter().all(|p| self.matches(p, id, entry)),
            Plan::Or(parts) => parts.iter().any(|p| self.matches(p, id, entry)),
            Plan::Not(inner) => !self.matches(inner, id, entry),
        }
    }

    /// Ajoute à `out` les entrées satisfaisantes situées APRÈS `after`
    /// (tout si `None`), dans l'ordre, tant que `out.len() <= limit`.
    /// `Some` : il reste à parcourir après ce point.
    ///
    /// `fresh` : premier appel d'une recherche. Seul lui tente les
    /// candidats ; la reprise d'un parcours déjà commencé reste un
    /// parcours.
    fn search(
        &self,
        plan: &Plan<'_>,
        fresh: bool,
        after: Option<Cursor>,
        limit: usize,
        out: &mut Vec<Arc<LdapEntry>>,
    ) -> Option<Cursor> {
        if fresh && let Some(candidates) = self.candidates(plan) {
            let mut found: Vec<(&str, Uuid, &Arc<LdapEntry>)> = candidates
                .to_vec()
                .into_iter()
                .filter_map(|id| {
                    let entry = self.entries.get(&id)?;
                    self.matches(plan, id, entry)
                        .then(|| (sort_key(entry), id, entry))
                })
                .filter(|(key, id, _)| {
                    after
                        .as_ref()
                        .is_none_or(|(k, i)| (*key, *id) > (k.as_str(), *i))
                })
                .collect();
            found.sort_unstable_by(|a, b| (a.0, a.1).cmp(&(b.0, b.1)));
            for (_, _, entry) in found {
                if out.len() > limit {
                    break;
                }
                out.push(Arc::clone(entry));
            }
            return None;
        }
        let start = after.map_or(Bound::Unbounded, Bound::Excluded);
        for (examined, cursor) in self.order.range((start, Bound::Unbounded)).enumerate() {
            if out.len() > limit {
                return None;
            }
            if examined == SCAN_CHUNK {
                // Reprise APRÈS la dernière entrée examinée.
                return self.order.range(..cursor).next_back().cloned();
            }
            if let Some(entry) = self.entries.get(&cursor.1)
                && self.matches(plan, cursor.1, entry)
            {
                out.push(Arc::clone(entry));
            }
        }
        None
    }

    /// L'entrée de ce nom (RDN), sans la casse.
    fn by_name(&self, attr: &str, name: &str) -> Option<Arc<LdapEntry>> {
        let index = self.schema.indexed.iter().position(|a| *a == attr)?;
        let id = self.indexes[index]
            .get(&name.to_lowercase())?
            .iter()
            .next()?;
        self.entries.get(&id).cloned()
    }
}

struct Tree {
    users: Branch,
    groups: Branch,
}

impl Tree {
    fn new() -> Self {
        Tree {
            users: Branch::new(&USERS),
            groups: Branch::new(&GROUPS),
        }
    }

    fn branch(&self, kind: Kind) -> &Branch {
        match kind {
            Kind::User => &self.users,
            Kind::Group => &self.groups,
        }
    }
}

/// Entrées `ou=people` et `ou=groups` d'une base, indexées.
pub(crate) struct EntryIndex {
    base: Dn,
    tree: RwLock<Tree>,
}

impl EntryIndex {
    pub(crate) fn new(base: Dn) -> Self {
        EntryIndex {
            base,
            tree: RwLock::new(Tree::new()),
        }
    }

    fn read(&self) -> RwLockReadGuard<'_, Tree> {
        self.tree.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> RwLockWriteGuard<'_, Tree> {
        self.tree.write().unwrap_or_else(PoisonError::into_inner)
    }

    /// Ajoute à `out`, dans l'ordre des noms, les entrées de la branche qui
    /// satisfont le filtre, jusqu'à `limit + 1` entrées au total (la
    /// surnuméraire signale la troncature).
    pub(crate) async fn search(
        &self,
        kind: Kind,
        filter: &PreparedFilter,
        after: Option<Cursor>,
        limit: usize,
        out: &mut Vec<Arc<LdapEntry>>,
    ) {
        let schema = match kind {
            Kind::User => &USERS,
            Kind::Group => &GROUPS,
        };
        let plan = plan(schema, filter);
        if matches!(plan, Plan::Const(false)) {
            return;
        }
        let mut cursor = after;
        let mut fresh = true;
        loop {
            cursor = self
                .read()
                .branch(kind)
                .search(&plan, fresh, cursor, limit, out);
            if cursor.is_none() {
                return;
            }
            fresh = false;
            tokio::task::yield_now().await;
        }
    }

    /// L'utilisateur (`uid`) ou le groupe (`cn`) de ce nom, sans la casse.
    pub(crate) fn by_name(&self, kind: Kind, name: &str) -> Option<Arc<LdapEntry>> {
        let attr = match kind {
            Kind::User => "uid",
            Kind::Group => "cn",
        };
        self.read().branch(kind).by_name(attr, name)
    }

    fn user_entry(&self, view: CacheView<'_>, id: Uuid) -> Option<Arc<LdapEntry>> {
        let (user, posix) = view.user(id)?;
        let manager = user
            .enterprise
            .as_ref()
            .and_then(|e| e.manager.as_ref())
            .and_then(|m| view.user(m.value))
            .map(|(m, _)| m.user_name.as_str());
        Some(Arc::new(build_user_entry(
            &self.base,
            user,
            posix,
            &view.group_names_of(id),
            manager,
        )))
    }

    fn group_entry(&self, view: CacheView<'_>, id: Uuid) -> Option<Arc<LdapEntry>> {
        let (group, gid) = view.group(id)?;
        let members = group.members.iter().filter_map(|m| {
            m.display
                .as_deref()
                .or_else(|| view.user(m.value).map(|(u, _)| u.user_name.as_str()))
        });
        Some(Arc::new(build_group_entry(&self.base, group, gid, members)))
    }
}

impl CacheObserver for EntryIndex {
    fn key(&self) -> String {
        format!("ldap-entries:{}", self.base)
    }

    fn prepare(&self, view: CacheView<'_>) -> Box<dyn FnOnce() + Send + '_> {
        let mut tree = Tree::new();
        for id in view.user_ids() {
            tree.users.put(id, self.user_entry(view, id));
        }
        for id in view.group_ids() {
            tree.groups.put(id, self.group_entry(view, id));
        }
        Box::new(move || {
            let previous = std::mem::replace(&mut *self.write(), tree);
            drop(previous);
        })
    }

    fn apply(&self, view: CacheView<'_>, dirty: &Dirty) {
        // Le cache sérialise ces appels (verrou d'écriture) : l'index ne
        // change pas entre la préparation, sous le verrou de LECTURE, et
        // l'application. Les recherches continuent pendant la préparation.
        let (users, groups): (Vec<Change>, Vec<Change>) = {
            let tree = self.read();
            let users = dirty
                .users
                .iter()
                .map(|&id| tree.users.diff(id, self.user_entry(view, id)))
                .collect();
            let groups = dirty
                .groups
                .iter()
                .map(|&id| tree.groups.diff(id, self.group_entry(view, id)))
                .collect();
            (users, groups)
        };
        let mut previous = Vec::with_capacity(users.len() + groups.len());
        let mut tree = self.write();
        for change in users {
            previous.push(tree.users.commit(change));
        }
        for change in groups {
            previous.push(tree.groups.commit(change));
        }
        drop(tree);
        drop(previous);
    }
}

#[cfg(test)]
mod tests {
    //! Test de propriété : sur des annuaires et des filtres tirés au sort,
    //! le planificateur rend exactement le résultat d'un parcours naïf —
    //! mêmes entrées, même ordre, même troncature — y compris après des
    //! remplacements et des suppressions d'entrées.

    use super::*;
    use crate::filter::prepare;
    use chrono::Utc;
    use ldap_scim_core::model::{
        Email, EnterpriseUser, Group, ManagerRef, Meta, Name, PosixAccount, User,
    };
    use ldap3_proto::proto::{LdapFilter, LdapSubstringFilter};
    use rand::rngs::StdRng;
    use rand::{Rng, SeedableRng};

    /// Valeurs qui se heurtent : casses, préfixes communs, Unicode,
    /// caractères échappés dans les DN.
    const WORDS: &[&str] = &[
        "alice",
        "Alice",
        "al",
        "bob",
        "bobby",
        "Zed",
        "a,b",
        "İlker",
        "ΟΔΟΣ",
        "ΟΔΟΣΤΡ",
        "straße",
        "x y",
    ];

    const ATTRS: &[&str] = &[
        "objectClass",
        "OBJECTCLASS",
        "uid",
        "UID",
        "cn",
        "sn",
        "givenName",
        "displayName",
        "mail",
        "employeeNumber",
        "departmentNumber",
        "manager",
        "memberOf",
        "member",
        "uidNumber",
        "gidNumber",
        "homeDirectory",
        "entryUUID",
        "pwdAccountLockedTime",
        "inconnu",
    ];

    fn pick<'a>(rng: &mut StdRng, items: &'a [&str]) -> &'a str {
        items[rng.random_range(0..items.len())]
    }

    fn word(rng: &mut StdRng) -> String {
        pick(rng, WORDS).to_string()
    }

    fn maybe(rng: &mut StdRng) -> Option<String> {
        rng.random_bool(0.5).then(|| word(rng))
    }

    fn meta(resource_type: &str) -> Meta {
        Meta {
            resource_type: resource_type.into(),
            created: Utc::now(),
            last_modified: Utc::now(),
            location: None,
            version: 1,
        }
    }

    fn base() -> Dn {
        Dn::parse("dc=example,dc=org").unwrap()
    }

    fn user(rng: &mut StdRng, id: Uuid, n: usize) -> Arc<LdapEntry> {
        let user = User {
            id,
            external_id: None,
            // Peu de noms distincts : des homonymes transitoires sont
            // possibles entre deux événements du cache.
            user_name: format!("{}{}", word(rng), n % 5),
            name: rng.random_bool(0.7).then(|| Name {
                formatted: maybe(rng),
                family_name: maybe(rng),
                given_name: maybe(rng),
            }),
            display_name: maybe(rng),
            emails: (0..rng.random_range(0..3))
                .map(|_| Email {
                    value: format!("{}@ex.org", word(rng)),
                    email_type: None,
                    primary: None,
                })
                .collect(),
            active: rng.random_bool(0.8),
            groups: vec![],
            enterprise: rng.random_bool(0.6).then(|| EnterpriseUser {
                employee_number: maybe(rng),
                department: maybe(rng),
                manager: rng.random_bool(0.5).then(|| ManagerRef {
                    value: Uuid::new_v4(),
                    display: None,
                }),
            }),
            meta: meta("User"),
        };
        let posix = rng.random_bool(0.8).then(|| PosixAccount {
            uid_number: rng.random_range(1000..1006),
            gid_number: rng.random_range(1000..1003),
            home_directory: maybe(rng),
        });
        let groups: Vec<String> = (0..rng.random_range(0..3)).map(|_| word(rng)).collect();
        let groups: Vec<&str> = groups.iter().map(String::as_str).collect();
        let manager = maybe(rng);
        Arc::new(build_user_entry(
            &base(),
            &user,
            posix.as_ref(),
            &groups,
            manager.as_deref(),
        ))
    }

    fn group(rng: &mut StdRng, id: Uuid, n: usize) -> Arc<LdapEntry> {
        let group = Group {
            id,
            external_id: None,
            display_name: format!("{}{}", word(rng), n % 5),
            members: vec![],
            meta: meta("Group"),
        };
        let members: Vec<String> = (0..rng.random_range(0..6))
            .map(|_| format!("{}{}", word(rng), rng.random_range(0..5)))
            .collect();
        let gid = rng.random_bool(0.8).then(|| rng.random_range(1000..1006));
        Arc::new(build_group_entry(
            &base(),
            &group,
            gid,
            members.iter().map(String::as_str),
        ))
    }

    /// Change la casse de quelques caractères.
    fn shuffle_case(rng: &mut StdRng, s: &str) -> String {
        s.chars()
            .map(|c| {
                if rng.random_bool(0.3) {
                    c.to_uppercase().collect::<String>()
                } else {
                    c.to_string()
                }
            })
            .collect()
    }

    /// Une valeur : le plus souvent prise dans une entrée existante, pour
    /// que les filtres aient de quoi trouver.
    fn value(rng: &mut StdRng, attr: &str, entries: &[Arc<LdapEntry>]) -> String {
        if !entries.is_empty() && rng.random_bool(0.8) {
            let entry = &entries[rng.random_range(0..entries.len())];
            let found = entry.strings_of(attr);
            if !found.is_empty() {
                let v = found[rng.random_range(0..found.len())].clone();
                return shuffle_case(rng, &v);
            }
        }
        pick(
            rng,
            &[
                "alice",
                "inetOrgPerson",
                "posixAccount",
                "groupOfNames",
                "posixGroup",
                "top",
                "1001",
                "",
                "nobody",
            ],
        )
        .to_string()
    }

    fn cut(rng: &mut StdRng, s: &str) -> String {
        let chars: Vec<char> = s.chars().collect();
        let a = rng.random_range(0..=chars.len());
        let b = rng.random_range(a..=chars.len());
        chars[a..b].iter().collect()
    }

    fn filter(rng: &mut StdRng, depth: usize, entries: &[Arc<LdapEntry>]) -> LdapFilter {
        let choice = rng.random_range(0..if depth == 0 { 4 } else { 8 });
        let attr = pick(rng, ATTRS).to_string();
        match choice {
            0 => LdapFilter::Present(attr),
            1 | 2 => {
                let v = value(rng, &attr, entries);
                LdapFilter::Equality(attr, v)
            }
            3 => {
                let v = value(rng, &attr, entries);
                let prefix: String = v.chars().take(rng.random_range(0..5)).collect();
                LdapFilter::Substring(
                    attr,
                    LdapSubstringFilter {
                        initial: rng.random_bool(0.7).then_some(prefix),
                        any: (0..rng.random_range(0..2)).map(|_| cut(rng, &v)).collect(),
                        final_: rng.random_bool(0.3).then(|| cut(rng, &v)),
                    },
                )
            }
            4 | 5 => LdapFilter::And(
                (0..rng.random_range(0..4))
                    .map(|_| filter(rng, depth - 1, entries))
                    .collect(),
            ),
            6 => LdapFilter::Or(
                (0..rng.random_range(0..4))
                    .map(|_| filter(rng, depth - 1, entries))
                    .collect(),
            ),
            _ => LdapFilter::Not(Box::new(filter(rng, depth - 1, entries))),
        }
    }

    /// La référence : toutes les entrées dans l'ordre, filtre évalué sur
    /// chacune, `limit + 1` résultats au plus.
    fn naive(
        model: &HashMap<Uuid, Arc<LdapEntry>>,
        filter: &PreparedFilter,
        limit: usize,
    ) -> Vec<Arc<LdapEntry>> {
        let mut all: Vec<(&Uuid, &Arc<LdapEntry>)> = model.iter().collect();
        all.sort_by(|a, b| (sort_key(a.1), a.0).cmp(&(sort_key(b.1), b.0)));
        all.into_iter()
            .filter(|(_, e)| filter.matches(e))
            .map(|(_, e)| Arc::clone(e))
            .take(limit.saturating_add(1))
            .collect()
    }

    #[tokio::test]
    async fn le_planificateur_equivaut_au_parcours_naif() {
        let mut by_candidates = 0;
        let mut non_empty = 0;
        for seed in 0..300u64 {
            let mut rng = StdRng::seed_from_u64(seed);
            let index = EntryIndex::new(base());
            let mut models = [HashMap::new(), HashMap::new()];
            let kinds = [Kind::User, Kind::Group];
            let ids: Vec<Uuid> = (0..rng.random_range(0..60))
                .map(|_| Uuid::from_u128(rng.random()))
                .collect();

            // Trois tours : remplissage, puis remplacements et retraits.
            for round in 0..3 {
                for (n, &id) in ids.iter().enumerate() {
                    if round > 0 && rng.random_bool(0.6) {
                        continue;
                    }
                    let (which, entry) = if n % 3 == 0 {
                        (1, group(&mut rng, id, n))
                    } else {
                        (0, user(&mut rng, id, n))
                    };
                    let entry = (round == 0 || rng.random_bool(0.7)).then_some(entry);
                    match &entry {
                        Some(e) => models[which].insert(id, Arc::clone(e)),
                        None => models[which].remove(&id),
                    };
                    let mut tree = index.write();
                    let branch = if which == 0 {
                        &mut tree.users
                    } else {
                        &mut tree.groups
                    };
                    branch.put(id, entry);
                }

                let entries: Vec<Arc<LdapEntry>> =
                    models.iter().flat_map(|m| m.values().cloned()).collect();
                for _ in 0..60 {
                    let raw = filter(&mut rng, 3, &entries);
                    let prepared = prepare(&raw);
                    let limit = if rng.random_bool(0.3) {
                        rng.random_range(0..4)
                    } else {
                        1000
                    };
                    for (which, kind) in kinds.into_iter().enumerate() {
                        let mut got = Vec::new();
                        index.search(kind, &prepared, None, limit, &mut got).await;
                        let want = naive(&models[which], &prepared, limit);
                        let dns = |v: &[Arc<LdapEntry>]| -> Vec<String> {
                            v.iter().map(|e| e.dn.to_string()).collect()
                        };
                        assert_eq!(
                            dns(&got),
                            dns(&want),
                            "graine {seed}, tour {round}, {kind:?}, limite {limit} : {raw:?}"
                        );
                        assert!(got.iter().zip(&want).all(|(a, b)| Arc::ptr_eq(a, b)));
                        non_empty += usize::from(!got.is_empty());
                        let tree = index.read();
                        let branch = tree.branch(kind);
                        by_candidates += usize::from(
                            branch.candidates(&plan(branch.schema, &prepared)).is_some(),
                        );
                    }
                }
            }

            // Les index ne gardent rien des entrées retirées.
            let tree = index.read();
            for (which, kind) in kinds.into_iter().enumerate() {
                let branch = tree.branch(kind);
                assert_eq!(branch.order.len(), models[which].len());
                for values in &branch.indexes {
                    for ids in values.values() {
                        assert!(ids.iter().all(|id| models[which].contains_key(&id)));
                    }
                }
            }
        }
        // Le test n'a de valeur que si les deux chemins et des résultats
        // non vides sont réellement exercés.
        assert!(non_empty > 5_000, "résultats non vides : {non_empty}");
        assert!(by_candidates > 5_000, "par candidats : {by_candidates}");
    }

    /// Une branche que le filtre ne peut pas viser est écartée sans lire
    /// une entrée.
    #[test]
    fn le_schema_ecarte_une_branche() {
        let eq = |a: &str, v: &str| LdapFilter::Equality(a.into(), v.into());
        let and = LdapFilter::And;
        let excluded = |schema: &Schema, f: LdapFilter| {
            matches!(plan(schema, &prepare(&f)), Plan::Const(false))
        };
        assert!(excluded(&GROUPS, eq("uid", "x")));
        assert!(excluded(
            &GROUPS,
            and(vec![eq("objectClass", "inetOrgPerson"), eq("cn", "x")])
        ));
        assert!(excluded(
            &USERS,
            and(vec![
                eq("objectClass", "groupOfNames"),
                eq("member", "uid=x")
            ])
        ));
        assert!(!excluded(&USERS, eq("cn", "x")));
        assert!(!excluded(&GROUPS, eq("cn", "x")));
    }

    /// Un utilisateur minimal, `uid` = `name`.
    fn named(name: &str) -> Arc<LdapEntry> {
        let user = User {
            id: Uuid::new_v4(),
            external_id: None,
            user_name: name.into(),
            name: None,
            display_name: None,
            emails: vec![],
            active: true,
            groups: vec![],
            enterprise: None,
            meta: meta("User"),
        };
        Arc::new(build_user_entry(&base(), &user, None, &[], None))
    }

    /// Taille du sur-ensemble de candidats que l'index sert pour ce filtre
    /// sur la branche utilisateurs, ou `None` quand la branche est parcourue.
    fn candidates_of(index: &EntryIndex, raw: &LdapFilter) -> Option<usize> {
        let prepared = prepare(raw);
        let tree = index.read();
        let branch = tree.branch(Kind::User);
        branch
            .candidates(&plan(branch.schema, &prepared))
            .map(|found| found.len())
    }

    /// Quels filtres l'index sert par ses index d'égalité et de préfixe, et
    /// lesquels parcourent la branche. Reprend les cas de l'ancien test de
    /// « pushdown » des sous-chaînes, avec les règles de l'index d'entrées :
    /// le préfixe d'un attribut indexé est servi tant qu'il reste sélectif
    /// (au plus `max(entrées / 8, CANDIDATE_FLOOR)` candidats), le reste
    /// parcourt.
    #[test]
    fn le_planificateur_sert_les_prefixes_par_l_index_et_parcourt_le_reste() {
        let index = EntryIndex::new(base());
        {
            let mut tree = index.write();
            let names = ["abc1", "abc2", "abd"]
                .into_iter()
                .map(String::from)
                .chain((0..37).map(|n| format!("u{n:02}")));
            for (n, name) in names.enumerate() {
                tree.users
                    .put(Uuid::from_u128(n as u128 + 1), Some(named(&name)));
            }
        }
        let eq = |a: &str, v: &str| LdapFilter::Equality(a.into(), v.into());
        let present = |a: &str| LdapFilter::Present(a.into());
        let sub = |a: &str, initial: Option<&str>, any: &[&str], last: Option<&str>| {
            LdapFilter::Substring(
                a.into(),
                LdapSubstringFilter {
                    initial: initial.map(String::from),
                    any: any.iter().map(|s| s.to_string()).collect(),
                    final_: last.map(String::from),
                },
            )
        };
        let served = |raw: &LdapFilter| candidates_of(&index, raw);

        // Servis par l'index : le sur-ensemble est borné, pas la branche.
        assert_eq!(served(&eq("uid", "abc1")), Some(1), "égalité");
        assert_eq!(served(&eq("uid", "nobody")), Some(0), "égalité sans objet");
        assert_eq!(
            served(&sub("uid", Some("abc"), &[], None)),
            Some(2),
            "préfixe"
        );
        assert_eq!(
            served(&sub("uid", Some("ab"), &[], Some("2"))),
            Some(3),
            "préfixe suivi d'un final : l'index borne, le filtre vérifie"
        );
        assert_eq!(
            served(&sub("uid", Some("a*b"), &[], None)),
            Some(0),
            "joker échappé : le préfixe est littéral, sans parcours"
        );
        assert_eq!(
            served(&LdapFilter::And(vec![
                eq("objectClass", "inetOrgPerson"),
                sub("uid", Some("abc"), &[], None),
            ])),
            Some(2),
            "la classe, décidée par le schéma, ne gêne pas le préfixe"
        );
        assert_eq!(
            served(&LdapFilter::Or(vec![
                sub("uid", Some("abc"), &[], None),
                eq("uid", "abd"),
            ])),
            Some(3),
            "union de deux branches bornées"
        );
        assert_eq!(
            served(&eq("objectClass", "groupOfNames")),
            Some(0),
            "classe absente de la branche : rien à lire"
        );

        // Parcours de la branche.
        assert_eq!(served(&present("uid")), None, "présence");
        assert_eq!(
            served(&sub("uid", None, &[], Some("bc"))),
            None,
            "final seul"
        );
        assert_eq!(served(&sub("uid", None, &["b"], None)), None, "any seul");
        assert_eq!(
            served(&sub("uid", Some("u"), &[], None)),
            None,
            "préfixe trop peu sélectif (37 candidats sur 40)"
        );
        assert_eq!(
            served(&sub("sn", Some("abc"), &[], None)),
            None,
            "attribut connu mais non indexé"
        );
        assert_eq!(served(&eq("sn", "abc")), None, "égalité non indexée");
        assert_eq!(
            served(&LdapFilter::Or(vec![
                sub("uid", Some("abc"), &[], None),
                eq("sn", "x"),
            ])),
            None,
            "une seule branche non bornée parcourt toute l'union"
        );
        assert_eq!(
            served(&eq("objectClass", "inetOrgPerson")),
            None,
            "toute la branche"
        );
    }
}
