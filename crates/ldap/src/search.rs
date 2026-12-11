//! La recherche LDAP (RFC 4511 §4.5) sans la connexion : de la requête
//! décodée à la liste d'entrées à servir, au code de fin et au cookie de
//! pagination. Ni socket, ni session, ni message BER : la session transmet
//! la requête et ses contrôles, et traduit l'[`Outcome`] en messages.
//!
//! L'interface tient en trois points : [`Search::new`], [`Search::run`] (la
//! recherche, paginée ou non) et [`Search::entry_at`] (une entrée par son
//! DN, pour compare). Derrière, ce module tient seul :
//!
//! - **les contrôles** : Simple Paged Results (RFC 2696) est le seul
//!   supporté ; un autre contrôle critique est refusé ;
//! - **portée × cible** : quelles entrées statiques, et quelles branches de
//!   l'index, une base et une portée désignent ([`Search::segments`]) ;
//! - **les limites** : `max_results` et `sizeLimit` en non paginé, la taille
//!   de page en paginé, la profondeur et les types de filtre ;
//! - **le cookie** sans état (voir [`Resume`]).
//!
//! Les entrées viennent de l'[`EntrySource`] (l'index en production), les
//! entrées statiques (root DSE, base, OU, schéma) sont construites une fois
//! au démarrage. La limite de durée d'une recherche n'est pas ici : elle
//! tient à la connexion (l'opération abandonnée est droppée, R3).

use crate::catalog::Kind;
use crate::dn::{Dn, Target};
use crate::entry::{self, LdapEntry};
use crate::filter::{self, PreparedFilter};
use crate::index::{Cursor, cursor_of};
use crate::source::EntrySource;
use ldap3_proto::control::LdapControl;
use ldap3_proto::proto::{LdapResultCode, LdapSearchRequest, LdapSearchScope};
use std::sync::Arc;
use uuid::Uuid;

/// Entrées immuables de l'annuaire, pré-construites UNE FOIS au
/// démarrage (M7) : elles ne dépendent que de `base_dn`. Avant, chaque
/// recherche les RECONSTRUISAIT (allocations : parsing DN, chaînes,
/// vecteurs) alors que le filtre les rejetait presque toujours — un scan
/// `(uid=x)` sur le suffixe construisait 3 entrées pour les jeter.
/// Le matching se fait sur la référence, seul un match clone (le clone
/// part vers le fil, où `select` recopie de toute façon).
struct StaticEntries {
    root_dse: Arc<LdapEntry>,
    base: Arc<LdapEntry>,
    people: Arc<LdapEntry>,
    groups: Arc<LdapEntry>,
    subschema: Arc<LdapEntry>,
}

/// Ce qu'une recherche répond : les entrées, puis le `SearchResultDone`.
pub(crate) struct Outcome {
    /// Les entrées à servir, dans l'ordre de service.
    pub entries: Vec<Arc<LdapEntry>>,
    pub code: LdapResultCode,
    pub message: &'static str,
    /// `Some` : la réponse porte le contrôle paged (RFC 2696) et ce cookie,
    /// celui de la page suivante (vide : fin du parcours). `None` : pas de
    /// contrôle (recherche non paginée, ou refus).
    pub cookie: Option<Vec<u8>>,
}

impl Outcome {
    /// Une réponse sans entrée : le refus, avec son code.
    pub(crate) fn refused(code: LdapResultCode, message: &'static str) -> Self {
        Outcome {
            entries: Vec::new(),
            code,
            message,
            cookie: None,
        }
    }

    fn served(entries: Vec<Arc<LdapEntry>>) -> Self {
        Outcome {
            entries,
            code: LdapResultCode::Success,
            message: "",
            cookie: None,
        }
    }
}

/// Erreur de recherche : code + message, prêts pour le `SearchResultDone`.
/// Le détail d'une erreur interne ne sort jamais du serveur.
type SearchError = (LdapResultCode, &'static str);

const INTERNAL: SearchError = (LdapResultCode::Other, "erreur interne");
const BAD_COOKIE: &str = "cookie de pagination invalide";
const NO_SUCH_BASE: SearchError = (LdapResultCode::NoSuchObject, "base inexistante");

/// Parcours d'une recherche, dans l'ordre de service (voir
/// [`Search::segments`]).
#[derive(Default)]
struct Segments {
    statics: Vec<Arc<LdapEntry>>,
    users: bool,
    groups: bool,
}

pub(crate) struct Search {
    /// `base_dn` parsée : racine de tout DN servi.
    base: Dn,
    entries: StaticEntries,
    /// Où la recherche lit ses entrées : l'index d'entrées tenu par le
    /// cache du Core (P0) en production, un adapter scripté dans les tests
    /// des sessions.
    source: Arc<dyn EntrySource>,
    /// Plafond de résultats d'une recherche non paginée.
    max_results: usize,
    max_filter_depth: usize,
}

impl Search {
    pub(crate) fn new(
        base: Dn,
        source: Arc<dyn EntrySource>,
        max_results: usize,
        max_filter_depth: usize,
    ) -> Self {
        let entries = StaticEntries {
            root_dse: Arc::new(entry::root_dse(&base)),
            base: Arc::new(entry::base_entry(&base)),
            people: Arc::new(entry::ou_entry("people", &base)),
            groups: Arc::new(entry::ou_entry("groups", &base)),
            subschema: Arc::new(entry::subschema_entry(&base)),
        };
        Search {
            base,
            entries,
            source,
            max_results,
            max_filter_depth,
        }
    }

    /// L'entrée (unique) que désigne un DN de requête brut, ou `None` si
    /// elle n'existe pas (DN illisible, hors de l'arbre, utilisateur ou
    /// groupe inconnu).
    pub(crate) fn entry_at(&self, raw_dn: &str) -> Option<Arc<LdapEntry>> {
        self.entry_for(&self.classify(raw_dn))
    }

    /// Une recherche : filtre et contrôles contrôlés, puis le parcours
    /// paginé (contrôle RFC 2696) ou non. Ne décide pas de l'accès : la
    /// session a déjà exigé le bind.
    pub(crate) async fn run(&self, req: &LdapSearchRequest, ctrl: &[LdapControl]) -> Outcome {
        if filter::depth(&req.filter) > self.max_filter_depth {
            return Outcome::refused(LdapResultCode::UnwillingToPerform, "filtre trop profond");
        }
        if filter::has_unsupported(&req.filter) {
            return Outcome::refused(
                LdapResultCode::UnwillingToPerform,
                "type de filtre non supporté (>=, <=, ~=, extensible)",
            );
        }
        match paging_control(ctrl) {
            Err(refusal) => refusal,
            Ok(Some((size, cookie))) => self.paged(req, size, cookie).await,
            Ok(None) => self.unpaged(req).await,
        }
    }

    // ------------------------------------------------------------ non paginé

    /// Recherche NON paginée (chemin historique, contrat figé) : limite
    /// effective = min(max_results, sizeLimit client), troncaturée avec
    /// `sizeLimitExceeded`.
    async fn unpaged(&self, req: &LdapSearchRequest) -> Outcome {
        // Limite effective : le plus petit de max_results et du sizeLimit
        // du client quand il est > 0 (RFC 4511 §4.5.1.3).
        let client_limit = usize::try_from(req.sizelimit.max(0)).unwrap_or(0);
        let limit = if client_limit > 0 {
            self.max_results.min(client_limit)
        } else {
            self.max_results
        };
        let mut entries = match self.collect(req, limit).await {
            Ok(entries) => entries,
            Err((code, message)) => return Outcome::refused(code, message),
        };
        // Troncature : les entrées déjà collectées partent AVANT le done
        // sizeLimitExceeded (RFC 4511 §4.5.1.4 appliqué avec notre limite).
        if entries.len() > limit {
            entries.truncate(limit);
            return Outcome {
                entries,
                code: LdapResultCode::SizeLimitExceeded,
                message: "limite de résultats atteinte",
                cookie: None,
            };
        }
        Outcome::served(entries)
    }

    /// Collecte les entrées matchantes pour la base/portée demandées, en
    /// s'arrêtant dès que `limit + 1` entrées matchent (le +1 sert à
    /// détecter la troncature sans dépasser la limite).
    ///
    /// M7 : le filtre est PRÉPARÉ une fois ici (clés minusculeées une
    /// bonne fois). Les entrées sont partagées (`Arc`), jamais recopiées.
    async fn collect(
        &self,
        req: &LdapSearchRequest,
        limit: usize,
    ) -> Result<Vec<Arc<LdapEntry>>, SearchError> {
        let prepared = filter::prepare(&req.filter);
        let segments = self.segments(req, &prepared)?;
        let mut out = segments.statics;
        if segments.users && out.len() <= limit {
            self.source
                .search(Kind::User, &prepared, None, limit, &mut out)
                .await;
        }
        if segments.groups && out.len() <= limit {
            self.source
                .search(Kind::Group, &prepared, None, limit, &mut out)
                .await;
        }
        Ok(out)
    }

    // --------------------------------------------------------------- paginé

    /// Recherche paginée (RFC 2696). La page REMPLACE `max_results` : le
    /// client pagine légitimement au-delà de la limite serveur pour
    /// énumérer toute la plage, page par page, dans l'ordre stable du
    /// parcours (entrées statiques, puis utilisateurs et groupes dans
    /// l'ordre du Core — ordre byte de l'index). Le cookie est SANS ÉTAT :
    /// il porte la dernière clé servie et la page suivante reprend juste
    /// après (coût indépendant du rang de la page, et une écriture entre
    /// deux pages ne décale plus rien : une entrée créée avant le curseur
    /// n'est pas rejouée, une supprimée ne fait pas sauter sa voisine).
    /// Aucun état serveur à purger ni à faire expirer.
    async fn paged(&self, req: &LdapSearchRequest, size: i64, cookie: &[u8]) -> Outcome {
        // size = 0 : sans cookie => paging sans page, comportement non
        // paginé (contrat inchangé) ; avec cookie valide => abandon de
        // l'énumération (RFC 2696 §2), page vide, cookie vide.
        if size <= 0 {
            if cookie.is_empty() {
                return self.unpaged(req).await;
            }
            if Resume::decode(cookie).is_some() {
                return Outcome {
                    cookie: Some(Vec::new()),
                    ..Outcome::served(Vec::new())
                };
            }
            return Outcome::refused(LdapResultCode::UnwillingToPerform, BAD_COOKIE);
        }

        let resume = if cookie.is_empty() {
            Some(Resume::Statics(0))
        } else {
            Resume::decode(cookie)
        };
        let Some(resume) = resume else {
            return Outcome::refused(LdapResultCode::UnwillingToPerform, BAD_COOKIE);
        };
        match self.collect_page(req, size as usize, resume).await {
            Ok((entries, next)) => Outcome {
                cookie: Some(next.map(|r| r.encode()).unwrap_or_default()),
                ..Outcome::served(entries)
            },
            Err((code, message)) => Outcome::refused(code, message),
        }
    }

    /// Les `page` entrées à partir de `resume`, et où reprendre s'il en
    /// reste. On collecte une entrée de plus que la page : elle prouve
    /// qu'il en reste.
    async fn collect_page(
        &self,
        req: &LdapSearchRequest,
        page: usize,
        resume: Resume,
    ) -> Result<(Vec<Arc<LdapEntry>>, Option<Resume>), SearchError> {
        let prepared = filter::prepare(&req.filter);
        let segments = self.segments(req, &prepared)?;
        let (skipped, users_after, groups_after, users) = match resume {
            Resume::Statics(served) => (served, None, None, true),
            Resume::Users(after) => (usize::MAX, after, None, true),
            Resume::Groups(after) => (usize::MAX, None, after, false),
        };
        // `out` se remplit dans l'ordre ; `statics_end` et `users_end`
        // disent à quelle étape appartient chaque entrée.
        let mut out: Vec<Arc<LdapEntry>> = segments
            .statics
            .iter()
            .skip(skipped)
            .take(page + 1)
            .cloned()
            .collect();
        let statics_end = out.len();
        if users && segments.users && out.len() <= page {
            self.source
                .search(Kind::User, &prepared, users_after, page, &mut out)
                .await;
        }
        let users_end = out.len();
        if segments.groups && out.len() <= page {
            self.source
                .search(Kind::Group, &prepared, groups_after, page, &mut out)
                .await;
        }
        if out.len() <= page {
            return Ok((out, None));
        }
        out.truncate(page);
        // Reprise : juste après la dernière entrée de la page.
        let last = page - 1;
        let next = if last < statics_end {
            Resume::Statics(skipped.min(segments.statics.len()) + last + 1)
        } else {
            let cursor = cursor_of(&out[last]).ok_or(INTERNAL)?;
            if last < users_end {
                Resume::Users(Some(cursor))
            } else {
                Resume::Groups(Some(cursor))
            }
        };
        Ok((out, Some(next)))
    }

    // --------------------------------------------------------- portée × cible

    /// Ce qu'une recherche parcourt, dans l'ordre de service : les
    /// entrées statiques (déjà filtrées), puis les utilisateurs, puis les
    /// groupes de l'annuaire.
    fn segments(
        &self,
        req: &LdapSearchRequest,
        prepared: &PreparedFilter,
    ) -> Result<Segments, SearchError> {
        let mut seg = Segments::default();
        let entries = &self.entries;
        let mut push_static = |e: &Arc<LdapEntry>| {
            if prepared.matches(e) {
                seg.statics.push(Arc::clone(e));
            }
        };
        let (mut users, mut groups) = (false, false);
        let target = self.classify(&req.base);

        use LdapSearchScope::{Base, Children, OneLevel, Subtree};
        match target {
            Target::RootDse => match req.scope {
                Base => push_static(&entries.root_dse),
                // Décision M4 : base vide hors scope base = tout le suffixe
                // (les clients suffix-less sont rares ; on les sert).
                OneLevel | Subtree | Children => {
                    for e in [&entries.base, &entries.people, &entries.groups] {
                        push_static(e);
                    }
                    (users, groups) = (true, true);
                }
            },
            Target::Base => match req.scope {
                Base => push_static(&entries.base),
                OneLevel => {
                    for e in [&entries.people, &entries.groups] {
                        push_static(e);
                    }
                }
                Subtree | Children => {
                    for e in [&entries.base, &entries.people, &entries.groups] {
                        push_static(e);
                    }
                    (users, groups) = (true, true);
                }
            },
            Target::PeopleOu => match req.scope {
                Base => push_static(&entries.people),
                OneLevel => users = true,
                Subtree | Children => {
                    push_static(&entries.people);
                    users = true;
                }
            },
            Target::GroupsOu => match req.scope {
                Base => push_static(&entries.groups),
                OneLevel => groups = true,
                Subtree | Children => {
                    push_static(&entries.groups);
                    groups = true;
                }
            },
            // Entrée de schéma (RFC 4512 §4.2) : servie en scope base
            // (et subtree : elle n'a pas d'enfant, scope one = rien).
            Target::Subschema => match req.scope {
                Base | Subtree | Children => push_static(&entries.subschema),
                OneLevel => {}
            },
            // Un utilisateur ou un groupe n'a pas d'enfant : scope one =
            // rien.
            Target::User(_) | Target::Group(_) => match req.scope {
                OneLevel => {}
                Base | Subtree | Children => {
                    let Some(e) = self.entry_for(&target) else {
                        return Err(NO_SUCH_BASE);
                    };
                    push_static(&e);
                }
            },
            Target::Unknown => return Err(NO_SUCH_BASE),
        }
        seg.users = users;
        seg.groups = groups;
        Ok(seg)
    }

    /// Classe un DN de requête brut contre la base parsée : base vide =
    /// root DSE, DN illisible = `Unknown`.
    fn classify(&self, raw: &str) -> Target {
        if raw.trim().is_empty() {
            return Target::RootDse;
        }
        Dn::parse(raw)
            .map(|dn| dn.classify(&self.base))
            .unwrap_or(Target::Unknown)
    }

    /// L'entrée (unique) désignée par une cible de DN, ou `None` si elle
    /// n'existe pas (utilisateur/groupe inconnu).
    fn entry_for(&self, target: &Target) -> Option<Arc<LdapEntry>> {
        let entries = &self.entries;
        match target {
            Target::RootDse => Some(Arc::clone(&entries.root_dse)),
            Target::Base => Some(Arc::clone(&entries.base)),
            Target::PeopleOu => Some(Arc::clone(&entries.people)),
            Target::GroupsOu => Some(Arc::clone(&entries.groups)),
            Target::Subschema => Some(Arc::clone(&entries.subschema)),
            Target::User(user_name) => self.source.by_name(Kind::User, user_name),
            Target::Group(display) => self.source.by_name(Kind::Group, display),
            Target::Unknown => None,
        }
    }
}

// -------------------------------------------------------------- contrôles

/// Contrôles (RFC 4511 §4.1.11) : Simple Paged Results (RFC 2696) est le
/// seul supporté, rendu avec sa taille et son cookie. Toute autre contrôle
/// NON critique est ignorée (contrat figé : sans contrôle supporté,
/// comportement inchangé) ; CRITIQUE et non supportée =>
/// `unavailableCriticalExtension`. Le scan est O(contrôles), vide sur le
/// chemin chaud sans contrôle.
fn paging_control(ctrl: &[LdapControl]) -> Result<Option<(i64, &[u8])>, Outcome> {
    let mut paged = None;
    for c in ctrl {
        match c {
            LdapControl::SimplePagedResults { size, cookie } => {
                // Un seul contrôle de paging par message ; un second est
                // ignoré (comportement indéfini par la RFC 2696).
                if paged.is_none() {
                    paged = Some((*size, cookie.as_slice()));
                }
            }
            LdapControl::Unknown {
                criticality: true, ..
            }
            | LdapControl::SyncRequest {
                criticality: true, ..
            }
            | LdapControl::ManageDsaIT { criticality: true }
            | LdapControl::PasswordPolicyRequest { criticality: true }
            | LdapControl::SearchOptions {
                criticality: true, ..
            }
            | LdapControl::ShowDeleted { criticality: true }
            | LdapControl::SdFlags {
                criticality: true, ..
            }
            | LdapControl::ExtendedDn {
                criticality: true, ..
            } => {
                return Err(Outcome::refused(
                    LdapResultCode::UnavailableCriticalExtension,
                    "contrôle non supporté marqué critique",
                ));
            }
            // Non critique (ou codec sans criticalité) : ignoré.
            _ => {}
        }
    }
    Ok(paged)
}

// ----------------------------------------------------------------- cookie

/// Magic des cookies à curseur : « LK », puis l'étape, puis la position.
/// La page suivante reprend juste après la dernière entrée servie : le
/// coût d'une page ne dépend pas de son rang.
///
/// ```text
/// LK 00 <n: u64 BE>                  n entrées statiques déjà servies
/// LK 01|02 00                        début des utilisateurs | des groupes
/// LK 01|02 01 <id: 16 octets> <clé>  après (clé, id) : nom du RDN, entryUUID
/// ```
const CURSOR_COOKIE_MAGIC: [u8; 2] = *b"LK";

/// Où reprendre un parcours paginé. Un parcours sert dans l'ordre les
/// entrées statiques (base, OU), les utilisateurs, puis les groupes.
#[derive(Debug, PartialEq)]
enum Resume {
    /// Entrées statiques : nombre déjà servies.
    Statics(usize),
    /// Utilisateurs situés après le curseur (`None` : depuis le début).
    Users(Option<Cursor>),
    /// Groupes situés après le curseur (`None` : depuis le début).
    Groups(Option<Cursor>),
}

impl Resume {
    fn encode(&self) -> Vec<u8> {
        let (stage, after) = match self {
            Resume::Statics(served) => {
                let mut out = CURSOR_COOKIE_MAGIC.to_vec();
                out.push(0);
                out.extend_from_slice(&(*served as u64).to_be_bytes());
                return out;
            }
            Resume::Users(after) => (1, after),
            Resume::Groups(after) => (2, after),
        };
        let mut out = CURSOR_COOKIE_MAGIC.to_vec();
        out.push(stage);
        match after {
            None => out.push(0),
            Some((key, id)) => {
                out.push(1);
                out.extend_from_slice(id.as_bytes());
                out.extend_from_slice(key.as_bytes());
            }
        }
        out
    }

    /// `None` : cookie illisible (refus, jamais interprété en silence : pas
    /// de page faussée sur un cookie forgé). Le cookie vide, qui est le
    /// début, n'est pas décodé : l'appelant le traite avant.
    fn decode(cookie: &[u8]) -> Option<Resume> {
        let body = cookie.strip_prefix(&CURSOR_COOKIE_MAGIC)?;
        let (&stage, rest) = body.split_first()?;
        if stage == 0 {
            let served: [u8; 8] = rest.try_into().ok()?;
            return Some(Resume::Statics(u64::from_be_bytes(served) as usize));
        }
        let after = match rest.split_first()? {
            (0, []) => None,
            (1, tail) if tail.len() >= 16 => {
                let (id, key) = tail.split_at(16);
                Some((
                    String::from_utf8(key.to_vec()).ok()?,
                    Uuid::from_slice(id).ok()?,
                ))
            }
            _ => return None,
        };
        match stage {
            1 => Some(Resume::Users(after)),
            2 => Some(Resume::Groups(after)),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    //! La recherche sans TCP : une source en mémoire qui tient le contrat
    //! d'[`EntrySource`] (ordre des noms, reprise après un curseur,
    //! `limit + 1` entrées au total), et des requêtes posées à la main.

    use super::*;
    use crate::entry::LdapAttr;
    use ldap3_proto::proto::{LdapDerefAliases, LdapFilter};

    const BASE: &str = "dc=example,dc=org";

    /// Une entrée de branche : `entryUUID` = `n`, comme l'index.
    fn branch_entry(dn: Dn, class: &'static str, n: u128) -> Arc<LdapEntry> {
        Arc::new(LdapEntry {
            dn,
            attrs: vec![
                LdapAttr {
                    name: "objectClass",
                    vals: vec![class.as_bytes().to_vec()],
                    operational: false,
                },
                LdapAttr {
                    name: "entryUUID",
                    vals: vec![Uuid::from_u128(n).to_string().into_bytes()],
                    operational: true,
                },
            ],
        })
    }

    /// Deux branches triées comme l'index (nom du RDN, puis id).
    struct Fixture {
        users: Vec<Arc<LdapEntry>>,
        groups: Vec<Arc<LdapEntry>>,
    }

    impl Fixture {
        fn new(users: &[&str], groups: &[&str]) -> Self {
            let base = Dn::parse(BASE).expect("base");
            let sorted = |mut list: Vec<Arc<LdapEntry>>| {
                list.sort_by_key(|e| cursor_of(e));
                list
            };
            Fixture {
                users: sorted(
                    users
                        .iter()
                        .zip(1u128..)
                        .map(|(name, n)| branch_entry(Dn::user(name, &base), "inetOrgPerson", n))
                        .collect(),
                ),
                groups: sorted(
                    groups
                        .iter()
                        .zip(100u128..)
                        .map(|(name, n)| branch_entry(Dn::group(name, &base), "groupOfNames", n))
                        .collect(),
                ),
            }
        }
    }

    #[async_trait::async_trait]
    impl EntrySource for Fixture {
        async fn search(
            &self,
            kind: Kind,
            filter: &PreparedFilter,
            after: Option<Cursor>,
            limit: usize,
            out: &mut Vec<Arc<LdapEntry>>,
        ) {
            let list = match kind {
                Kind::User => &self.users,
                Kind::Group => &self.groups,
            };
            for e in list {
                if out.len() > limit {
                    return;
                }
                let past = after
                    .as_ref()
                    .is_none_or(|a| cursor_of(e).as_ref() > Some(a));
                if past && filter.matches(e) {
                    out.push(Arc::clone(e));
                }
            }
        }

        fn by_name(&self, kind: Kind, name: &str) -> Option<Arc<LdapEntry>> {
            let list = match kind {
                Kind::User => &self.users,
                Kind::Group => &self.groups,
            };
            list.iter()
                .find(|e| {
                    e.dn.rdns()
                        .first()
                        .is_some_and(|r| r.value.eq_ignore_ascii_case(name))
                })
                .cloned()
        }
    }

    /// 3 utilisateurs et 2 groupes : un parcours du suffixe en sert 8, avec
    /// les 3 entrées statiques.
    fn search_with(max_results: usize, max_filter_depth: usize) -> Search {
        Search::new(
            Dn::parse(BASE).expect("base"),
            Arc::new(Fixture::new(&["carol", "alice", "bob"], &["ops", "devs"])),
            max_results,
            max_filter_depth,
        )
    }

    fn search() -> Search {
        search_with(1000, 10)
    }

    fn request(base: &str, scope: LdapSearchScope) -> LdapSearchRequest {
        LdapSearchRequest {
            base: base.into(),
            scope,
            aliases: LdapDerefAliases::Never,
            sizelimit: 0,
            timelimit: 0,
            typesonly: false,
            filter: LdapFilter::Present("objectClass".into()),
            attrs: Vec::new(),
        }
    }

    fn paged(size: i64, cookie: &[u8]) -> Vec<LdapControl> {
        vec![LdapControl::SimplePagedResults {
            size,
            cookie: cookie.to_vec(),
        }]
    }

    fn dns(outcome: &Outcome) -> Vec<String> {
        outcome.entries.iter().map(|e| e.dn.to_string()).collect()
    }

    fn people() -> String {
        format!("ou=people,{BASE}")
    }

    fn groups() -> String {
        format!("ou=groups,{BASE}")
    }

    /// Tout le suffixe, dans l'ordre de service : les statiques, les
    /// utilisateurs puis les groupes, chaque branche dans l'ordre des noms.
    fn whole_tree() -> Vec<String> {
        vec![
            BASE.to_string(),
            people(),
            groups(),
            format!("uid=alice,{}", people()),
            format!("uid=bob,{}", people()),
            format!("uid=carol,{}", people()),
            format!("cn=devs,{}", groups()),
            format!("cn=ops,{}", groups()),
        ]
    }

    #[tokio::test]
    async fn portee_et_cible() {
        use LdapSearchScope::{Base, Children, OneLevel, Subtree};
        let alice = format!("uid=alice,{}", people());
        let users = [3, 4, 5].map(|i| whole_tree()[i].clone()).to_vec();
        let groups_of = [6, 7].map(|i| whole_tree()[i].clone()).to_vec();
        let with = |first: &str, rest: &[String]| {
            let mut all = vec![first.to_string()];
            all.extend_from_slice(rest);
            all
        };
        let cases: Vec<(String, LdapSearchScope, Vec<String>)> = vec![
            // Base vide : le root DSE, ou tout le suffixe hors portée base.
            (String::new(), Base, vec![String::new()]),
            (String::new(), OneLevel, whole_tree()),
            (String::new(), Subtree, whole_tree()),
            (String::new(), Children, whole_tree()),
            // Le suffixe.
            (BASE.into(), Base, vec![BASE.into()]),
            (BASE.into(), OneLevel, vec![people(), groups()]),
            (BASE.into(), Subtree, whole_tree()),
            (BASE.into(), Children, whole_tree()),
            // ou=people : ses utilisateurs, et elle-même hors portée one.
            (people(), Base, vec![people()]),
            (people(), OneLevel, users.clone()),
            (people(), Subtree, with(&people(), &users)),
            (people(), Children, with(&people(), &users)),
            // ou=groups.
            (groups(), Base, vec![groups()]),
            (groups(), OneLevel, groups_of.clone()),
            (groups(), Subtree, with(&groups(), &groups_of)),
            // Un utilisateur n'a pas d'enfant.
            (alice.clone(), Base, vec![alice.clone()]),
            (alice.clone(), OneLevel, vec![]),
            (alice.clone(), Subtree, vec![alice.clone()]),
            // cn=Subschema : lui seul, jamais dans un parcours du suffixe.
            (
                format!("cn=Subschema,{BASE}"),
                Base,
                vec![format!("cn=Subschema,{BASE}")],
            ),
            (format!("cn=Subschema,{BASE}"), OneLevel, vec![]),
            // Règle M4 : le nom d'attribut se compare sans la casse, et le nom
            // d'utilisateur aussi ; la valeur `people` est exacte (voir
            // `base_inexistante`).
            (
                format!("UID=ALICE,OU=people,{BASE}"),
                Base,
                vec![alice.clone()],
            ),
        ];
        let search = search();
        for (base, scope, expected) in cases {
            let out = search.run(&request(&base, scope.clone()), &[]).await;
            assert_eq!(out.code, LdapResultCode::Success, "{base:?} {scope:?}");
            assert_eq!(dns(&out), expected, "{base:?} {scope:?}");
            assert!(out.cookie.is_none(), "{base:?} {scope:?}");
        }
    }

    #[tokio::test]
    async fn base_inexistante() {
        let search = search();
        for base in [
            "dc=ailleurs".to_string(),
            "pas un dn".to_string(),
            format!("uid=nobody,{}", people()),
            format!("cn=nobody,{}", groups()),
            format!("uid=x,ou=autre,{BASE}"),
            // Valeur d'OU exacte (règle M4).
            format!("ou=People,{BASE}"),
        ] {
            for scope in [LdapSearchScope::Base, LdapSearchScope::Subtree] {
                let out = search.run(&request(&base, scope), &[]).await;
                assert_eq!(out.code, LdapResultCode::NoSuchObject, "{base:?}");
                assert!(out.entries.is_empty(), "{base:?}");
            }
        }
    }

    #[tokio::test]
    async fn le_filtre_choisit_parmi_les_branches() {
        let search = search();
        let mut req = request(BASE, LdapSearchScope::Subtree);
        req.filter = LdapFilter::Equality("uid".into(), "BOB".into());
        let out = search.run(&req, &[]).await;
        assert!(dns(&out).is_empty(), "uid absent de toutes les entrées");

        req.filter = LdapFilter::Equality("objectClass".into(), "groupOfNames".into());
        let out = search.run(&req, &[]).await;
        assert_eq!(dns(&out), whole_tree()[6..].to_vec());
    }

    // ------------------------------------------------------------ pagination

    /// Les pages suivies de cookie en cookie rejouent le parcours entier :
    /// ni trou ni doublon, quelle que soit la taille de page (en deçà, au
    /// ras et au-delà des frontières entre statiques, utilisateurs et
    /// groupes).
    #[tokio::test]
    async fn les_pages_rejouent_le_parcours_sans_trou_ni_doublon() {
        let search = search();
        let req = request(BASE, LdapSearchScope::Subtree);
        for size in [1, 2, 3, 4, 5, 7, 8, 9, 100] {
            let mut seen = Vec::new();
            let mut cookie = Vec::new();
            let mut pages = 0;
            loop {
                let out = search.run(&req, &paged(size, &cookie)).await;
                assert_eq!(out.code, LdapResultCode::Success, "taille {size}");
                assert!(out.entries.len() as i64 <= size, "taille {size}");
                seen.extend(dns(&out));
                pages += 1;
                cookie = out.cookie.expect("le contrôle paged répond toujours");
                if cookie.is_empty() {
                    break;
                }
                assert!(pages < 20, "taille {size} : le parcours ne finit pas");
            }
            assert_eq!(seen, whole_tree(), "taille {size}");
            assert_eq!(pages, whole_tree().len().div_ceil(size as usize), "{size}");
        }
    }

    /// En paginé la page remplace `max_results` : le client énumère au-delà.
    #[tokio::test]
    async fn la_page_remplace_max_results() {
        let search = search_with(2, 10);
        let req = request(BASE, LdapSearchScope::Subtree);
        let out = search.run(&req, &paged(5, &[])).await;
        assert_eq!(out.code, LdapResultCode::Success);
        assert_eq!(out.entries.len(), 5);
        assert_eq!(out.cookie.as_ref().map(|c| c.is_empty()), Some(false));
    }

    #[tokio::test]
    async fn un_cookie_illisible_est_refuse() {
        let search = search();
        let req = request(BASE, LdapSearchScope::Subtree);
        let ancien = [b"LP".as_slice(), &[0, 0, 0, 0, 0, 0, 0, 3]].concat();
        let tronque = Resume::Users(Some(("alice".into(), Uuid::from_u128(1)))).encode();
        for cookie in [
            ancien,
            b"n'importe quoi".to_vec(),
            b"LK".to_vec(),
            b"LK\x09\x00".to_vec(),
            tronque[..tronque.len() - 20].to_vec(),
        ] {
            for size in [5, 0] {
                let out = search.run(&req, &paged(size, &cookie)).await;
                assert_eq!(out.code, LdapResultCode::UnwillingToPerform, "{cookie:?}");
                assert_eq!(out.message, "cookie de pagination invalide");
                assert!(out.entries.is_empty() && out.cookie.is_none());
            }
        }
    }

    /// RFC 2696 §2 : taille 0 avec cookie valide = abandon, page vide ;
    /// sans cookie, c'est une recherche non paginée.
    #[tokio::test]
    async fn la_taille_zero_abandonne_ou_ne_pagine_pas() {
        let search = search();
        let req = request(BASE, LdapSearchScope::Subtree);
        let first = search.run(&req, &paged(2, &[])).await;
        let cookie = first.cookie.expect("cookie");
        let out = search.run(&req, &paged(0, &cookie)).await;
        assert_eq!(out.code, LdapResultCode::Success);
        assert!(out.entries.is_empty());
        assert_eq!(out.cookie, Some(Vec::new()));

        let out = search.run(&req, &paged(0, &[])).await;
        assert_eq!(dns(&out), whole_tree());
        assert!(out.cookie.is_none(), "pas de contrôle en retour");
    }

    /// Un cookie n'est pas lié à sa recherche (la RFC ne l'exige pas) : il
    /// reprend, dans la branche qu'il désigne, après sa clé.
    #[tokio::test]
    async fn un_cookie_reprend_apres_sa_cle() {
        let search = search();
        let req = request(&people(), LdapSearchScope::OneLevel);
        let after = Resume::Users(Some(("alice".into(), Uuid::from_u128(2)))).encode();
        let out = search.run(&req, &paged(10, &after)).await;
        let expected: Vec<String> = ["bob", "carol"]
            .iter()
            .map(|n| format!("uid={n},{}", people()))
            .collect();
        assert_eq!(dns(&out), expected);
        assert_eq!(out.cookie, Some(Vec::new()));
    }

    #[test]
    fn le_cookie_se_decode_comme_il_s_encode() {
        let id = Uuid::from_u128(7);
        for resume in [
            Resume::Statics(0),
            Resume::Statics(3),
            Resume::Users(None),
            Resume::Users(Some(("alice".into(), id))),
            Resume::Groups(None),
            Resume::Groups(Some(("İlker, x=y".into(), id))),
        ] {
            assert_eq!(Resume::decode(&resume.encode()), Some(resume));
        }
    }

    // ----------------------------------------------------------- limites

    #[tokio::test]
    async fn le_non_pagine_est_tronque_a_la_plus_petite_limite() {
        let req = |sizelimit| LdapSearchRequest {
            sizelimit,
            ..request(BASE, LdapSearchScope::Subtree)
        };
        let search = search_with(4, 10);
        // max_results seul, puis le sizeLimit du client s'il est plus petit.
        for (sizelimit, kept) in [(0, 4), (2, 2), (100, 4)] {
            let out = search.run(&req(sizelimit), &[]).await;
            assert_eq!(out.code, LdapResultCode::SizeLimitExceeded, "{sizelimit}");
            assert_eq!(dns(&out), whole_tree()[..kept].to_vec(), "{sizelimit}");
        }
        // Exactement à la limite : rien n'est tronqué.
        let out = search_with(8, 10).run(&req(0), &[]).await;
        assert_eq!(out.code, LdapResultCode::Success);
        assert_eq!(out.entries.len(), 8);
    }

    // ------------------------------------------------------------- refus

    #[tokio::test]
    async fn les_filtres_refuses_ne_parcourent_rien() {
        let search = search_with(1000, 2);
        let mut req = request(BASE, LdapSearchScope::Subtree);
        let not = |f| LdapFilter::Not(Box::new(f));
        let leaf = || LdapFilter::Present("uid".into());

        req.filter = not(not(leaf()));
        assert_eq!(search.run(&req, &[]).await.code, LdapResultCode::Success);

        req.filter = not(not(not(leaf())));
        let out = search.run(&req, &[]).await;
        assert_eq!(out.code, LdapResultCode::UnwillingToPerform);
        assert_eq!(out.message, "filtre trop profond");

        req.filter = LdapFilter::GreaterOrEqual("uidNumber".into(), "1000".into());
        let out = search.run(&req, &[]).await;
        assert_eq!(out.code, LdapResultCode::UnwillingToPerform);
        assert!(out.message.starts_with("type de filtre non supporté"));
    }

    #[tokio::test]
    async fn un_controle_critique_inconnu_est_refuse() {
        let search = search();
        let req = request(BASE, LdapSearchScope::Subtree);
        let critical = LdapControl::Unknown {
            oid: "1.2.3.4".into(),
            criticality: true,
            value: None,
        };
        let out = search.run(&req, &[critical]).await;
        assert_eq!(out.code, LdapResultCode::UnavailableCriticalExtension);

        // Non critique : ignoré, même mêlé à un contrôle de pagination.
        let optional = LdapControl::Unknown {
            oid: "1.2.3.4".into(),
            criticality: false,
            value: None,
        };
        let mut ctrl = paged(2, &[]);
        ctrl.insert(0, optional);
        let out = search.run(&req, &ctrl).await;
        assert_eq!(out.code, LdapResultCode::Success);
        assert_eq!(out.entries.len(), 2);

        // Un second contrôle de pagination est ignoré.
        ctrl.extend(paged(5, &[]));
        assert_eq!(search.run(&req, &ctrl).await.entries.len(), 2);
    }

    // ---------------------------------------------------------- entry_at

    #[test]
    fn entry_at_designe_une_entree() {
        let search = search();
        let dn = |raw: &str| search.entry_at(raw).map(|e| e.dn.to_string());
        assert_eq!(dn(""), Some(String::new()));
        assert_eq!(dn(BASE), Some(BASE.to_string()));
        assert_eq!(dn(&people()), Some(people()));
        assert_eq!(
            dn(&format!("uid=ALICE,{}", people())),
            Some(format!("uid=alice,{}", people()))
        );
        assert!(dn(&format!("cn=ops,{}", groups())).is_some());
        assert_eq!(dn(&format!("uid=nobody,{}", people())), None);
        assert_eq!(dn("dc=ailleurs"), None);
        assert_eq!(dn("pas un dn"), None);
    }

    // ------------------------------------------------- entrées statiques

    /// Les entrées statiques pré-construites au démarrage sont
    /// EXACTEMENT celles des constructeurs de `entry` (aucune dérive) :
    /// root DSE, base, ou=people, ou=groups, schéma — servies par clone à
    /// chaque recherche au lieu d'être reconstruites.
    #[test]
    fn entrees_statiques_identiques_aux_constructeurs() {
        let same = |a: &LdapEntry, b: &LdapEntry| {
            a.dn == b.dn
                && a.attrs.len() == b.attrs.len()
                && a.attrs.iter().zip(&b.attrs).all(|(x, y)| {
                    x.name == y.name && x.vals == y.vals && x.operational == y.operational
                })
        };
        for base_dn in ["dc=example,dc=org", "dc=test", "o=exemple,c=fr"] {
            let base = Dn::parse(base_dn).expect("base de test valide");
            let search = Search::new(base.clone(), Arc::new(Fixture::new(&[], &[])), 1000, 10);
            let e = &search.entries;
            assert!(same(&e.root_dse, &entry::root_dse(&base)), "{base_dn}");
            assert!(same(&e.base, &entry::base_entry(&base)), "{base_dn}");
            assert!(
                same(&e.people, &entry::ou_entry("people", &base)),
                "{base_dn}"
            );
            assert!(
                same(&e.groups, &entry::ou_entry("groups", &base)),
                "{base_dn}"
            );
            assert!(
                same(&e.subschema, &entry::subschema_entry(&base)),
                "{base_dn}"
            );
            // DN servis : formes canoniques attendues.
            assert_eq!(e.people.dn.to_string(), format!("ou=people,{base_dn}"));
            assert_eq!(e.groups.dn.to_string(), format!("ou=groups,{base_dn}"));
        }
    }
}
