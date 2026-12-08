//! Tests du pushdown des sous-chaînes indexées (M7, chemins chauds) :
//! un filtre LDAP `(uid=abc*)` ne doit PAS déclencher un parcours complet
//! de l'annuaire (`list_users`) mais UNE requête indexée via le Core
//! (`list_users_filtered`, `userName sw "abc"` → SQL `lower(user_name)
//! LIKE 'abc%'` sur l'index `users_user_name_ci`).
//!
//! Le pushdown est une OPTIMISATION, pas un changement de sémantique :
//! - le résultat est re-filtré par `filter::matches` (cas limite des
//!   jokers échappés : pas de pushdown) ;
//! - `(uid=*)` (présence, pas de fragment) ne pousse rien ;
//! - `(cn=abc*)` ne pousse rien (`cn` n'est pas indexé côté SCIM) ;
//! - l'égalité `uid` garde son chemin rapide `get_user_by_user_name`.
//!
//! Un [`Directory`] factice compte les appels : un test échoue si la vue
//! fait un parcours complet là où le Core sait filtrer en SQL.

use ldap_scim_core::directory::{Directory, Page, PageReq};
use ldap_scim_core::error::DirectoryError;
use ldap_scim_core::filter::{ScimFilter, ScimValue};
use ldap_scim_core::model::{Group, Meta, PosixAccount, User};
use ldap_scim_ldap::{LdapConfig, serve};
use ldap3::{Ldap, LdapConnAsync, Scope, SearchEntry};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::SystemTime;
use uuid::Uuid;

const BASE: &str = "dc=example,dc=org";
const RO_DN: &str = "cn=readonly,dc=example,dc=org";
const RO_PW: &str = "ro-secret-pw";

/// Directory factice : utilisateurs statiques, compteurs atomiques sur
/// `list_users` (parcours complet) et `list_users_filtered` (pushdown).
struct CountingDir {
    users: Vec<User>,
    list_calls: AtomicUsize,
    filtered_calls: AtomicUsize,
}

fn user(name: &str, display: Option<&str>) -> User {
    User {
        id: Uuid::new_v4(),
        external_id: None,
        user_name: name.into(),
        name: None,
        display_name: display.map(Into::into),
        emails: vec![],
        active: true,
        groups: vec![],
        enterprise: None,
        meta: Meta {
            resource_type: "User".into(),
            created: SystemTime::now().into(),
            last_modified: SystemTime::now().into(),
            location: None,
            version: 1,
        },
    }
}

#[async_trait::async_trait]
impl Directory for CountingDir {
    async fn list_users(&self, _page: PageReq) -> Result<Page<User>, DirectoryError> {
        self.list_calls.fetch_add(1, Ordering::SeqCst);
        Ok(Page {
            total_results: self.users.len() as i64,
            items: self.users.clone(),
        })
    }

    async fn get_user(&self, id: Uuid) -> Result<Option<User>, DirectoryError> {
        Ok(self.users.iter().find(|u| u.id == id).cloned())
    }

    async fn list_groups(&self, _page: PageReq) -> Result<Page<Group>, DirectoryError> {
        Ok(Page {
            total_results: 0,
            items: vec![],
        })
    }

    async fn get_group(&self, _id: Uuid) -> Result<Option<Group>, DirectoryError> {
        Ok(None)
    }

    /// Le mock ne supporte QUE `userName sw` (ce que la vue pousse) : un
    /// autre filtre prouve que la vue a poussé autre chose.
    async fn list_users_filtered(
        &self,
        filter: &ScimFilter,
        _page: PageReq,
    ) -> Result<Page<User>, DirectoryError> {
        self.filtered_calls.fetch_add(1, Ordering::SeqCst);
        let ScimFilter::Sw(path, ScimValue::Str(prefix)) = filter else {
            return Err(DirectoryError::Invalid(
                "le mock n'attend que userName sw (pushdown de la vue)".into(),
            ));
        };
        assert_eq!(path.attr, "username", "pushdown sur userName uniquement");
        let prefix = prefix.to_lowercase();
        let items: Vec<User> = self
            .users
            .iter()
            .filter(|u| u.user_name.to_lowercase().starts_with(&prefix))
            .cloned()
            .collect();
        Ok(Page {
            total_results: items.len() as i64,
            items,
        })
    }

    async fn get_posix_accounts(
        &self,
        _ids: &[Uuid],
    ) -> Result<HashMap<Uuid, PosixAccount>, DirectoryError> {
        Ok(HashMap::new())
    }

    async fn get_group_gid_numbers(
        &self,
        _ids: &[Uuid],
    ) -> Result<HashMap<Uuid, i64>, DirectoryError> {
        Ok(HashMap::new())
    }
}

/// Utilisateur, mot de passe : "abcX" (préfixe abc) et "xabc" (abc au
/// milieu) — le premier matche (uid=abc*), pas le second.
fn counting_dir() -> Arc<CountingDir> {
    Arc::new(CountingDir {
        users: vec![
            user("abcX", Some("Zorg Person")),
            user("xabc", Some("Abc Person")),
        ],
        list_calls: AtomicUsize::new(0),
        filtered_calls: AtomicUsize::new(0),
    })
}

fn config() -> LdapConfig {
    LdapConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        readonly_password: RO_PW.into(),
        ..Default::default()
    }
}

async fn start(dir: Arc<CountingDir>) -> std::net::SocketAddr {
    serve(dir, config())
        .await
        .expect("serveur LDAP démarré sur port éphémère")
}

async fn bound(addr: std::net::SocketAddr) -> Ldap {
    let (conn, mut ldap) = LdapConnAsync::new(&format!("ldap://{addr}"))
        .await
        .expect("connexion TCP");
    ldap3::drive!(conn);
    ldap.simple_bind(RO_DN, RO_PW)
        .await
        .expect("bind")
        .success()
        .expect("bind readonly");
    ldap
}

/// Cherche, renvoie (entrées, DNs triés).
async fn search(ldap: &mut Ldap, filter: &str, base: &str) -> Vec<String> {
    let (entries, _res) = ldap
        .search(base, Scope::Subtree, filter, ["uid"])
        .await
        .expect("recherche")
        .success()
        .expect("succès");
    let mut dns: Vec<String> = entries
        .iter()
        .map(|raw| SearchEntry::construct(raw.clone()).dn)
        .collect();
    dns.sort();
    dns
}

#[tokio::test]
async fn sous_chaine_uid_pousse_une_requete_indexee() {
    let dir = counting_dir();
    let addr = start(Arc::clone(&dir)).await;
    let mut ldap = bound(addr).await;

    // (uid=abc*) : abcX trouvé, xabc PAS trouvé (préfixe, pas sous-chaîne).
    let dns = search(&mut ldap, "(uid=abc*)", BASE).await;
    assert_eq!(dns, vec!["uid=abcX,ou=people,dc=example,dc=org"]);

    // Le cœur du test : UNE requête filtrée, ZÉRO parcours complet.
    assert_eq!(
        dir.filtered_calls.load(Ordering::SeqCst),
        1,
        "(uid=abc*) doit passer par list_users_filtered (SQL indexé)"
    );
    assert_eq!(
        dir.list_calls.load(Ordering::SeqCst),
        0,
        "(uid=abc*) ne doit PAS faire un parcours complet (list_users)"
    );

    // Préfixe sans la casse : (uid=ABC*) trouve aussi abcX (caseIgnore).
    let before = dir.filtered_calls.load(Ordering::SeqCst);
    let dns = search(&mut ldap, "(uid=ABC*)", BASE).await;
    assert_eq!(dns, vec!["uid=abcX,ou=people,dc=example,dc=org"]);
    assert_eq!(dir.filtered_calls.load(Ordering::SeqCst), before + 1);
}

#[tokio::test]
async fn presence_uid_sans_fragment_ne_pousse_pas() {
    let dir = counting_dir();
    let addr = start(Arc::clone(&dir)).await;
    let mut ldap = bound(addr).await;

    // (uid=*) : présence, AUCUN fragment initial => pas de pushdown :
    // parcours complet, résultat identique (les 2 utilisateurs).
    let dns = search(&mut ldap, "(uid=*)", BASE).await;
    assert_eq!(
        dns,
        vec![
            "uid=abcX,ou=people,dc=example,dc=org",
            "uid=xabc,ou=people,dc=example,dc=org",
        ]
    );
    assert!(
        dir.list_calls.load(Ordering::SeqCst) >= 1,
        "parcours complet attendu"
    );
    assert_eq!(
        dir.filtered_calls.load(Ordering::SeqCst),
        0,
        "(uid=*) n'a pas de fragment : pas de pushdown"
    );
}

#[tokio::test]
async fn sous_chaine_cn_ne_pousse_pas() {
    let dir = counting_dir();
    let addr = start(Arc::clone(&dir)).await;
    let mut ldap = bound(addr).await;

    // (cn=Abc*) : cn n'est PAS indexé côté SCIM (displayName n'est pas
    // unique-contraint ni indexé préfixe) => pas de pushdown, parcours
    // complet, sémantique caseIgnore inchangée : "Abc Person" matche.
    let dns = search(&mut ldap, "(cn=Abc*)", BASE).await;
    assert_eq!(dns, vec!["uid=xabc,ou=people,dc=example,dc=org"]);
    assert!(
        dir.list_calls.load(Ordering::SeqCst) >= 1,
        "parcours complet attendu"
    );
    assert_eq!(
        dir.filtered_calls.load(Ordering::SeqCst),
        0,
        "cn n'est pas indexé côté SCIM : jamais de pushdown"
    );
}

#[tokio::test]
async fn sous_chaine_avec_joker_echappe_ne_pousse_pas() {
    let dir = counting_dir();
    let addr = start(Arc::clone(&dir)).await;
    let mut ldap = bound(addr).await;

    // (uid=abc\2a*) : le fragment contient un joker échappé (littéral) :
    // pas de pushdown, la sémantique littérale est assurée par le filtre
    // complet — aucun uid ne contient "abc*", donc zéro résultat.
    let dns = search(&mut ldap, r"(uid=abc\2a*)", BASE).await;
    assert!(dns.is_empty());
    assert!(
        dir.list_calls.load(Ordering::SeqCst) >= 1,
        "parcours complet attendu"
    );
    assert_eq!(
        dir.filtered_calls.load(Ordering::SeqCst),
        0,
        "joker échappé dans le fragment : pas de pushdown"
    );
}

#[tokio::test]
async fn sous_chaine_avec_any_ou_final_ne_pousse_pas() {
    let dir = counting_dir();
    let addr = start(Arc::clone(&dir)).await;
    let mut ldap = bound(addr).await;

    // (uid=*abc*) et (uid=*abc) : pas de fragment INITIAL unique =>
    // pas de pushdown, parcours complet, résultats corrects.
    let dns = search(&mut ldap, "(uid=*abc*)", BASE).await;
    assert_eq!(dns.len(), 2, "abc est dans les deux uids");
    let dns = search(&mut ldap, "(uid=*abc)", BASE).await;
    assert_eq!(dns, vec!["uid=xabc,ou=people,dc=example,dc=org"]);
    assert_eq!(
        dir.filtered_calls.load(Ordering::SeqCst),
        0,
        "any/final sans initial : pas de pushdown"
    );
}
