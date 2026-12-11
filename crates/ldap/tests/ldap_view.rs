//! Tests d'intégration M4 : vue LDAP v3 en lecture seule (client `ldap3`).
//!
//! Base dédiée `ldap_scim_ldap` : créée si absente, migrée, séquences POSIX
//! alignées (même harnais que `crates/core/tests/pg_crud.rs`). Chaque test
//! crée ses ressources avec des noms uniques (suffixe UUID) puis les
//! nettoie ; le serveur tourne sur `127.0.0.1:0` (port éphémère lu après
//! bind), dans le runtime du test.

use ldap_scim_core::cache::CachedDirectory;
use ldap_scim_core::directory::{Directory, PgDirectory};
use ldap_scim_core::filter::AttrPath;
use ldap_scim_core::model::{
    Email, EnterpriseUser, GroupInput, ManagerRef, MemberRef, Name, PatchOp, UserInput,
};
use ldap_scim_ldap::{LdapConfig, serve};
use ldap3::{Ldap, LdapConnAsync, Scope, SearchEntry};
use serde_json::json;
use sqlx::PgPool;
use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use uuid::Uuid;

/// Base dédiée de ce fichier de test (voir `ldap_scim_testkit`).
const DATABASE: &str = "ldap_scim_ldap";
const BASE: &str = "dc=example,dc=org";
const PEOPLE: &str = "ou=people,dc=example,dc=org";
const GROUPS: &str = "ou=groups,dc=example,dc=org";
const RO_DN: &str = "cn=readonly,dc=example,dc=org";
const RO_PW: &str = "ro-secret-pw";

/// Pool dédié au test appelant (chaque `#[tokio::test]` a son runtime).
async fn pool() -> PgPool {
    ldap_scim_testkit::database(DATABASE).await
}

/// L'annuaire que reçoit la vue en production : `CachedDirectory`, dont
/// l'index RAM porte les recherches LDAP. Les écritures du test passent
/// par lui (write-through), jamais par SQL.
async fn cached(pool: PgPool) -> Arc<CachedDirectory> {
    Arc::new(
        CachedDirectory::load(PgDirectory::new(pool))
            .await
            .expect("cache chargé depuis la base de test"),
    )
}

// ---------------------------------------------------------------- helpers

fn unique(prefix: &str) -> String {
    format!("{prefix}-{}", Uuid::new_v4().simple())
}

fn user_dn(name: &str) -> String {
    format!("uid={name},{PEOPLE}")
}

fn group_dn(display: &str) -> String {
    format!("cn={display},{GROUPS}")
}

fn config() -> LdapConfig {
    LdapConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        readonly_password: RO_PW.into(),
        ..Default::default()
    }
}

/// Démarre le serveur LDAP sur 127.0.0.1:0 et renvoie l'adresse réelle.
async fn start_server(dir: Arc<CachedDirectory>) -> SocketAddr {
    serve(dir, config())
        .await
        .expect("serveur LDAP démarré sur port éphémère")
}

async fn start_server_with(dir: Arc<CachedDirectory>, cfg: LdapConfig) -> SocketAddr {
    serve(dir, cfg)
        .await
        .expect("serveur LDAP démarré sur port éphémère")
}

/// Connexion cliente fraîche (NON liée : aucune recherche possible).
async fn ldap_conn(addr: SocketAddr) -> Ldap {
    let (conn, ldap) = LdapConnAsync::new(&format!("ldap://{addr}"))
        .await
        .expect("connexion TCP au serveur LDAP");
    ldap3::drive!(conn);
    ldap
}

/// Connexion liée au compte de service readonly (D2 : pas d'anonyme).
async fn bound(addr: SocketAddr) -> Ldap {
    let mut ldap = ldap_conn(addr).await;
    ldap.simple_bind(RO_DN, RO_PW)
        .await
        .expect("bind")
        .success()
        .expect("bind readonly");
    ldap
}

/// Utilisateur de test minimal, mot de passe optionnel.
async fn create_user(
    dir: &CachedDirectory,
    name: &str,
    password: Option<&str>,
) -> ldap_scim_core::model::User {
    dir.create_user(UserInput {
        user_name: name.into(),
        password: password.map(str::to_string),
        ..Default::default()
    })
    .await
    .expect("création utilisateur via le Core")
}

/// Nettoyage best-effort (membres/memberships partent en cascade).
async fn cleanup(dir: &CachedDirectory, users: &[Uuid], groups: &[Uuid]) {
    for g in groups {
        let _ = dir.delete_group(*g).await;
    }
    for u in users {
        let _ = dir.delete_user(*u).await;
    }
}

/// Valeurs d'un attribut, panique avec contexte si absent.
fn attr<'a>(e: &'a SearchEntry, name: &str) -> &'a Vec<String> {
    e.attrs
        .get(name)
        .unwrap_or_else(|| panic!("attribut {name} absent de {}", e.dn))
}

/// Recherche utilitaire : scope + filtre + attributs, renvoie les entrées
/// parsées (le code de résultat est vérifié par l'appelant si besoin).
async fn search(
    ldap: &mut Ldap,
    base: &str,
    scope: Scope,
    filter: &str,
    attrs: &[&str],
) -> (Vec<SearchEntry>, ldap3::LdapResult) {
    let sr = ldap
        .search(base, scope, filter, attrs.to_vec())
        .await
        .expect("recherche LDAP sans erreur I/O");
    (sr.0.into_iter().map(SearchEntry::construct).collect(), sr.1)
}

// ============================================================= BIND (D2)

#[tokio::test]
async fn bind_utilisateur_actif_reussi() {
    let dir = cached(pool().await).await;
    let name = unique("alice");
    let u = create_user(&dir, &name, Some("s3cret!")).await;
    let addr = start_server(dir.clone()).await;

    let mut ldap = ldap_conn(addr).await;
    let res = ldap.simple_bind(&user_dn(&name), "s3cret!").await.unwrap();
    assert_eq!(
        res.rc, 0,
        "bind d'un utilisateur actif avec le bon mot de passe"
    );

    cleanup(&dir, &[u.id], &[]).await;
}

#[tokio::test]
async fn bind_mauvais_mot_de_passe_refuse() {
    let dir = cached(pool().await).await;
    let name = unique("alice");
    let u = create_user(&dir, &name, Some("s3cret!")).await;
    let addr = start_server(dir.clone()).await;

    let mut ldap = ldap_conn(addr).await;
    let res = ldap.simple_bind(&user_dn(&name), "faux").await.unwrap();
    assert_eq!(res.rc, 49, "mauvais mot de passe => invalidCredentials");

    cleanup(&dir, &[u.id], &[]).await;
}

#[tokio::test]
async fn bind_mot_de_passe_vide_avec_dn_refuse() {
    let dir = cached(pool().await).await;
    let name = unique("alice");
    let u = create_user(&dir, &name, Some("s3cret!")).await;
    let addr = start_server(dir.clone()).await;

    let mut ldap = ldap_conn(addr).await;
    let res = ldap.simple_bind(&user_dn(&name), "").await.unwrap();
    assert_eq!(
        res.rc, 53,
        "DN avec mot de passe vide => unwillingToPerform (RFC 4513 §5.1.2)"
    );

    cleanup(&dir, &[u.id], &[]).await;
}

#[tokio::test]
async fn bind_compte_desactive_refuse() {
    let dir = cached(pool().await).await;
    let name = unique("alice");
    let u = create_user(&dir, &name, Some("s3cret!")).await;
    // PATCH active=false (désactivation, comme le ferait un IdP via SCIM).
    dir.patch_user(
        u.id,
        vec![PatchOp::Replace {
            path: Some(AttrPath {
                attr: "active".into(),
                sub_attr: None,
                value_filter: None,
            }),
            value: json!(false),
        }],
    )
    .await
    .expect("désactivation via le Core");

    let addr = start_server(dir.clone()).await;
    let mut ldap = ldap_conn(addr).await;
    let res = ldap.simple_bind(&user_dn(&name), "s3cret!").await.unwrap();
    assert_eq!(
        res.rc, 49,
        "compte inactif => invalidCredentials, même bon mot de passe"
    );

    cleanup(&dir, &[u.id], &[]).await;
}

#[tokio::test]
async fn bind_readonly_reussi_et_mauvais_mot_de_passe_refuse() {
    let dir = cached(pool().await).await;
    let addr = start_server(dir.clone()).await;

    let mut ldap = ldap_conn(addr).await;
    let ok = ldap.simple_bind(RO_DN, RO_PW).await.unwrap();
    assert_eq!(ok.rc, 0, "bind du compte de service readonly");

    let ko = ldap.simple_bind(RO_DN, "autre").await.unwrap();
    assert_eq!(
        ko.rc, 49,
        "mauvais mot de passe readonly => invalidCredentials"
    );
}

#[tokio::test]
async fn bind_dn_inconnu_refuse() {
    let dir = cached(pool().await).await;
    let addr = start_server(dir.clone()).await;

    let mut ldap = ldap_conn(addr).await;
    let res = ldap
        .simple_bind(&user_dn(&unique("personne")), "peu-importe")
        .await
        .unwrap();
    assert_eq!(
        res.rc, 49,
        "utilisateur inconnu => invalidCredentials, aucune info divulguée"
    );
}

#[tokio::test]
async fn bind_anonyme_refuse() {
    let dir = cached(pool().await).await;
    let addr = start_server(dir.clone()).await;

    let mut ldap = ldap_conn(addr).await;
    let res = ldap.simple_bind("", "").await.unwrap();
    assert_eq!(
        res.rc, 53,
        "bind anonyme (DN et mot de passe vides) => unwillingToPerform (D2)"
    );
}

#[tokio::test]
async fn recherche_avant_bind_refusee() {
    let dir = cached(pool().await).await;
    let name = unique("alice");
    let u = create_user(&dir, &name, Some("s3cret!")).await;
    let addr = start_server(dir.clone()).await;

    // Connexion fraîche, AUCUN bind : toute recherche doit être refusée.
    let mut ldap = ldap_conn(addr).await;
    let (_, res) = search(&mut ldap, PEOPLE, Scope::Subtree, "(objectClass=*)", &["*"]).await;
    assert_eq!(res.rc, 53, "recherche avant bind => unwillingToPerform");

    cleanup(&dir, &[u.id], &[]).await;
}

#[tokio::test]
async fn recherche_apres_bind_anonyme_refuse_refusee() {
    let dir = cached(pool().await).await;
    let addr = start_server(dir.clone()).await;

    // Bind anonyme refusé : la session reste non authentifiée.
    let mut ldap = ldap_conn(addr).await;
    let refused = ldap.simple_bind("", "").await.unwrap();
    assert_eq!(refused.rc, 53);
    let (_, res) = search(&mut ldap, BASE, Scope::Subtree, "(objectClass=*)", &["*"]).await;
    assert_eq!(
        res.rc, 53,
        "recherche après bind anonyme refusé => unwillingToPerform"
    );
}

// ============================================================ ROOT DSE

#[tokio::test]
async fn root_dse_en_scope_base() {
    let dir = cached(pool().await).await;
    let addr = start_server(dir.clone()).await;
    let mut ldap = bound(addr).await;

    let (entries, res) = search(
        &mut ldap,
        "",
        Scope::Base,
        "(objectClass=*)",
        &["namingContexts", "supportedLDAPVersion", "objectClass"],
    )
    .await;
    assert_eq!(res.rc, 0);
    assert_eq!(entries.len(), 1, "le root DSE ne renvoie qu'une entrée");
    let root = &entries[0];
    assert_eq!(root.dn, "", "le DN du root DSE est vide");
    assert_eq!(attr(root, "namingContexts"), &vec![BASE.to_string()]);
    assert_eq!(attr(root, "supportedLDAPVersion"), &vec!["3".to_string()]);
    assert!(attr(root, "objectClass").iter().any(|c| c == "top"));
}

// =============================================================== SCOPES

#[tokio::test]
async fn scope_one_sur_ou_people_renvoie_les_utilisateurs_pas_les_ou() {
    let dir = cached(pool().await).await;
    let name = unique("alice");
    let u = create_user(&dir, &name, Some("s3cret!")).await;
    let addr = start_server(dir.clone()).await;
    let mut ldap = bound(addr).await;

    let (entries, res) = search(
        &mut ldap,
        PEOPLE,
        Scope::OneLevel,
        "(objectClass=*)",
        &["*"],
    )
    .await;
    assert_eq!(res.rc, 0);
    let dns: Vec<&str> = entries.iter().map(|e| e.dn.as_str()).collect();
    assert!(
        dns.contains(&user_dn(&name).as_str()),
        "l'utilisateur est directement sous ou=people"
    );
    assert!(
        !dns.iter().any(|d| d.starts_with("ou=")),
        "aucune sous-OU en scope one"
    );
    assert!(
        !dns.contains(&BASE),
        "la base n'est pas un enfant de ou=people"
    );
    for e in &entries {
        assert!(
            e.dn.starts_with("uid="),
            "en scope one sur ou=people, seuls des utilisateurs : {}",
            e.dn
        );
    }

    cleanup(&dir, &[u.id], &[]).await;
}

#[tokio::test]
async fn scope_sub_sur_base_renvoie_tout() {
    let dir = cached(pool().await).await;
    let name = unique("alice");
    let display = unique("groupe");
    let u = create_user(&dir, &name, Some("s3cret!")).await;
    let g = dir
        .create_group(GroupInput {
            display_name: display.clone(),
            members: vec![MemberRef {
                value: u.id,
                display: None,
                ref_: None,
            }],
            ..Default::default()
        })
        .await
        .unwrap();
    let addr = start_server(dir.clone()).await;
    let mut ldap = bound(addr).await;

    let (entries, res) = search(&mut ldap, BASE, Scope::Subtree, "(objectClass=*)", &["*"]).await;
    assert_eq!(res.rc, 0);
    let dns: HashSet<&str> = entries.iter().map(|e| e.dn.as_str()).collect();
    assert!(dns.contains(BASE), "la base elle-même");
    assert!(dns.contains(PEOPLE), "l'OU people");
    assert!(dns.contains(GROUPS), "l'OU groups");
    assert!(dns.contains(user_dn(&name).as_str()), "l'utilisateur");
    assert!(dns.contains(group_dn(&display).as_str()), "le groupe");

    cleanup(&dir, &[u.id], &[g.id]).await;
}

#[tokio::test]
async fn scope_one_sur_base_renvoie_les_deux_ou() {
    let dir = cached(pool().await).await;
    let addr = start_server(dir.clone()).await;
    let mut ldap = bound(addr).await;

    let (entries, res) = search(&mut ldap, BASE, Scope::OneLevel, "(objectClass=*)", &["*"]).await;
    assert_eq!(res.rc, 0);
    let dns: HashSet<&str> = entries.iter().map(|e| e.dn.as_str()).collect();
    assert!(dns.contains(PEOPLE) && dns.contains(GROUPS), "les deux OU");
    assert!(
        dns.iter().all(|d| d.starts_with("ou=")),
        "rien d'autre que les OU en scope one sur la base"
    );
}

#[tokio::test]
async fn scope_base_sur_dn_utilisateur_renvoie_cette_entree() {
    let dir = cached(pool().await).await;
    let name = unique("alice");
    let u = create_user(&dir, &name, Some("s3cret!")).await;
    let addr = start_server(dir.clone()).await;
    let mut ldap = bound(addr).await;

    let (entries, res) = search(
        &mut ldap,
        &user_dn(&name),
        Scope::Base,
        "(objectClass=*)",
        &["*"],
    )
    .await;
    assert_eq!(res.rc, 0);
    assert_eq!(
        entries.len(),
        1,
        "scope base sur un DN utilisateur : exactement cette entrée"
    );
    assert_eq!(entries[0].dn, user_dn(&name));

    cleanup(&dir, &[u.id], &[]).await;
}

#[tokio::test]
async fn base_inconnue_renvoie_no_such_object() {
    let dir = cached(pool().await).await;
    let addr = start_server(dir.clone()).await;
    let mut ldap = bound(addr).await;

    let (_, res) = search(
        &mut ldap,
        "ou=nullepart,dc=example,dc=org",
        Scope::Subtree,
        "(objectClass=*)",
        &["*"],
    )
    .await;
    assert_eq!(
        res.rc, 32,
        "base inexistante => noSuchObject (RFC 4511 §4.5.1.2)"
    );
}

// =============================================================== FILTRES

#[tokio::test]
async fn filtre_egalite() {
    let dir = cached(pool().await).await;
    let name = unique("alice");
    let u = create_user(&dir, &name, Some("s3cret!")).await;
    let addr = start_server(dir.clone()).await;
    let mut ldap = bound(addr).await;

    let (entries, res) = search(
        &mut ldap,
        PEOPLE,
        Scope::Subtree,
        &format!("(uid={name})"),
        &["*"],
    )
    .await;
    assert_eq!(res.rc, 0);
    assert_eq!(entries.len(), 1, "égalité uid=<userName>");
    assert_eq!(entries[0].dn, user_dn(&name));

    cleanup(&dir, &[u.id], &[]).await;
}

#[tokio::test]
async fn filtre_presence() {
    let dir = cached(pool().await).await;
    let name = unique("alice");
    let u = create_user(&dir, &name, Some("s3cret!")).await;
    let addr = start_server(dir.clone()).await;
    let mut ldap = bound(addr).await;

    // Présence (objectClass=*) sur le DN de l'utilisateur : entrée présente.
    let (entries, res) = search(
        &mut ldap,
        &user_dn(&name),
        Scope::Base,
        "(objectClass=*)",
        &["*"],
    )
    .await;
    assert_eq!(res.rc, 0);
    assert_eq!(entries.len(), 1, "présence objectClass matche l'entrée");

    // Présence d'un attribut réellement absent : aucune entrée.
    let (entries, res) = search(&mut ldap, &user_dn(&name), Scope::Base, "(mail=*)", &["*"]).await;
    assert_eq!(res.rc, 0);
    assert!(
        entries.is_empty(),
        "un utilisateur sans email n'a pas l'attribut mail"
    );

    cleanup(&dir, &[u.id], &[]).await;
}

#[tokio::test]
async fn filtre_sous_chaine() {
    let dir = cached(pool().await).await;
    let tag = unique("xyz");
    let u = dir
        .create_user(UserInput {
            user_name: unique("alice"),
            name: Some(Name {
                formatted: Some(format!("Alice {tag}")),
                family_name: Some("Test".into()),
                given_name: Some("Alice".into()),
            }),
            ..Default::default()
        })
        .await
        .unwrap();
    let addr = start_server(dir.clone()).await;
    let mut ldap = bound(addr).await;

    let (entries, res) = search(
        &mut ldap,
        PEOPLE,
        Scope::Subtree,
        &format!("(cn=Alice {tag}*)"),
        &["*"],
    )
    .await;
    assert_eq!(res.rc, 0);
    assert_eq!(entries.len(), 1, "sous-chaîne cn=Ali* matche par préfixe");
    assert_eq!(entries[0].dn, user_dn(&u.user_name));

    // Le même préfixe sans le marqueur final ne matche pas (cn exact ≠).
    let (entries, res) = search(
        &mut ldap,
        PEOPLE,
        Scope::Subtree,
        "(cn=Alice Personne*)",
        &["*"],
    )
    .await;
    assert_eq!(res.rc, 0);
    assert!(entries.is_empty());

    cleanup(&dir, &[u.id], &[]).await;
}

// ------------------------------------------- pushdown sous-chaîne (M7)

/// `(uid=<prefix>*)` pousse vers le Core (`userName sw`, SQL indexé) :
/// sémantique IDENTIQUE au parcours complet — le résultat est re-filtré
/// par la vue. `abcX` est trouvé, `xabc` ne l'est pas : le pushdown
/// respecte le préfixe (pas une sous-chaîne quelconque).
#[tokio::test]
async fn sous_chaine_uid_pushdown_prefixe_exact() {
    let dir = cached(pool().await).await;
    let tag = unique("pfx");
    let a = create_user(&dir, &format!("{tag}X"), None).await;
    let b = create_user(&dir, &format!("x{tag}"), None).await;
    let addr = start_server(dir.clone()).await;
    let mut ldap = bound(addr).await;

    // Préfixe : trouvé (chemin SQL indexé users_user_name_ci).
    let (entries, res) = search(
        &mut ldap,
        PEOPLE,
        Scope::Subtree,
        &format!("(uid={tag}*)"),
        &["uid"],
    )
    .await;
    assert_eq!(res.rc, 0);
    assert_eq!(entries.len(), 1, "(uid=abc*) trouve abcX, pas xabc");
    assert_eq!(entries[0].dn, user_dn(&format!("{tag}X")));

    // Sans la casse (caseIgnore) : même résultat via le même chemin.
    let up = tag.to_uppercase();
    let (entries, res) = search(
        &mut ldap,
        PEOPLE,
        Scope::Subtree,
        &format!("(uid={up}*)"),
        &["uid"],
    )
    .await;
    assert_eq!(res.rc, 0);
    assert_eq!(entries.len(), 1, "(uid=ABC*) trouve abcX : caseIgnore");
    assert_eq!(entries[0].dn, user_dn(&format!("{tag}X")));

    // Préfixe qui ne matche rien : succès, zéro entrée.
    let (entries, res) = search(
        &mut ldap,
        PEOPLE,
        Scope::Subtree,
        &format!("(uid={tag}zzz*)"),
        &["uid"],
    )
    .await;
    assert_eq!(res.rc, 0);
    assert!(entries.is_empty());

    cleanup(&dir, &[a.id, b.id], &[]).await;
}

/// `(uid=*)` (présence, PAS de fragment initial) ne pousse rien et
/// renvoie tous les utilisateurs par parcours complet.
#[tokio::test]
async fn sous_chaine_uid_etoile_sans_fragment_pas_de_pushdown() {
    let dir = cached(pool().await).await;
    let tag = unique("all");
    let a = create_user(&dir, &format!("{tag}A"), None).await;
    let b = create_user(&dir, &format!("{tag}B"), None).await;
    let addr = start_server(dir.clone()).await;
    let mut ldap = bound(addr).await;

    let (entries, res) = search(&mut ldap, PEOPLE, Scope::Subtree, "(uid=*)", &["uid"]).await;
    assert_eq!(res.rc, 0);
    let dns: HashSet<&str> = entries.iter().map(|e| e.dn.as_str()).collect();
    assert!(dns.contains(&user_dn(&format!("{tag}A")).as_str()));
    assert!(dns.contains(&user_dn(&format!("{tag}B")).as_str()));

    cleanup(&dir, &[a.id, b.id], &[]).await;
}

/// `(cn=abc*)` ne pousse PAS : `cn` n'est pas indexé côté SCIM
/// (displayName n'a ni index préfixe ni contrainte d'unicité). La vue
/// fait un parcours complet — sémantique caseIgnore inchangée.
#[tokio::test]
async fn sous_chaine_cn_pas_de_pushdown() {
    let dir = cached(pool().await).await;
    let tag = unique("cn");
    let a = dir
        .create_user(UserInput {
            user_name: unique("carol"),
            display_name: Some(format!("{tag} Personne")),
            ..Default::default()
        })
        .await
        .unwrap();
    let addr = start_server(dir.clone()).await;
    let mut ldap = bound(addr).await;

    let (entries, res) = search(
        &mut ldap,
        PEOPLE,
        Scope::Subtree,
        &format!("(cn={tag}*)"),
        &["cn"],
    )
    .await;
    assert_eq!(res.rc, 0);
    assert_eq!(entries.len(), 1, "cn=<prefix>* par parcours complet");
    assert_eq!(entries[0].dn, user_dn(&a.user_name));

    // Sans la casse : caseIgnore conservé.
    let up = tag.to_uppercase();
    let (entries, res) = search(
        &mut ldap,
        PEOPLE,
        Scope::Subtree,
        &format!("(cn={up}*)"),
        &["cn"],
    )
    .await;
    assert_eq!(res.rc, 0);
    assert_eq!(entries.len(), 1, "cn sans la casse via le parcours complet");

    cleanup(&dir, &[a.id], &[]).await;
}

#[tokio::test]
async fn filtres_and_or_not() {
    let dir = cached(pool().await).await;
    let a = unique("alice");
    let b = unique("bob");
    let ua = create_user(&dir, &a, Some("s3cret!")).await;
    let ub = create_user(&dir, &b, Some("s3cret!")).await;
    let addr = start_server(dir.clone()).await;
    let mut ldap = bound(addr).await;

    // AND
    let (entries, res) = search(
        &mut ldap,
        PEOPLE,
        Scope::Subtree,
        &format!("(&(uid={a})(objectClass=inetOrgPerson))"),
        &["*"],
    )
    .await;
    assert_eq!(res.rc, 0);
    assert_eq!(entries.len(), 1, "AND : uid ET objectClass");
    assert_eq!(entries[0].dn, user_dn(&a));

    // OR
    let (entries, res) = search(
        &mut ldap,
        PEOPLE,
        Scope::Subtree,
        &format!("(|(uid={a})(uid={b}))"),
        &["*"],
    )
    .await;
    assert_eq!(res.rc, 0);
    assert_eq!(entries.len(), 2, "OR : les deux utilisateurs");
    let dns: HashSet<&str> = entries.iter().map(|e| e.dn.as_str()).collect();
    assert!(dns.contains(&user_dn(&a).as_str()) && dns.contains(&user_dn(&b).as_str()));

    // NOT : négation vraie sur le DN de bob avec un mauvais uid.
    let (entries, res) = search(
        &mut ldap,
        &user_dn(&b),
        Scope::Base,
        &format!("(!(uid={a}))"),
        &["*"],
    )
    .await;
    assert_eq!(res.rc, 0);
    assert_eq!(entries.len(), 1, "négation vraie");

    // NOT : négation fausse (le uid matche).
    let (entries, res) = search(
        &mut ldap,
        &user_dn(&b),
        Scope::Base,
        &format!("(!(uid={b}))"),
        &["*"],
    )
    .await;
    assert_eq!(res.rc, 0);
    assert!(entries.is_empty(), "négation fausse");

    cleanup(&dir, &[ua.id, ub.id], &[]).await;
}

/// Les clients filtrent souvent sur une superclasse (`person` pour
/// Keycloak, `top` partout) : chaque entrée porte toute sa chaîne SUP
/// (RFC 4512 §2.4.1), pas seulement ses classes les plus dérivées.
#[tokio::test]
async fn les_superclasses_d_objectclass_sont_servies() {
    let dir = cached(pool().await).await;
    let name = unique("alice");
    let display = unique("groupe");
    let u = create_user(&dir, &name, Some("s3cret!")).await;
    let g = dir
        .create_group(GroupInput {
            display_name: display.clone(),
            ..Default::default()
        })
        .await
        .expect("création groupe via le Core");
    let addr = start_server(dir.clone()).await;
    let mut ldap = bound(addr).await;

    for class in ["person", "organizationalPerson", "top"] {
        let (entries, res) = search(
            &mut ldap,
            BASE,
            Scope::Subtree,
            &format!("(&(objectClass={class})(uid={name}))"),
            &["objectClass"],
        )
        .await;
        assert_eq!(res.rc, 0);
        assert_eq!(entries.len(), 1, "utilisateur trouvé par {class}");
        assert!(
            attr(&entries[0], "objectClass").iter().any(|c| c == class),
            "{class} servie dans objectClass"
        );
    }

    let (entries, res) = search(
        &mut ldap,
        BASE,
        Scope::Subtree,
        &format!("(&(objectClass=top)(cn={display}))"),
        &["objectClass"],
    )
    .await;
    assert_eq!(res.rc, 0);
    assert_eq!(entries.len(), 1, "groupe trouvé par top");

    cleanup(&dir, &[u.id], &[g.id]).await;
}

// ==================================================== SÉLECTION D'ATTRIBUTS

#[tokio::test]
async fn selection_etoile_renvoie_les_attributs_utilisateur_pas_les_operationnels() {
    let dir = cached(pool().await).await;
    let name = unique("alice");
    let u = dir
        .create_user(UserInput {
            user_name: name.clone(),
            emails: vec![Email {
                value: format!("{name}@example.org"),
                email_type: Some("work".into()),
                primary: Some(true),
            }],
            ..Default::default()
        })
        .await
        .unwrap();
    let addr = start_server(dir.clone()).await;
    let mut ldap = bound(addr).await;

    let (entries, res) = search(
        &mut ldap,
        &user_dn(&name),
        Scope::Base,
        "(objectClass=*)",
        &["*"],
    )
    .await;
    assert_eq!(res.rc, 0);
    let e = &entries[0];
    assert!(
        e.attrs.contains_key("uid"),
        "uid est un attribut utilisateur"
    );
    assert!(e.attrs.contains_key("objectClass"));
    assert!(e.attrs.contains_key("mail"));
    assert!(
        e.attrs.contains_key("uidNumber"),
        "uidNumber : attribut utilisateur (posixAccount)"
    );
    assert!(
        !e.attrs.contains_key("entryUUID"),
        "entryUUID est opérationnel : pas avec * seul"
    );
    assert!(
        !e.attrs.contains_key("pwdAccountLockedTime"),
        "pwdAccountLockedTime est opérationnel"
    );

    cleanup(&dir, &[u.id], &[]).await;
}

#[tokio::test]
async fn selection_plus_renvoie_les_operationnels_pas_les_utilisateur() {
    let dir = cached(pool().await).await;
    let name = unique("alice");
    let u = create_user(&dir, &name, Some("s3cret!")).await;
    let addr = start_server(dir.clone()).await;
    let mut ldap = bound(addr).await;

    let (entries, res) = search(
        &mut ldap,
        &user_dn(&name),
        Scope::Base,
        "(objectClass=*)",
        &["+"],
    )
    .await;
    assert_eq!(res.rc, 0);
    let e = &entries[0];
    assert_eq!(
        attr(e, "entryUUID"),
        &vec![u.id.to_string()],
        "entryUUID = id SCIM (identité stable, D4)"
    );
    assert!(
        !e.attrs.contains_key("uid"),
        "+ ne renvoie pas les attributs utilisateur"
    );
    assert!(!e.attrs.contains_key("objectClass"));

    cleanup(&dir, &[u.id], &[]).await;
}

#[tokio::test]
async fn selection_explicite_renvoie_exactement_ces_attributs() {
    let dir = cached(pool().await).await;
    let name = unique("alice");
    let u = dir
        .create_user(UserInput {
            user_name: name.clone(),
            emails: vec![Email {
                value: format!("{name}@example.org"),
                email_type: None,
                primary: None,
            }],
            ..Default::default()
        })
        .await
        .unwrap();
    let addr = start_server(dir.clone()).await;
    let mut ldap = bound(addr).await;

    let (entries, res) = search(
        &mut ldap,
        &user_dn(&name),
        Scope::Base,
        "(objectClass=*)",
        &["cn", "mail"],
    )
    .await;
    assert_eq!(res.rc, 0);
    let e = &entries[0];
    assert_eq!(e.attrs.len(), 2, "uniquement les attributs demandés");
    assert_eq!(attr(e, "mail"), &vec![format!("{name}@example.org")]);
    assert!(!e.attrs.contains_key("uid"));
    assert!(!e.attrs.contains_key("entryUUID"));

    cleanup(&dir, &[u.id], &[]).await;
}

#[tokio::test]
async fn selection_1_1_renvoie_l_entree_sans_attribut() {
    let dir = cached(pool().await).await;
    let name = unique("alice");
    let u = create_user(&dir, &name, Some("s3cret!")).await;
    let addr = start_server(dir.clone()).await;
    let mut ldap = bound(addr).await;

    let (entries, res) = search(
        &mut ldap,
        &user_dn(&name),
        Scope::Base,
        "(objectClass=*)",
        &["1.1"],
    )
    .await;
    assert_eq!(res.rc, 0);
    assert_eq!(entries.len(), 1);
    assert!(
        entries[0].attrs.is_empty(),
        "1.1 : entrée avec DN mais aucun attribut"
    );

    cleanup(&dir, &[u.id], &[]).await;
}

// =============================================== ENTRÉE UTILISATEUR COMPLÈTE

#[tokio::test]
async fn entree_utilisateur_complete() {
    let dir = cached(pool().await).await;
    let bob_name = unique("bob");
    let bob = create_user(&dir, &bob_name, Some("s3cret!")).await;
    let alice_name = unique("alice");
    let alice = dir
        .create_user(UserInput {
            user_name: alice_name.clone(),
            name: Some(Name {
                formatted: Some("Alice Test".into()),
                family_name: Some("Test".into()),
                given_name: Some("Alice".into()),
            }),
            emails: vec![
                Email {
                    value: format!("{alice_name}@work.example.org"),
                    email_type: Some("work".into()),
                    primary: Some(true),
                },
                Email {
                    value: format!("{alice_name}@home.example.org"),
                    email_type: Some("home".into()),
                    primary: None,
                },
            ],
            enterprise: Some(EnterpriseUser {
                employee_number: Some("E0009".into()),
                department: Some("Engineering".into()),
                manager: Some(ManagerRef {
                    value: bob.id,
                    display: None,
                }),
            }),
            ..Default::default()
        })
        .await
        .unwrap();
    let display = unique("equipe");
    let g = dir
        .create_group(GroupInput {
            display_name: display.clone(),
            members: vec![MemberRef {
                value: alice.id,
                display: None,
                ref_: None,
            }],
            ..Default::default()
        })
        .await
        .unwrap();
    let addr = start_server(dir.clone()).await;
    let mut ldap = bound(addr).await;

    // "*" + "+" : tous les attributs.
    let (entries, res) = search(
        &mut ldap,
        &user_dn(&alice_name),
        Scope::Base,
        "(objectClass=*)",
        &["*", "+"],
    )
    .await;
    assert_eq!(res.rc, 0);
    let e = &entries[0];
    assert_eq!(
        attr(e, "objectClass"),
        &[
            "top",
            "person",
            "organizationalPerson",
            "inetOrgPerson",
            "posixAccount"
        ]
        .map(String::from)
        .to_vec()
    );
    assert_eq!(attr(e, "uid"), &vec![alice_name.clone()]);
    assert_eq!(
        attr(e, "cn"),
        &vec!["Alice Test".to_string()],
        "cn = name.formatted"
    );
    assert_eq!(
        attr(e, "sn"),
        &vec!["Test".to_string()],
        "sn = name.familyName"
    );
    assert_eq!(attr(e, "givenName"), &vec!["Alice".to_string()]);
    let mut mails = attr(e, "mail").clone();
    mails.sort();
    assert_eq!(
        mails,
        vec![
            format!("{alice_name}@home.example.org"),
            format!("{alice_name}@work.example.org")
        ],
        "mail = toutes les valeurs d'emails[]"
    );
    assert_eq!(attr(e, "employeeNumber"), &vec!["E0009".to_string()]);
    assert_eq!(
        attr(e, "departmentNumber"),
        &vec!["Engineering".to_string()]
    );
    assert_eq!(
        attr(e, "manager"),
        &vec![user_dn(&bob_name)],
        "manager = DN de l'utilisateur référencé"
    );
    assert_eq!(
        attr(e, "memberOf"),
        &vec![group_dn(&display)],
        "memberOf = DN du groupe"
    );
    assert_eq!(attr(e, "entryUUID"), &vec![alice.id.to_string()]);

    // Attributs POSIX : uidNumber/gidNumber/homeDirectory attribués par le Core.
    let uid_number: i64 = attr(e, "uidNumber")[0].parse().unwrap();
    let gid_number: i64 = attr(e, "gidNumber")[0].parse().unwrap();
    assert!(uid_number >= 10000, "uidNumber attribué par le Core");
    assert!(gid_number >= 10000);
    assert_eq!(
        attr(e, "homeDirectory"),
        &vec![format!("/home/{alice_name}")]
    );

    // AUCUN secret ne sort jamais.
    assert!(
        !e.attrs.contains_key("userPassword"),
        "jamais de mot de passe, ni hash"
    );
    assert!(
        !e.attrs.values().any(|vals| vals
            .iter()
            .any(|v| v.contains("argon2") || v.contains("$argon2id$"))),
        "aucune valeur ne contient un hash"
    );

    cleanup(&dir, &[alice.id, bob.id], &[g.id]).await;
}

// ================================================== COMPTE inactif (vue LDAP)

#[tokio::test]
async fn utilisateur_inactif_pwd_account_locked_time_avec_plus() {
    let dir = cached(pool().await).await;
    let name = unique("carol");
    let u = create_user(&dir, &name, Some("s3cret!")).await;
    dir.patch_user(
        u.id,
        vec![PatchOp::Replace {
            path: Some(AttrPath {
                attr: "active".into(),
                sub_attr: None,
                value_filter: None,
            }),
            value: json!(false),
        }],
    )
    .await
    .unwrap();
    let addr = start_server(dir.clone()).await;
    let mut ldap = bound(addr).await;

    // "+" : pwdAccountLockedTime visible (attribut opérationnel).
    let (entries, res) = search(
        &mut ldap,
        &user_dn(&name),
        Scope::Base,
        "(objectClass=*)",
        &["+"],
    )
    .await;
    assert_eq!(res.rc, 0);
    assert_eq!(
        attr(&entries[0], "pwdAccountLockedTime"),
        &vec!["000001010000Z".to_string()],
        "active=false => pwdAccountLockedTime = 000001010000Z"
    );

    // "*" : pas de pwdAccountLockedTime (opérationnel).
    let (entries, res) = search(
        &mut ldap,
        &user_dn(&name),
        Scope::Base,
        "(objectClass=*)",
        &["*"],
    )
    .await;
    assert_eq!(res.rc, 0);
    assert!(
        !entries[0].attrs.contains_key("pwdAccountLockedTime"),
        "pas de pwdAccountLockedTime avec * seul"
    );

    cleanup(&dir, &[u.id], &[]).await;
}

// ============================================================== GROUPES

#[tokio::test]
async fn groupe_avec_membres_member_est_les_dn() {
    let dir = cached(pool().await).await;
    let a = unique("alice");
    let b = unique("bob");
    let ua = create_user(&dir, &a, Some("s3cret!")).await;
    let ub = create_user(&dir, &b, Some("s3cret!")).await;
    let display = unique("equipe");
    let g = dir
        .create_group(GroupInput {
            display_name: display.clone(),
            members: vec![
                MemberRef {
                    value: ua.id,
                    display: None,
                    ref_: None,
                },
                MemberRef {
                    value: ub.id,
                    display: None,
                    ref_: None,
                },
            ],
            ..Default::default()
        })
        .await
        .unwrap();
    let addr = start_server(dir.clone()).await;
    let mut ldap = bound(addr).await;

    let (entries, res) = search(
        &mut ldap,
        &group_dn(&display),
        Scope::Base,
        "(objectClass=*)",
        &["*", "+"],
    )
    .await;
    assert_eq!(res.rc, 0);
    let e = &entries[0];
    let mut classes = attr(e, "objectClass").clone();
    classes.sort();
    assert_eq!(
        classes,
        ["groupOfNames", "posixGroup", "top"]
            .map(String::from)
            .to_vec(),
        "classes de groupe (D3, rfc2307bis)"
    );
    assert_eq!(attr(e, "cn"), &vec![display.clone()]);
    assert_eq!(attr(e, "entryUUID"), &vec![g.id.to_string()]);
    let mut members = attr(e, "member").clone();
    members.sort();
    let mut expected = vec![user_dn(&a), user_dn(&b)];
    expected.sort();
    assert_eq!(members, expected, "member = DN complets des membres");
    assert!(
        e.attrs.contains_key("gidNumber"),
        "gidNumber attribué par le Core"
    );

    cleanup(&dir, &[ua.id, ub.id], &[g.id]).await;
}

#[tokio::test]
async fn groupe_vide_omet_member() {
    let dir = cached(pool().await).await;
    let display = unique("vide");
    let g = dir
        .create_group(GroupInput {
            display_name: display.clone(),
            ..Default::default()
        })
        .await
        .unwrap();
    let addr = start_server(dir.clone()).await;
    let mut ldap = bound(addr).await;

    let (entries, res) = search(
        &mut ldap,
        &group_dn(&display),
        Scope::Base,
        "(objectClass=*)",
        &["*"],
    )
    .await;
    assert_eq!(res.rc, 0);
    let e = &entries[0];
    assert!(
        !e.attrs.contains_key("member"),
        "un groupe vide OMET member (D3) : groupOfNames exigerait member sinon"
    );
    assert_eq!(attr(e, "cn"), &vec![display.clone()]);

    cleanup(&dir, &[], &[g.id]).await;
}

#[tokio::test]
async fn entrees_ou_ont_objectclass_organizational_unit() {
    let dir = cached(pool().await).await;
    let addr = start_server(dir.clone()).await;
    let mut ldap = bound(addr).await;

    for (dn, ou) in [(PEOPLE, "people"), (GROUPS, "groups")] {
        let (entries, res) = search(&mut ldap, dn, Scope::Base, "(objectClass=*)", &["*"]).await;
        assert_eq!(res.rc, 0);
        let e = &entries[0];
        let mut classes = attr(e, "objectClass").clone();
        classes.sort();
        assert_eq!(
            classes,
            vec!["organizationalUnit".to_string(), "top".to_string()]
        );
        assert_eq!(attr(e, "ou"), &vec![ou.to_string()]);
    }
}

// ============================================================== ÉCRITURES

#[tokio::test]
async fn toutes_les_ecritures_refusees_unwilling_to_perform() {
    let dir = cached(pool().await).await;
    let name = unique("alice");
    let u = create_user(&dir, &name, Some("s3cret!")).await;
    let addr = start_server(dir.clone()).await;
    let mut ldap = bound(addr).await;

    // ADD
    let res = ldap
        .add(
            &format!("cn=nouveau,{PEOPLE}"),
            vec![(
                "objectClass",
                vec!["top"].into_iter().collect::<HashSet<_>>(),
            )],
        )
        .await
        .unwrap();
    assert_eq!(res.rc, 53, "add => unwillingToPerform (lecture seule)");

    // MODIFY
    let res = ldap
        .modify(
            &user_dn(&name),
            vec![ldap3::Mod::Replace(
                "description",
                vec!["x"].into_iter().collect::<HashSet<_>>(),
            )],
        )
        .await
        .unwrap();
    assert_eq!(res.rc, 53, "modify => unwillingToPerform");

    // DELETE
    let res = ldap.delete(&user_dn(&name)).await.unwrap();
    assert_eq!(res.rc, 53, "delete => unwillingToPerform");

    // MODRDN
    let res = ldap
        .modifydn(&user_dn(&name), &format!("uid={name}2"), true, None)
        .await
        .unwrap();
    assert_eq!(res.rc, 53, "modrdn => unwillingToPerform");

    // L'utilisateur est intact.
    let (entries, res) = search(
        &mut ldap,
        &user_dn(&name),
        Scope::Base,
        "(objectClass=*)",
        &["*"],
    )
    .await;
    assert_eq!(res.rc, 0);
    assert_eq!(entries.len(), 1, "rien n'a été modifié");

    cleanup(&dir, &[u.id], &[]).await;
}

#[tokio::test]
async fn compare_est_supporte() {
    let dir = cached(pool().await).await;
    let name = unique("alice");
    let u = create_user(&dir, &name, Some("s3cret!")).await;
    let addr = start_server(dir.clone()).await;
    let mut ldap = bound(addr).await;

    let cmp = ldap.compare(&user_dn(&name), "uid", &name).await.unwrap();
    assert_eq!(cmp.0.rc, 6, "compare true");
    let cmp = ldap
        .compare(&user_dn(&name), "uid", "autre-chose")
        .await
        .unwrap();
    assert_eq!(cmp.0.rc, 5, "compare false");

    cleanup(&dir, &[u.id], &[]).await;
}

// =============================================================== LIMITES

#[tokio::test]
async fn limite_de_resultats_max_results_tronque_avec_size_limit_exceeded() {
    let dir = cached(pool().await).await;
    let prefix = format!("lim-{}", Uuid::new_v4().simple());
    let mut ids = Vec::new();
    for i in 0..3 {
        let u = create_user(&dir, &format!("{prefix}-{i}"), Some("s3cret!")).await;
        ids.push(u.id);
    }
    // max_results = 2 dans la config du serveur.
    let cfg = LdapConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        readonly_password: RO_PW.into(),
        max_results: 2,
        ..Default::default()
    };
    let addr = start_server_with(dir.clone(), cfg).await;
    let mut ldap = bound(addr).await;

    let (entries, res) = search(
        &mut ldap,
        PEOPLE,
        Scope::Subtree,
        &format!("(uid={prefix}-*)"),
        &["*"],
    )
    .await;
    assert_eq!(entries.len(), 2, "résultats tronqués à max_results");
    assert_eq!(
        res.rc, 4,
        "sizeLimitExceeded, avec les entrées déjà collectées"
    );

    cleanup(&dir, &ids, &[]).await;
}

#[tokio::test]
async fn limite_de_resultats_sizelimit_client_tronque_avec_size_limit_exceeded() {
    let dir = cached(pool().await).await;
    let prefix = format!("lim2-{}", Uuid::new_v4().simple());
    let mut ids = Vec::new();
    for i in 0..3 {
        let u = create_user(&dir, &format!("{prefix}-{i}"), Some("s3cret!")).await;
        ids.push(u.id);
    }
    let addr = start_server(dir.clone()).await; // max_results = 100 par défaut
    let mut ldap = bound(addr).await;

    let sr = ldap
        .with_search_options(ldap3::SearchOptions::new().sizelimit(2))
        .search(
            PEOPLE,
            Scope::Subtree,
            &format!("(uid={prefix}-*)"),
            vec!["*"],
        )
        .await
        .unwrap();
    let entries: Vec<SearchEntry> = sr.0.into_iter().map(SearchEntry::construct).collect();
    assert_eq!(
        entries.len(),
        2,
        "le sizeLimit client (2 < max_results) prime"
    );
    assert_eq!(sr.1.rc, 4, "sizeLimitExceeded");

    cleanup(&dir, &ids, &[]).await;
}

#[tokio::test]
async fn filtre_trop_profond_refuse() {
    let dir = cached(pool().await).await;
    let addr = start_server(dir.clone()).await; // max_filter_depth = 10
    let mut ldap = bound(addr).await;

    // 12 niveaux d'imbrication : au-delà de max_filter_depth.
    let mut f = "(uid=xyz)".to_string();
    for _ in 0..12 {
        f = format!("(&{f})").to_string();
    }
    let (_, res) = search(&mut ldap, PEOPLE, Scope::Subtree, &f, &["*"]).await;
    assert_eq!(res.rc, 53, "filtre trop profond => unwillingToPerform");

    // 3 niveaux : accepté.
    let mut f = "(uid=xyz)".to_string();
    for _ in 0..3 {
        f = format!("(|{f})").to_string();
    }
    let (_, res) = search(&mut ldap, PEOPLE, Scope::Subtree, &f, &["*"]).await;
    assert_eq!(res.rc, 0, "filtre de profondeur raisonnelle : OK");
}

#[tokio::test]
async fn filtre_mal_forme_protocol_error_et_fermeture() {
    let dir = cached(pool().await).await;
    let addr = start_server(dir.clone()).await;

    // SearchRequest BER valide mais avec un filtre au tag contextuel 12
    // (non défini par RFC 4511 §4.5.1.7) : ldap3_proto refuse le message,
    // le serveur répond un avis de déconnexion protocolError puis ferme.
    //   LDAPMessage ::= SEQUENCE { messageID 1, searchRequest }
    //   searchRequest : base "", scope base, filter [12] (invalide).
    let ber: &[u8] = &[
        0x30, 0x1A, // SEQUENCE (message)
        0x02, 0x01, 0x01, // messageID = 1
        0x63, 0x15, // searchRequest [APPLICATION 3]
        0x04, 0x00, // baseObject = ""
        0x0A, 0x01, 0x00, // scope = baseObject
        0x0A, 0x01, 0x00, // derefAliases = neverDerefAliases
        0x02, 0x01, 0x00, // sizeLimit = 0
        0x02, 0x01, 0x00, // timeLimit = 0
        0x01, 0x01, 0x00, // typesOnly = false
        0x8C, 0x00, // filter : tag contextuel 12 — INCONNU => protocolError
        0x30, 0x00, // attributes = {}
    ];

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut sock = tokio::net::TcpStream::connect(addr).await.unwrap();
    sock.write_all(ber).await.unwrap();
    sock.flush().await.unwrap();

    let mut buf = vec![0u8; 256];
    let read = tokio::time::timeout(std::time::Duration::from_secs(5), sock.read(&mut buf)).await;
    let n = read
        .expect("timeout : le serveur n'a pas répondu")
        .expect("lecture");
    assert!(
        n > 0,
        "un avis de déconnexion protocolError est envoyé avant la fermeture"
    );
    // Puis EOF : la session est fermée.
    let n2 = tokio::time::timeout(std::time::Duration::from_secs(5), sock.read(&mut buf))
        .await
        .expect("timeout : EOF attendu dans les 5 s")
        .expect("lecture");
    assert_eq!(n2, 0, "connexion fermée après l'avis de déconnexion");
}
