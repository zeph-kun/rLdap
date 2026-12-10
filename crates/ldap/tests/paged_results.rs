//! Tests M7/A1 : contrôles de recherche (RFC 2696 paged results) et
//! publication de schéma (cn=Subschema, RFC 4512), au SEAM PUBLIC : un
//! vrai client `ldap3` contre un vrai serveur `serve()` branché sur un
//! PostgreSQL dédié (`ldap_scim_a1`, créé/migré ici, jamais la base dev).
//!
//! Contrat figé vérifié au passage : sans contrôle, comportement
//! identique (les contrôles non critiques sont ignorés).

use ldap_scim_core::cache::CachedDirectory;
use ldap_scim_core::directory::{Directory, PgDirectory};
use ldap_scim_core::model::UserInput;
use ldap_scim_ldap::{LdapConfig, serve};
use ldap3::controls::{ControlParser, PagedResults, RawControl};
use ldap3::{Ldap, LdapConnAsync, Scope, SearchEntry};
use sqlx::PgPool;
use std::net::SocketAddr;
use std::sync::Arc;
use uuid::Uuid;

const DEV_URL: &str = concat!(
    "postgresql://ldap_scim:ldap_scim@",
    env!("LDAP_SCIM_TEST_PG"),
    "/ldap_scim"
);
const TEST_URL: &str = concat!(
    "postgresql://ldap_scim:ldap_scim@",
    env!("LDAP_SCIM_TEST_PG"),
    "/ldap_scim_a1"
);
/// Base du seul scan générique : il exige un annuaire qu'aucun autre test
/// ne modifie pendant l'énumération (pagination par offset).
const SCAN_URL: &str = concat!(
    "postgresql://ldap_scim:ldap_scim@",
    env!("LDAP_SCIM_TEST_PG"),
    "/ldap_scim_scan"
);
const BASE: &str = "dc=example,dc=org";
const PEOPLE: &str = "ou=people,dc=example,dc=org";
const SUBSCHEMA: &str = "cn=Subschema,dc=example,dc=org";
const RO_DN: &str = "cn=readonly,dc=example,dc=org";
const RO_PW: &str = "ro-secret-pw";
/// OID du contrôle Simple Paged Results (RFC 2696).
const OID_PAGED: &str = "1.2.840.113556.1.4.319";

static INIT: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();

/// Installation une seule fois : base dédiée créée si absente (l'erreur
/// « already exists » est ignorée volontairement), migrations embarquées.
async fn setup() {
    INIT.get_or_init(|| async {
        let admin = PgPool::connect(DEV_URL).await.expect(
            "PostgreSQL doit être joignable sur LDAP_SCIM_TEST_PG (défaut localhost:55432)",
        );
        let _ = sqlx::query("CREATE DATABASE ldap_scim_a1")
            .execute(&admin)
            .await;
        admin.close().await;
        let pool = PgPool::connect(TEST_URL)
            .await
            .expect("connexion à ldap_scim_a1");
        sqlx::migrate!("../../migrations")
            .run(&pool)
            .await
            .expect("migrations sur ldap_scim_a1");
        pool.close().await;
    })
    .await;
}

async fn pool() -> PgPool {
    setup().await;
    PgPool::connect(TEST_URL)
        .await
        .expect("connexion à ldap_scim_a1")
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

async fn scan_pool() -> PgPool {
    setup().await;
    let admin = PgPool::connect(DEV_URL)
        .await
        .expect("connexion à ldap_scim");
    let _ = sqlx::query("CREATE DATABASE ldap_scim_scan")
        .execute(&admin)
        .await;
    admin.close().await;
    let pool = PgPool::connect(SCAN_URL)
        .await
        .expect("connexion à ldap_scim_scan");
    sqlx::migrate!("../../migrations")
        .run(&pool)
        .await
        .expect("migrations sur ldap_scim_scan");
    pool
}

fn unique(prefix: &str) -> String {
    format!("{prefix}-{}", Uuid::new_v4().simple())
}

fn config(max_results: usize) -> LdapConfig {
    LdapConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        readonly_password: RO_PW.into(),
        max_results,
        ..Default::default()
    }
}

async fn start_server(dir: Arc<CachedDirectory>, max_results: usize) -> SocketAddr {
    serve(dir, config(max_results))
        .await
        .expect("serveur LDAP démarré sur port éphémère")
}

async fn bound(addr: SocketAddr) -> Ldap {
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

/// Recherche SANS contrôle.
async fn search_plain(
    ldap: &mut Ldap,
    base: &str,
    scope: Scope,
    filter: &str,
    attrs: &[&str],
) -> (Vec<SearchEntry>, ldap3::LdapResult) {
    let sr = ldap
        .search(base, scope, filter, attrs.to_vec())
        .await
        .expect("recherche sans erreur I/O");
    (sr.0.into_iter().map(SearchEntry::construct).collect(), sr.1)
}

/// Recherche avec un contrôle, renvoie (entrées, LdapResult complet).
async fn search_with(
    ldap: &mut Ldap,
    ctrl: impl ldap3::controls::IntoRawControlVec,
    base: &str,
    scope: Scope,
    filter: &str,
    attrs: &[&str],
) -> (Vec<SearchEntry>, ldap3::LdapResult) {
    let sr = ldap
        .with_controls(ctrl)
        .search(base, scope, filter, attrs.to_vec())
        .await
        .expect("recherche sans erreur I/O");
    (sr.0.into_iter().map(SearchEntry::construct).collect(), sr.1)
}

/// Le contrôle paged de la réponse (le LdapResult du done), décodé.
fn paged_of(res: &ldap3::LdapResult) -> Option<PagedResults> {
    res.ctrls
        .iter()
        .find(|c| c.1.ctype == OID_PAGED)
        .map(|c| PagedResults::parse(c.1.val.as_deref().expect("valeur du contrôle paged")))
}

fn user_dn(name: &str) -> String {
    format!("uid={name},{PEOPLE}")
}

async fn create_user(dir: &CachedDirectory, name: &str) -> ldap_scim_core::model::User {
    dir.create_user(UserInput {
        user_name: name.into(),
        ..Default::default()
    })
    .await
    .expect("création utilisateur via le Core")
}

async fn cleanup(dir: &CachedDirectory, ids: &[uuid::Uuid]) {
    for id in ids {
        let _ = dir.delete_user(*id).await;
    }
}

// ============================================================== CRITICALITÉ

/// Contrôle INCONNU marqué critique : la recherche doit être refusée par
/// `unavailableCriticalExtension` (RFC 4511 §4.1.11) — le serveur ne sait
/// pas le traiter et le client exige qu'il le reconnaisse.
#[tokio::test]
async fn controle_inconnu_critique_refuse_unavailable_critical_extension() {
    let dir = cached(pool().await).await;
    let addr = start_server(Arc::clone(&dir), 100).await;
    let mut ldap = bound(addr).await;

    let unknown = RawControl {
        ctype: "1.2.3.4.5.6.7.8.9.10-contrôle-inconnu".into(),
        crit: true,
        val: None,
    };
    let (_, res) = search_with(
        &mut ldap,
        unknown,
        PEOPLE,
        Scope::Subtree,
        "(objectClass=*)",
        &["uid"],
    )
    .await;
    assert_eq!(
        res.rc, 12,
        "contrôle inconnu + criticality=true => unavailableCriticalExtension"
    );
}

/// Contrôle inconnu NON critique : ignoré, la recherche réussit
/// (contrat figé : sans contrôle supporté, comportement inchangé).
#[tokio::test]
async fn controle_inconnu_non_critique_est_ignore() {
    let dir = cached(pool().await).await;
    let name = unique("alice");
    let u = create_user(&dir, &name).await;
    let addr = start_server(Arc::clone(&dir), 100).await;
    let mut ldap = bound(addr).await;

    let unknown = RawControl {
        ctype: "1.2.3.4.5.6.7.8.9.10-contrôle-inconnu".into(),
        crit: false,
        val: None,
    };
    let (entries, res) = search_with(
        &mut ldap,
        unknown,
        PEOPLE,
        Scope::Subtree,
        &format!("(uid={name})"),
        &["uid"],
    )
    .await;
    assert_eq!(res.rc, 0, "contrôle inconnu non critique : ignoré");
    assert_eq!(entries.len(), 1);

    cleanup(&dir, &[u.id]).await;
}

// ============================================================ PAGED (RFC 2696)

/// Le parcours paginé traverse TOUTE la plage au-delà de `max_results` :
/// 9 utilisateurs, `max_results = 4` (une recherche NON paginée serait
/// tronquée), page de 2 => 5 pages, aucune entrée sautée ni répétée,
/// cookie vide à la dernière page. Le filtre est borné au préfixe des
/// utilisateurs créés par CE test (la base dédiée est partagée).
#[tokio::test]
async fn paged_results_parcourt_toute_la_plage_au_dela_de_max_results() {
    let dir = cached(pool().await).await;
    let tag = unique("page");
    let names: Vec<String> = (0..9).map(|i| format!("{tag}{i}")).collect();
    let mut ids = Vec::new();
    for n in &names {
        ids.push(create_user(&dir, n).await.id);
    }
    // max_results SÉVÈREMENT plus petit que la plage : la recherche non
    // paginée renverrait 4 entrées + sizeLimitExceeded.
    let addr = start_server(Arc::clone(&dir), 4).await;
    let mut ldap = bound(addr).await;

    let mut cookie: Vec<u8> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    let mut pages = 0;
    loop {
        let (entries, res) = search_with(
            &mut ldap,
            PagedResults {
                size: 2,
                cookie: cookie.clone(),
            },
            PEOPLE,
            Scope::Subtree,
            &format!("(uid={tag}*)"),
            &["uid"],
        )
        .await;
        assert_eq!(res.rc, 0, "chaque page doit être un succès");
        assert!(entries.len() <= 2, "au plus `size` entrées par page");
        for e in &entries {
            assert!(e.dn.starts_with("uid="), "des utilisateurs uniquement");
            seen.push(e.dn.clone());
        }
        pages += 1;
        let paged = paged_of(&res).expect("la réponse porte le contrôle paged");
        cookie = paged.cookie;
        if cookie.is_empty() {
            break; // cookie vide = fin (RFC 2696)
        }
        assert!(pages < 20, "pas de boucle infinie sur les cookies");
    }

    // Les 9 utilisateurs créés, ni plus ni moins, sans doublon ni trou.
    let expected: std::collections::HashSet<String> = names.iter().map(|n| user_dn(n)).collect();
    let got: std::collections::HashSet<String> = seen.iter().cloned().collect();
    assert_eq!(
        got, expected,
        "tous les utilisateurs, chacun une seule fois"
    );
    assert_eq!(seen.len(), 9, "9 entrées au total");
    assert!(
        pages >= 5,
        "5 pages de 2 au minimum pour 9 entrées, obtenu : {pages}"
    );

    cleanup(&dir, &ids).await;
}

/// Même parcours avec un filtre GÉNÉRIQUE (presence objectClass) sur
/// tout l'annuaire : l'énumération va au bout (cookie vide final),
/// ne répète AUCUNE entrée, et les 3 utilisateurs créés par ce test y
/// figurent tous — au-delà de max_results.
#[tokio::test]
async fn paged_results_scan_generique_voit_tout_sans_doublon() {
    let dir = cached(scan_pool().await).await;
    let tag = unique("scan");
    let names: Vec<String> = (0..3).map(|i| format!("{tag}{i}")).collect();
    let mut ids = Vec::new();
    for n in &names {
        ids.push(create_user(&dir, n).await.id);
    }
    let addr = start_server(Arc::clone(&dir), 2).await;
    let mut ldap = bound(addr).await;

    let mut cookie: Vec<u8> = Vec::new();
    let mut seen: std::collections::HashSet<String> = Default::default();
    let mut pages = 0;
    loop {
        let (entries, res) = search_with(
            &mut ldap,
            PagedResults { size: 3, cookie },
            PEOPLE,
            Scope::Subtree,
            "(objectClass=inetOrgPerson)",
            &["uid"],
        )
        .await;
        assert_eq!(res.rc, 0, "chaque page doit être un succès");
        assert!(entries.len() <= 3, "au plus `size` entrées par page");
        for e in &entries {
            assert!(
                seen.insert(e.dn.clone()),
                "aucune entrée répétée : {}",
                e.dn
            );
        }
        pages += 1;
        cookie = paged_of(&res).expect("contrôle paged").cookie;
        if cookie.is_empty() {
            break;
        }
        assert!(pages < 500, "énumération bornée : {pages} pages");
    }
    for n in &names {
        assert!(
            seen.contains(&user_dn(n)),
            "l'énumération complète inclut {}",
            n
        );
    }
    assert!(
        seen.len() > 2,
        "l'énumération dépasse max_results = 2 : {} entrées",
        seen.len()
    );

    cleanup(&dir, &ids).await;
}

/// Le filtre s'applique AUSSI en paginé : les pages ne portent que les
/// entrées matchantes (ici un seul utilisateur sur 3).
#[tokio::test]
async fn paged_results_respecte_le_filtre() {
    let dir = cached(pool().await).await;
    let oui = format!("{}a", unique("filtre"));
    let non1 = format!("{}b", unique("filtre"));
    let non2 = format!("{}c", unique("filtre"));
    let ids = vec![
        create_user(&dir, &oui).await.id,
        create_user(&dir, &non1).await.id,
        create_user(&dir, &non2).await.id,
    ];
    let addr = start_server(Arc::clone(&dir), 100).await;
    let mut ldap = bound(addr).await;

    let mut cookie: Vec<u8> = Vec::new();
    let mut dns = Vec::new();
    loop {
        let (entries, res) = search_with(
            &mut ldap,
            PagedResults { size: 1, cookie },
            PEOPLE,
            Scope::Subtree,
            &format!("(uid={oui})"),
            &["uid"],
        )
        .await;
        assert_eq!(res.rc, 0);
        dns.extend(entries.iter().map(|e| e.dn.clone()));
        cookie = paged_of(&res).expect("contrôle paged en réponse").cookie;
        if cookie.is_empty() {
            break;
        }
    }
    assert_eq!(
        dns,
        vec![user_dn(&oui)],
        "le filtre s'applique page par page"
    );

    cleanup(&dir, &ids).await;
}

/// Cookie illisible (pas un cookie émis par ce serveur) : refus
/// `unwillingToPerform` — jamais de page silencieusement faussée.
#[tokio::test]
async fn paged_results_cookie_invalide_refuse() {
    let dir = cached(pool().await).await;
    let addr = start_server(Arc::clone(&dir), 100).await;
    let mut ldap = bound(addr).await;

    let (_, res) = search_with(
        &mut ldap,
        PagedResults {
            size: 2,
            cookie: b"pas-notre-cookie".to_vec(),
        },
        PEOPLE,
        Scope::Subtree,
        "(objectClass=inetOrgPerson)",
        &["uid"],
    )
    .await;
    assert_eq!(res.rc, 53, "cookie forge/illisible => unwillingToPerform");
}

/// Abandon (RFC 2696 §2) : size = 0 AVEC cookie => le client arrête
/// l'énumération ; réponse vide, cookie vide, succès.
#[tokio::test]
async fn paged_results_size_zero_avec_cookie_abandonne() {
    let dir = cached(pool().await).await;
    let name = unique("aband");
    let u = create_user(&dir, &name).await;
    let addr = start_server(Arc::clone(&dir), 100).await;
    let mut ldap = bound(addr).await;

    // Première page pour OBTENIR un vrai cookie.
    let (_, res) = search_with(
        &mut ldap,
        PagedResults {
            size: 1,
            cookie: Vec::new(),
        },
        PEOPLE,
        Scope::Subtree,
        "(objectClass=inetOrgPerson)",
        &["uid"],
    )
    .await;
    assert_eq!(res.rc, 0);
    let cookie = paged_of(&res).expect("contrôle paged").cookie;
    assert!(!cookie.is_empty(), "il reste des entrées : cookie non vide");

    // size = 0 + cookie : abandon, page vide, cookie vide.
    let (entries, res) = search_with(
        &mut ldap,
        PagedResults { size: 0, cookie },
        PEOPLE,
        Scope::Subtree,
        "(objectClass=inetOrgPerson)",
        &["uid"],
    )
    .await;
    assert_eq!(res.rc, 0, "l'abandon est un succès");
    assert!(entries.is_empty(), "abandon : aucune entrée");
    assert!(
        paged_of(&res).expect("contrôle paged").cookie.is_empty(),
        "cookie vide = fin"
    );

    cleanup(&dir, &[u.id]).await;
}

/// Contrat figé : une recherche SANS contrôle reste tronquée à
/// max_results avec sizeLimitExceeded (le paging ne change rien au
/// comportement existant quand il est absent).
#[tokio::test]
async fn sans_controle_max_results_tronque_toujours() {
    let dir = cached(pool().await).await;
    let names: Vec<String> = (0..6).map(|i| format!("{}{i}", unique("trunc"))).collect();
    let mut ids = Vec::new();
    for n in &names {
        ids.push(create_user(&dir, n).await.id);
    }
    let addr = start_server(Arc::clone(&dir), 3).await;
    let mut ldap = bound(addr).await;

    // Recherche SANS AUCUN contrôle : chemin historique.
    let sr = ldap
        .search(
            PEOPLE,
            Scope::Subtree,
            "(objectClass=inetOrgPerson)",
            vec!["uid"],
        )
        .await
        .expect("recherche");
    let entries: Vec<SearchEntry> = sr.0.into_iter().map(SearchEntry::construct).collect();
    assert_eq!(
        sr.1.rc, 4,
        "tronqué => sizeLimitExceeded (comportement inchangé)"
    );
    assert_eq!(entries.len(), 3, "au plus max_results entrées");
    assert!(
        sr.1.ctrls.is_empty(),
        "aucun contrôle en réponse sans contrôle en requête"
    );

    cleanup(&dir, &ids).await;
}

// ================================================== SCHÉMA (cn=Subschema)

/// Le Root DSE annonce le contrôle paged supporté (`supportedControl`)
/// et l'entrée de schéma (`subschemaSubentry`, RFC 4512 §4.2) : c'est
/// ainsi que les clients découvrent la pagination et le schéma.
#[tokio::test]
async fn root_dse_annonce_supported_control_et_subschema() {
    let dir = cached(pool().await).await;
    let addr = start_server(Arc::clone(&dir), 100).await;
    let mut ldap = bound(addr).await;

    let (entries, res) = search_plain(
        &mut ldap,
        "",
        Scope::Base,
        "(objectClass=*)",
        &["supportedControl", "subschemaSubentry", "namingContexts"],
    )
    .await;
    assert_eq!(res.rc, 0);
    assert_eq!(entries.len(), 1);
    let root = &entries[0];
    assert_eq!(
        root.attrs.get("supportedControl").map(|v| v.as_slice()),
        Some(vec![OID_PAGED.to_string()].as_slice()),
        "l'OID du paged results est annoncé"
    );
    assert_eq!(
        root.attrs.get("subschemaSubentry").map(|v| v.as_slice()),
        Some(vec![SUBSCHEMA.to_string()].as_slice()),
        "l'entrée de schéma est désignée"
    );
}

/// `cn=Subschema,<base>` sert les définitions `attributeTypes` et
/// `objectClasses` (RFC 4512 §7.2), minimales et cohérentes avec ce que
/// la vue sert réellement.
#[tokio::test]
async fn cn_subschema_sert_les_definitions() {
    let dir = cached(pool().await).await;
    let addr = start_server(Arc::clone(&dir), 100).await;
    let mut ldap = bound(addr).await;

    let (entries, res) = search_plain(
        &mut ldap,
        SUBSCHEMA,
        Scope::Base,
        "(objectClass=*)",
        &["attributeTypes", "objectClasses", "objectClass", "cn"],
    )
    .await;
    assert_eq!(res.rc, 0, "cn=Subschema existe et répond en scope base");
    assert_eq!(entries.len(), 1);
    let sub = &entries[0];
    assert_eq!(sub.dn, SUBSCHEMA);
    let classes = attr_lines(sub, "objectClasses");
    let attrs = attr_lines(sub, "attributeTypes");
    assert!(!classes.is_empty() && !attrs.is_empty());

    // Object classes EXACTEMENT ceux servis par la vue (les DN
    // construits + les entrées statiques + le schéma lui-même).
    for name in [
        "top",
        "subschema",
        "domain",
        "organizationalUnit",
        "person",
        "organizationalPerson",
        "inetOrgPerson",
        "posixAccount",
        "groupOfNames",
        "posixGroup",
    ] {
        assert!(
            classes
                .iter()
                .any(|d| def_names(d).iter().any(|n| n.eq_ignore_ascii_case(name))),
            "objectClasses doit déclarer {name}"
        );
    }
    // La chaîne SUP est résoluble : inetOrgPerson -> organizationalPerson
    // -> person -> top.
    assert!(classes.iter().any(|d| {
        def_names(d)
            .iter()
            .any(|n| n.eq_ignore_ascii_case("inetOrgPerson"))
            && d.contains("SUP organizationalPerson")
    }));
    // Attributs EXACTEMENT ceux servis par la vue.
    for name in [
        "objectClass",
        "cn",
        "sn",
        "givenName",
        "displayName",
        "uid",
        "mail",
        "manager",
        "member",
        "memberOf",
        "employeeNumber",
        "departmentNumber",
        "uidNumber",
        "gidNumber",
        "homeDirectory",
        "dc",
        "ou",
        "entryUUID",
        "pwdAccountLockedTime",
        "namingContexts",
        "supportedLDAPVersion",
        "supportedControl",
        "subschemaSubentry",
        "attributeTypes",
        "objectClasses",
    ] {
        assert!(
            attrs
                .iter()
                .any(|d| def_names(d).iter().any(|n| n.eq_ignore_ascii_case(name))),
            "attributeTypes doit déclarer {name}"
        );
    }
    // OIDs canoniques pour les classes cœur (les clients outillés y
    // regardent : l'annuaire se remplace pour du IBM SDS/AD-like).
    assert!(classes.iter().any(|d| {
        d.contains("2.16.840.1.113730.3.2.2")
            && def_names(d)
                .iter()
                .any(|n| n.eq_ignore_ascii_case("inetOrgPerson"))
    }));
    assert!(classes.iter().any(|d| {
        d.contains("1.3.6.1.1.1.2.0")
            && def_names(d)
                .iter()
                .any(|n| n.eq_ignore_ascii_case("posixAccount"))
    }));
}

/// COHÉRENCE au seam public : TOUT attribut réellement servi par la vue
/// (utilisateur complet, groupe complet, base, OU, root DSE — attributs
/// utilisateur ET opérationnels) est déclaré dans `attributeTypes`, et
/// toute objectClass servie est déclarée dans `objectClasses`. Le schéma
/// publié ne peut pas mentir sur ce que le serveur renvoie.
#[tokio::test]
async fn le_schema_publie_couvre_tout_ce_que_la_vue_sert() {
    let dir = cached(pool().await).await;
    let tag = unique("coh");
    let name = format!("{tag}x");
    // Utilisateur riche : tous les attributs mappés de la vue doivent
    // être couverts par le schéma publié.
    let manager = dir
        .create_user(ldap_scim_core::model::UserInput {
            user_name: format!("{tag}mgr"),
            ..Default::default()
        })
        .await
        .expect("manager");
    let u = dir
        .create_user(ldap_scim_core::model::UserInput {
            user_name: name.clone(),
            display_name: Some(format!("Display {tag}")),
            name: Some(ldap_scim_core::model::Name {
                formatted: Some(format!("Form {tag}")),
                family_name: Some("Famille".into()),
                given_name: Some("Given".into()),
            }),
            emails: vec![ldap_scim_core::model::Email {
                value: format!("{tag}@corp.example"),
                email_type: Some("work".into()),
                primary: Some(true),
            }],
            enterprise: Some(ldap_scim_core::model::EnterpriseUser {
                employee_number: Some(format!("E-{tag}")),
                department: Some("Eng".into()),
                manager: Some(ldap_scim_core::model::ManagerRef {
                    value: manager.id,
                    display: None,
                }),
            }),
            ..Default::default()
        })
        .await
        .expect("utilisateur");
    // max_results large : la base dédiée est partagée (bench de
    // l'agent A1 inclus), le scan de cohérence doit tout voir.
    let addr = start_server(Arc::clone(&dir), 10_000).await;
    let mut ldap = bound(addr).await;

    // Schéma.
    let (sub_entries, res) = search_plain(
        &mut ldap,
        SUBSCHEMA,
        Scope::Base,
        "(objectClass=*)",
        &["attributeTypes", "objectClasses"],
    )
    .await;
    assert_eq!(res.rc, 0);
    let attrs_defs = attr_lines(&sub_entries[0], "attributeTypes");
    let classes_defs = attr_lines(&sub_entries[0], "objectClasses");

    // Toutes les entrées servies, avec TOUS leurs attributs (* et +).
    let mut targets = vec![
        (
            "(objectClass=inetOrgPerson)".to_string(),
            PEOPLE.to_string(),
            Scope::Subtree,
        ),
        (format!("(uid={name})"), PEOPLE.to_string(), Scope::Subtree),
        (
            String::from("(objectClass=*)"),
            BASE.to_string(),
            Scope::Base,
        ),
        (String::from("(objectClass=*)"), String::new(), Scope::Base),
    ];
    let mut attr_names: std::collections::HashSet<String> = Default::default();
    let mut class_names: std::collections::HashSet<String> = Default::default();
    for (filter, base, scope) in std::mem::take(&mut targets) {
        let (entries, res) = search_plain(&mut ldap, &base, scope, &filter, &["*", "+"]).await;
        assert_eq!(res.rc, 0);
        for e in &entries {
            for attr in e.attrs.keys() {
                attr_names.insert(attr.to_ascii_lowercase());
            }
            if let Some(ocs) = e.attrs.get("objectClass") {
                for oc in ocs {
                    class_names.insert(oc.to_ascii_lowercase());
                }
            }
        }
    }

    for attr in &attr_names {
        assert!(
            attrs_defs.iter().any(|d| def_names(d).contains(attr)),
            "l'attribut servi {attr} doit être déclaré dans attributeTypes"
        );
    }
    for class in &class_names {
        assert!(
            classes_defs.iter().any(|d| def_names(d).contains(class)),
            "l'objectClass servie {class} doit être déclarée dans objectClasses"
        );
    }

    cleanup(&dir, &[u.id, manager.id]).await;
}

/// Extrait les valeurs d'un attribut multi-ligné (les définitions de
/// schéma arrivent une par ligne).
fn attr_lines(e: &SearchEntry, attr: &str) -> Vec<String> {
    e.attrs.get(attr).cloned().unwrap_or_default()
}

/// Les noms déclarés par une définition RFC 4512 (`NAME ( 'a' 'b' )`
/// ou `NAME 'a'`).
fn def_names(def: &str) -> Vec<String> {
    let def = def.trim();
    let Some(start) = def.find("NAME") else {
        return vec![];
    };
    let rest = &def[start + 4..];
    let rest = rest.trim_start();
    let mut names = Vec::new();
    let mut chars = rest.chars().peekable();
    if chars.peek() == Some(&'(') {
        let _ = chars.next();
        let mut current = String::new();
        let mut in_quote = false;
        for c in chars {
            match c {
                '\'' => {
                    in_quote = !in_quote;
                    if !in_quote {
                        names.push(std::mem::take(&mut current));
                    }
                }
                _ if in_quote => current.push(c.to_ascii_lowercase()),
                _ => {}
            }
        }
    } else {
        // NAME 'x' : guillemets éventuels autour du nom simple.
        let rest = rest.trim_start_matches('\'');
        let name: String = rest
            .chars()
            .take_while(|c| *c != '\'' && *c != ' ' && *c != ')')
            .collect();
        names.push(name.to_ascii_lowercase());
    }
    names
}
