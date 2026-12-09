//! P0 : l'index d'entrées de bout en bout. Sur la même base, un serveur
//! servi par le cache (index d'entrées) doit répondre EXACTEMENT comme un
//! serveur sans index (`PgDirectory`, entrées reconstruites à chaque
//! recherche), après chaque sorte d'écriture : création, renommages
//! (utilisateur, manager, groupe), désactivation, suppressions,
//! rechargement complet, écriture d'une autre instance.
//!
//! Base dédiée `ldap_scim_ldap_index`.

use ldap_scim_core::cache::CachedDirectory;
use ldap_scim_core::directory::{Directory, PgDirectory};
use ldap_scim_core::model::{
    Email, EnterpriseUser, GroupInput, ManagerRef, MemberRef, User, UserInput,
};
use ldap_scim_ldap::{LdapConfig, serve};
use ldap3::controls::{ControlParser, PagedResults, RawControl};
use ldap3::{Ldap, LdapConnAsync, Scope, SearchEntry};
use sqlx::PgPool;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

const DEV_URL: &str = concat!(
    "postgresql://ldap_scim:ldap_scim@",
    env!("LDAP_SCIM_TEST_PG"),
    "/ldap_scim"
);
const TEST_URL: &str = concat!(
    "postgresql://ldap_scim:ldap_scim@",
    env!("LDAP_SCIM_TEST_PG"),
    "/ldap_scim_ldap_index"
);
const BASE: &str = "dc=example,dc=org";
const PEOPLE: &str = "ou=people,dc=example,dc=org";
const GROUPS: &str = "ou=groups,dc=example,dc=org";
const RO_DN: &str = "cn=readonly,dc=example,dc=org";
const RO_PW: &str = "ro-secret-pw";

/// Les tests comparent l'annuaire ENTIER : un seul à la fois, base vidée.
async fn exclusive() -> (tokio::sync::MutexGuard<'static, ()>, PgPool) {
    static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let guard = LOCK.lock().await;
    let admin = PgPool::connect(DEV_URL)
        .await
        .expect("PostgreSQL doit être joignable sur LDAP_SCIM_TEST_PG");
    let _ = sqlx::query("CREATE DATABASE ldap_scim_ldap_index")
        .execute(&admin)
        .await;
    admin.close().await;
    let pool = PgPool::connect(TEST_URL).await.expect("base de test");
    sqlx::migrate!("../../migrations")
        .run(&pool)
        .await
        .expect("migrations");
    sqlx::query("TRUNCATE memberships, groups, users CASCADE")
        .execute(&pool)
        .await
        .expect("base vidée");
    (guard, pool)
}

async fn client(addr: SocketAddr) -> Ldap {
    let (conn, mut ldap) = LdapConnAsync::new(&format!("ldap://{addr}"))
        .await
        .expect("connexion");
    ldap3::drive!(conn);
    ldap.simple_bind(RO_DN, RO_PW)
        .await
        .expect("bind")
        .success()
        .expect("bind readonly");
    ldap
}

async fn start(directory: Arc<dyn Directory>) -> Ldap {
    let config = LdapConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        readonly_password: RO_PW.into(),
        ..Default::default()
    };
    client(serve(directory, config).await.expect("serveur")).await
}

type Entry = (String, BTreeMap<String, Vec<String>>);

async fn search(ldap: &mut Ldap, base: &str, scope: Scope, filter: &str) -> (u32, Vec<Entry>) {
    let result = ldap
        .search(base, scope, filter, vec!["*", "+"])
        .await
        .expect("recherche");
    let entries = result
        .0
        .into_iter()
        .map(SearchEntry::construct)
        .map(|e| (e.dn, e.attrs.into_iter().collect()))
        .collect();
    (result.1.rc, entries)
}

fn user_dn(name: &str) -> String {
    format!("uid={name},{PEOPLE}")
}

fn group_dn(name: &str) -> String {
    format!("cn={name},{GROUPS}")
}

fn input(name: &str, manager: Option<Uuid>) -> UserInput {
    UserInput {
        user_name: name.into(),
        emails: vec![Email {
            value: format!("{name}@example.org"),
            email_type: None,
            primary: None,
        }],
        enterprise: Some(EnterpriseUser {
            employee_number: Some(format!("E-{name}")),
            department: Some("R&D".into()),
            manager: manager.map(|value| ManagerRef {
                value,
                display: None,
            }),
        }),
        ..Default::default()
    }
}

fn group(name: &str, members: &[&User]) -> GroupInput {
    GroupInput {
        display_name: name.into(),
        members: members
            .iter()
            .map(|u| MemberRef {
                value: u.id,
                display: None,
                ref_: None,
            })
            .collect(),
        ..Default::default()
    }
}

/// Toutes les formes de recherche, sur les noms présents et disparus.
fn queries(ids: &[Uuid]) -> Vec<(String, Scope, String)> {
    let mut filters: Vec<String> = [
        "(objectClass=*)",
        "(objectClass=inetOrgPerson)",
        "(objectClass=groupOfNames)",
        "(uid=nobody)",
        "(uid=ali*)",
        "(cn=*)",
        "(mail=*@example.org)",
        "(!(memberOf=*))",
        "(&(objectClass=posixAccount)(!(uid=bob)))",
        "(|(uid=bob)(cn=team))",
        "(pwdAccountLockedTime=*)",
        "(manager=*)",
    ]
    .map(String::from)
    .into();
    for name in ["boss", "chief", "alice", "Alicia", "bob", "carol"] {
        filters.push(format!("(uid={name})"));
        filters.push(format!("(uid={})", name.to_uppercase()));
        filters.push(format!("(&(objectClass=inetOrgPerson)(uid={name}))"));
        filters.push(format!("(mail={name}@example.org)"));
        filters.push(format!("(employeeNumber=E-{name})"));
        filters.push(format!(
            "(&(objectClass=groupOfNames)(member={}))",
            user_dn(name)
        ));
        filters.push(format!("(manager={})", user_dn(name)));
    }
    for name in ["team", "squad", "other"] {
        filters.push(format!("(cn={name})"));
        filters.push(format!("(memberOf={})", group_dn(name)));
    }
    for id in ids {
        filters.push(format!("(entryUUID={id})"));
    }
    for n in 1..=3 {
        filters.push(format!("(|(uidNumber={n})(gidNumber={n}))"));
    }
    let mut queries: Vec<(String, Scope, String)> = filters
        .into_iter()
        .map(|f| (BASE.to_string(), Scope::Subtree, f))
        .collect();
    queries.push((PEOPLE.into(), Scope::OneLevel, "(objectClass=*)".into()));
    queries.push((GROUPS.into(), Scope::OneLevel, "(objectClass=*)".into()));
    for name in ["boss", "chief", "alice", "ALICIA", "bob"] {
        queries.push((user_dn(name), Scope::Base, "(objectClass=*)".into()));
    }
    for name in ["team", "SQUAD", "other"] {
        queries.push((group_dn(name), Scope::Base, "(objectClass=*)".into()));
    }
    queries
}

async fn assert_same(naive: &mut Ldap, indexed: &mut [Ldap], ids: &[Uuid], step: &str) {
    let mut found = 0;
    for (base, scope, filter) in queries(ids) {
        let want = search(naive, &base, scope, &filter).await;
        found += want.1.len();
        for ldap in indexed.iter_mut() {
            let got = search(ldap, &base, scope, &filter).await;
            assert_eq!(got, want, "{step} : {base} {scope:?} {filter}");
        }
    }
    assert!(found > 0, "{step} : comparaison à vide");
}

#[tokio::test]
async fn l_index_suit_toutes_les_ecritures() {
    let (_guard, pool) = exclusive().await;
    let cache = CachedDirectory::load(PgDirectory::new(pool.clone()))
        .await
        .unwrap();
    let mut naive = start(Arc::new(PgDirectory::new(pool.clone()))).await;
    // Deux listeners sur le même cache, comme LDAP et LDAPS.
    let mut indexed = [
        start(Arc::new(cache.clone())).await,
        start(Arc::new(cache.clone())).await,
    ];

    let boss = cache.create_user(input("boss", None)).await.unwrap();
    let alice = cache
        .create_user(input("alice", Some(boss.id)))
        .await
        .unwrap();
    let bob = cache.create_user(input("bob", None)).await.unwrap();
    let team = cache
        .create_group(group("team", &[&alice, &bob]))
        .await
        .unwrap();
    let other = cache.create_group(group("other", &[&boss])).await.unwrap();
    let ids = [boss.id, alice.id, bob.id, team.id, other.id];
    assert_same(&mut naive, &mut indexed, &ids, "créations").await;

    cache
        .replace_user(alice.id, input("Alicia", Some(boss.id)))
        .await
        .unwrap();
    assert_same(&mut naive, &mut indexed, &ids, "membre renommé").await;

    cache
        .replace_user(boss.id, input("chief", None))
        .await
        .unwrap();
    assert_same(&mut naive, &mut indexed, &ids, "manager renommé").await;

    cache
        .replace_group(team.id, group("squad", &[&alice, &boss]))
        .await
        .unwrap();
    assert_same(
        &mut naive,
        &mut indexed,
        &ids,
        "groupe renommé, membres changés",
    )
    .await;

    let mut disabled = input("bob", Some(alice.id));
    disabled.active = Some(false);
    cache.replace_user(bob.id, disabled).await.unwrap();
    assert_same(&mut naive, &mut indexed, &ids, "désactivation").await;

    cache.delete_user(boss.id).await.unwrap();
    assert_same(&mut naive, &mut indexed, &ids, "manager et membre supprimé").await;

    cache.delete_group(team.id).await.unwrap();
    assert_same(&mut naive, &mut indexed, &ids, "groupe supprimé").await;

    sqlx::query("UPDATE users SET display_name = 'Bob SQL' WHERE id = $1")
        .bind(bob.id)
        .execute(&pool)
        .await
        .unwrap();
    cache.reload().await.unwrap();
    assert_same(&mut naive, &mut indexed, &ids, "rechargement").await;

    // Une autre instance écrit : l'index suit par NOTIFY.
    let watch = cache.watch(pool.clone()).await.unwrap();
    let elsewhere = PgDirectory::new(pool.clone());
    let carol = elsewhere.create_user(input("carol", None)).await.unwrap();
    elsewhere
        .replace_group(other.id, group("other", &[&carol, &bob]))
        .await
        .unwrap();
    let wanted = format!("(&(cn=other)(member={}))", user_dn("carol"));
    for _ in 0..200 {
        if !search(&mut indexed[0], BASE, Scope::Subtree, &wanted)
            .await
            .1
            .is_empty()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_same(&mut naive, &mut indexed, &ids, "autre instance").await;
    watch.stop().await;
}

/// Une écriture bloquée dans PostgreSQL (elle tient alors le verrou
/// d'écriture du cache) ne retarde aucune recherche LDAP.
#[tokio::test]
async fn une_ecriture_en_vol_ne_bloque_pas_les_recherches() {
    let (_guard, pool) = exclusive().await;
    let cache = CachedDirectory::load(PgDirectory::new(pool.clone()))
        .await
        .unwrap();
    cache.create_user(input("alice", None)).await.unwrap();
    let mut ldap = start(Arc::new(cache.clone())).await;

    let mut table_lock = pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE users IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *table_lock)
        .await
        .unwrap();
    let writer = cache.clone();
    let write = tokio::spawn(async move { writer.create_user(input("bob", None)).await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!write.is_finished(), "l'écriture doit être bloquée en base");

    for filter in [
        "(uid=alice)",
        "(objectClass=*)",
        "(&(objectClass=inetOrgPerson)(uid=alice))",
    ] {
        let (rc, entries) = tokio::time::timeout(
            Duration::from_secs(2),
            search(&mut ldap, BASE, Scope::Subtree, filter),
        )
        .await
        .unwrap_or_else(|_| panic!("{filter} bloquée par l'écriture"));
        assert_eq!(rc, 0);
        assert!(!entries.is_empty(), "{filter}");
    }

    table_lock.rollback().await.unwrap();
    write.await.unwrap().unwrap();
    assert_eq!(
        search(&mut ldap, BASE, Scope::Subtree, "(uid=bob)")
            .await
            .1
            .len(),
        1
    );
}

const OID_PAGED: &str = "1.2.840.113556.1.4.319";

/// Une page (RFC 2696) : DN des entrées, code, cookie suivant.
async fn page(
    ldap: &mut Ldap,
    base: &str,
    filter: &str,
    size: i32,
    cookie: Vec<u8>,
) -> (Vec<String>, u32, Vec<u8>) {
    let control: RawControl = PagedResults { size, cookie }.into();
    let result = ldap
        .with_controls(vec![control])
        .search(base, Scope::Subtree, filter, vec!["entryUUID"])
        .await
        .expect("recherche");
    let next = result
        .1
        .ctrls
        .iter()
        .find(|c| c.1.ctype == OID_PAGED)
        .map(|c| PagedResults::parse(c.1.val.as_deref().expect("valeur")).cookie)
        .unwrap_or_default();
    let dns = result
        .0
        .into_iter()
        .map(|e| SearchEntry::construct(e).dn)
        .collect();
    (dns, result.1.rc, next)
}

/// Toute l'énumération paginée : (DN dans l'ordre, nombre de pages).
async fn enumerate(ldap: &mut Ldap, base: &str, filter: &str, size: i32) -> (Vec<String>, usize) {
    let (mut all, mut cookie, mut pages) = (Vec::new(), Vec::new(), 0);
    loop {
        let (dns, rc, next) = page(ldap, base, filter, size, cookie).await;
        assert_eq!(rc, 0, "{base} {filter} taille {size}");
        assert!(dns.len() <= size as usize, "page plus grande que demandée");
        all.extend(dns);
        pages += 1;
        assert!(pages < 200, "l'énumération ne finit pas");
        if next.is_empty() {
            return (all, pages);
        }
        cookie = next;
    }
}

/// Le curseur reprend juste après la dernière entrée servie : mêmes
/// entrées, même ordre et sans doublon que la recherche non paginée, pour
/// toute taille de page (dont celles qui coupent les entrées statiques) ;
/// un cookie à curseur forgé est refusé, et un serveur sans index
/// n'accepte pas ceux de l'autre.
#[tokio::test]
async fn la_pagination_par_curseur_enumere_comme_la_recherche_complete() {
    let (_guard, pool) = exclusive().await;
    let cache = CachedDirectory::load(PgDirectory::new(pool.clone()))
        .await
        .unwrap();
    let mut users = Vec::new();
    for n in 0..11 {
        users.push(
            cache
                .create_user(input(&format!("u{n:02}"), None))
                .await
                .unwrap(),
        );
    }
    for n in 0..4 {
        let members: Vec<&User> = users.iter().skip(n).take(3).collect();
        cache
            .create_group(group(&format!("g{n}"), &members))
            .await
            .unwrap();
    }
    let mut indexed = start(Arc::new(cache.clone())).await;

    for (base, filter) in [
        (BASE, "(objectClass=*)"),
        (BASE, "(objectClass=inetOrgPerson)"),
        (BASE, "(|(uid=u0*)(cn=g*))"),
        (BASE, "(cn=nobody)"),
        (PEOPLE, "(objectClass=*)"),
        (GROUPS, "(objectClass=*)"),
    ] {
        let want: Vec<String> = search(&mut indexed, base, Scope::Subtree, filter)
            .await
            .1
            .into_iter()
            .map(|e| e.0)
            .collect();
        for size in [1, 2, 3, 4, 5, 7, 100] {
            let (got, pages) = enumerate(&mut indexed, base, filter, size).await;
            assert_eq!(got, want, "{base} {filter} taille {size}");
            assert!(pages <= want.len() / size as usize + 1, "pages inutiles");
        }
    }

    // Un cookie à curseur illisible, ou venu d'un autre format : refus.
    for forged in [
        b"LK".to_vec(),
        b"LK\x09\x00".to_vec(),
        b"LK\x01\x01abc".to_vec(),
        b"LK\x00\x01".to_vec(),
    ] {
        let (_, rc, _) = page(&mut indexed, BASE, "(objectClass=*)", 5, forged).await;
        assert_eq!(rc, 53, "cookie forgé");
    }

    // Sans index d'entrées, seuls les cookies à rang existent.
    let mut naive = start(Arc::new(PgDirectory::new(pool.clone()))).await;
    let (_, rc, cookie) = page(&mut indexed, BASE, "(objectClass=*)", 5, Vec::new()).await;
    assert_eq!(rc, 0);
    assert!(cookie.starts_with(b"LK"));
    let (_, rc, _) = page(&mut naive, BASE, "(objectClass=*)", 5, cookie).await;
    assert_eq!(rc, 53, "cookie à curseur sur un annuaire sans index");
    let (got, _) = enumerate(&mut naive, BASE, "(objectClass=*)", 5).await;
    let want: Vec<String> = search(&mut naive, BASE, Scope::Subtree, "(objectClass=*)")
        .await
        .1
        .into_iter()
        .map(|e| e.0)
        .collect();
    assert_eq!(got, want);
}

/// Une écriture entre deux pages ne décale rien : une entrée créée avant
/// le curseur n'est pas rejouée, une supprimée ne fait pas sauter sa
/// voisine, une créée après est servie.
#[tokio::test]
async fn une_ecriture_entre_deux_pages_ne_decale_pas_la_suite() {
    let (_guard, pool) = exclusive().await;
    let cache = CachedDirectory::load(PgDirectory::new(pool.clone()))
        .await
        .unwrap();
    let mut users = Vec::new();
    for n in [10, 20, 30, 40, 50, 60] {
        users.push(
            cache
                .create_user(input(&format!("u{n}"), None))
                .await
                .unwrap(),
        );
    }
    let mut ldap = start(Arc::new(cache.clone())).await;

    // Statiques : base, people, groups ; puis u10, u20, u30 en page 2.
    let (first, _, cookie) = page(&mut ldap, BASE, "(objectClass=*)", 5, Vec::new()).await;
    assert_eq!(first.last().unwrap(), &user_dn("u20"));
    cache.create_user(input("u15", None)).await.unwrap(); // avant le curseur
    cache.delete_user(users[0].id).await.unwrap(); // u10, déjà servi
    cache.delete_user(users[2].id).await.unwrap(); // u30, pas encore servi
    cache.create_user(input("u55", None)).await.unwrap(); // après le curseur

    let mut rest = Vec::new();
    let mut cookie = cookie;
    while !cookie.is_empty() {
        let (dns, rc, next) = page(&mut ldap, BASE, "(objectClass=*)", 2, cookie).await;
        assert_eq!(rc, 0);
        rest.extend(dns);
        cookie = next;
    }
    let want: Vec<String> = ["u40", "u50", "u55", "u60"].map(user_dn).into();
    assert_eq!(rest, want);
}
