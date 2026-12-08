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
