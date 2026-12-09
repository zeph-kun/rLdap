//! Filtrage SCIM servi depuis la RAM : test de propriété contre PostgreSQL.
//!
//! Sur un annuaire varié (casse mêlée, noms hors ASCII, managers,
//! groupes, emails avec ou sans type), des filtres aléatoires composés de
//! `and` et `or` passent à la fois par `CachedDirectory` (planificateur
//! sur les index, puis `filter::eval`) et par `PgDirectory` (SQL compilé).
//! Les deux doivent rendre la même page, ordre et `totalResults` compris,
//! ou refuser tous deux le filtre en `Invalid`.
//!
//! La graine est fixe ; `CACHE_FILTER_SEED` en impose une autre.

use ldap_scim_core::cache::CachedDirectory;
use ldap_scim_core::directory::{Directory, Page, PageReq, PgDirectory};
use ldap_scim_core::error::DirectoryError;
use ldap_scim_core::filter::parse_filter;
use ldap_scim_core::model::{
    Email, EnterpriseUser, GroupInput, ManagerRef, MemberRef, Name, UserInput,
};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use sqlx::PgPool;
use uuid::Uuid;

const DEV_URL: &str = concat!(
    "postgresql://ldap_scim:ldap_scim@",
    env!("LDAP_SCIM_TEST_PG"),
    "/ldap_scim"
);
const TEST_URL: &str = concat!(
    "postgresql://ldap_scim:ldap_scim@",
    env!("LDAP_SCIM_TEST_PG"),
    "/ldap_scim_cache_filter"
);

/// Base recréée à chaque exécution : un seul test dans ce fichier.
async fn fresh_pool() -> PgPool {
    let admin = PgPool::connect(DEV_URL)
        .await
        .expect("PostgreSQL doit être joignable sur LDAP_SCIM_TEST_PG (défaut localhost:55432)");
    sqlx::query("DROP DATABASE IF EXISTS ldap_scim_cache_filter WITH (FORCE)")
        .execute(&admin)
        .await
        .unwrap();
    sqlx::query("CREATE DATABASE ldap_scim_cache_filter")
        .execute(&admin)
        .await
        .unwrap();
    admin.close().await;
    let pool = PgPool::connect(TEST_URL).await.unwrap();
    sqlx::migrate!("../../migrations").run(&pool).await.unwrap();
    for sql in [
        "SELECT setval('uid_number_seq', (SELECT COALESCE(MAX(uid_number), 1) FROM users))",
        "SELECT setval('gid_number_seq', (SELECT COALESCE(MAX(gid_number), 1) FROM groups))",
    ] {
        let _: (i64,) = sqlx::query_as(sql).fetch_one(&pool).await.unwrap();
    }
    pool
}

const STEMS: &[&str] = &[
    "alice", "Bob", "CAROL", "élise", "Émile", "zoé", "mike", "Zulu",
];
const DEPARTMENTS: &[&str] = &["Engineering", "engineering", "Équipe", "Sales"];
const TEAMS: &[&str] = &[
    "Team-Eng",
    "team-ops",
    "Équipe-t",
    "team-sales",
    "Support-t",
    "zeta-t",
];

fn pick<'a>(rng: &mut StdRng, items: &[&'a str]) -> &'a str {
    items[rng.random_range(0..items.len())]
}

/// Casse aléatoire, caractère par caractère.
fn shuffle_case(rng: &mut StdRng, s: &str) -> String {
    s.chars()
        .map(|c| {
            if rng.random_bool(0.5) {
                c.to_uppercase().collect::<String>()
            } else {
                c.to_lowercase().collect()
            }
        })
        .collect()
}

/// Une valeur de la liste, en casse aléatoire.
fn mixed(rng: &mut StdRng, items: &[&str]) -> String {
    let item = pick(rng, items);
    shuffle_case(rng, item)
}

/// Préfixe non vide, en caractères.
fn prefix(rng: &mut StdRng, s: &str) -> String {
    let n = s.chars().count();
    s.chars().take(rng.random_range(1..=n)).collect()
}

/// Fragment intérieur, en caractères.
fn fragment(rng: &mut StdRng, s: &str) -> String {
    let n = s.chars().count();
    let start = rng.random_range(0..n);
    let len = rng.random_range(1..=n - start);
    s.chars().skip(start).take(len).collect()
}

struct World {
    user_names: Vec<String>,
    user_ids: Vec<Uuid>,
    group_names: Vec<String>,
    group_ids: Vec<Uuid>,
}

async fn populate(pg: &PgDirectory, rng: &mut StdRng) -> World {
    let mut world = World {
        user_names: Vec::new(),
        user_ids: Vec::new(),
        group_names: Vec::new(),
        group_ids: Vec::new(),
    };
    for i in 0..48 {
        let user_name = format!("{}-{i}", pick(rng, STEMS));
        let emails = (0..rng.random_range(0..3))
            .map(|k| Email {
                value: format!("{}.{k}@{}.example", user_name, pick(rng, &["corp", "Home"])),
                email_type: [None, Some("work"), Some("Home")][rng.random_range(0..3)]
                    .map(String::from),
                primary: [None, Some(true), Some(false)][rng.random_range(0..3)],
            })
            .collect();
        let manager = (!world.user_ids.is_empty() && rng.random_bool(0.5)).then(|| ManagerRef {
            value: world.user_ids[rng.random_range(0..world.user_ids.len())],
            display: None,
        });
        let input = UserInput {
            external_id: rng.random_bool(0.7).then(|| format!("Ext-{i}")),
            user_name: user_name.clone(),
            name: rng.random_bool(0.6).then(|| Name {
                formatted: Some(format!("{} Formatted", pick(rng, STEMS))),
                family_name: Some(pick(rng, STEMS).to_string()),
                given_name: None,
            }),
            display_name: rng
                .random_bool(0.7)
                .then(|| format!("{} Display", pick(rng, STEMS))),
            emails,
            active: Some(rng.random_bool(0.7)),
            password: None,
            imported_hash: None,
            posix: None,
            enterprise: rng.random_bool(0.6).then(|| EnterpriseUser {
                employee_number: Some(format!("E-{i}")),
                department: Some(pick(rng, DEPARTMENTS).to_string()),
                manager,
            }),
        };
        let user = pg.create_user(input).await.unwrap();
        world.user_names.push(user_name);
        world.user_ids.push(user.id);
    }
    for (i, team) in TEAMS.iter().enumerate() {
        let members = world
            .user_ids
            .iter()
            .filter(|_| rng.random_bool(0.25))
            .map(|id| MemberRef {
                value: *id,
                display: None,
                ref_: None,
            })
            .collect();
        let group = pg
            .create_group(GroupInput {
                external_id: rng.random_bool(0.5).then(|| format!("G-{i}")),
                display_name: team.to_string(),
                gid_number: None,
                members,
            })
            .await
            .unwrap();
        world.group_names.push(team.to_string());
        world.group_ids.push(group.id);
    }
    world
}

/// Un nom existant, un préfixe ou un fragment, ou une valeur absente.
fn text_value(rng: &mut StdRng, names: &[String]) -> String {
    let name = &names[rng.random_range(0..names.len())];
    let raw = match rng.random_range(0..4) {
        0 => name.clone(),
        1 => prefix(rng, name),
        2 => fragment(rng, name),
        _ => "absent".to_string(),
    };
    shuffle_case(rng, &raw)
}

fn some_id(rng: &mut StdRng, ids: &[Uuid]) -> Uuid {
    if rng.random_bool(0.9) {
        ids[rng.random_range(0..ids.len())]
    } else {
        Uuid::new_v4()
    }
}

fn text_op(rng: &mut StdRng) -> &'static str {
    pick(rng, &["eq", "sw", "co"])
}

fn user_leaf(rng: &mut StdRng, w: &World) -> String {
    match rng.random_range(0..16) {
        0..=2 => format!(
            "userName {} \"{}\"",
            text_op(rng),
            text_value(rng, &w.user_names)
        ),
        3 => format!("id eq \"{}\"", some_id(rng, &w.user_ids)),
        4 => format!("groups.value eq \"{}\"", some_id(rng, &w.group_ids)),
        5 => format!("manager.value eq \"{}\"", some_id(rng, &w.user_ids)),
        6 => format!("active eq {}", rng.random_bool(0.5)),
        7 => format!(
            "emails.type eq \"{}\"",
            pick(rng, &["work", "HOME", "other"])
        ),
        8 => format!("emails[type eq \"{}\"]", pick(rng, &["Work", "home"])),
        9 => format!(
            "emails[type eq \"work\" or primary eq {}].value {} \"{}\"",
            rng.random_bool(0.5),
            text_op(rng),
            pick(rng, &["corp", "HOME", "alice", "é"])
        ),
        10 => format!(
            "department {} \"{}\"",
            text_op(rng),
            mixed(rng, DEPARTMENTS)
        ),
        11 => format!(
            "displayName {} \"{}\"",
            text_op(rng),
            mixed(rng, &["display", "ÉLISE", "zoé d"])
        ),
        12 => format!(
            "externalId {} \"{}\"",
            text_op(rng),
            pick(rng, &["Ext-1", "ext-1", "Ext"])
        ),
        13 => format!("name.familyName {} \"{}\"", text_op(rng), mixed(rng, STEMS)),
        14 => format!("employeeNumber sw \"{}\"", pick(rng, &["E-1", "e-1"])),
        // Filtres refusés : les deux chemins doivent dire `Invalid`.
        _ => pick(
            rng,
            &[
                "active eq \"true\"",
                "id sw \"abc\"",
                "groups.value eq \"pas-un-uuid\"",
                "emails.nope eq \"x\"",
                "userName eq true",
            ],
        )
        .to_string(),
    }
}

fn group_leaf(rng: &mut StdRng, w: &World) -> String {
    match rng.random_range(0..9) {
        0..=2 => format!(
            "displayName {} \"{}\"",
            text_op(rng),
            text_value(rng, &w.group_names)
        ),
        3 => format!("id eq \"{}\"", some_id(rng, &w.group_ids)),
        4 | 5 => format!("members.value eq \"{}\"", some_id(rng, &w.user_ids)),
        6 => format!("members[value eq \"{}\"]", some_id(rng, &w.user_ids)),
        7 => format!(
            "externalId {} \"{}\"",
            text_op(rng),
            pick(rng, &["G-1", "g-1", "G"])
        ),
        _ => pick(
            rng,
            &[
                "members.value sw \"a\"",
                "displayName eq false",
                "members.display eq \"x\"",
            ],
        )
        .to_string(),
    }
}

fn compose(rng: &mut StdRng, depth: u32, leaf: &dyn Fn(&mut StdRng) -> String) -> String {
    if depth == 0 || rng.random_bool(0.4) {
        return leaf(rng);
    }
    let op = pick(rng, &["and", "or"]);
    let a = compose(rng, depth - 1, leaf);
    let b = compose(rng, depth - 1, leaf);
    format!("({a}) {op} ({b})")
}

fn random_page(rng: &mut StdRng) -> PageReq {
    PageReq::new(
        rng.random_range(1..=6),
        [0, 1, 3, 100][rng.random_range(0..4)],
    )
}

fn same_outcome<T: PartialEq + std::fmt::Debug>(
    what: &str,
    ram: Result<Page<T>, DirectoryError>,
    sql: Result<Page<T>, DirectoryError>,
) -> bool {
    match (ram, sql) {
        (Ok(a), Ok(b)) => {
            assert_eq!(a.total_results, b.total_results, "{what}");
            assert_eq!(a.items, b.items, "{what}");
            true
        }
        (Err(DirectoryError::Invalid(_)), Err(DirectoryError::Invalid(_))) => false,
        (a, b) => panic!("{what} : RAM {a:?}, SQL {b:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn le_filtrage_en_ram_rend_les_memes_pages_que_postgresql() {
    let seed = std::env::var("CACHE_FILTER_SEED")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0x5C1A_F17E_u64);
    let mut rng = StdRng::seed_from_u64(seed);
    let pool = fresh_pool().await;
    let pg = PgDirectory::new(pool.clone());
    let world = populate(&pg, &mut rng).await;
    let cache = CachedDirectory::load(PgDirectory::new(pool)).await.unwrap();

    let mut accepted = 0;
    let mut non_empty = 0;
    for i in 0..400 {
        let text = compose(&mut rng, 3, &|r| user_leaf(r, &world));
        let filter = parse_filter(&text).unwrap_or_else(|e| panic!("{text} : {e:?}"));
        let page = random_page(&mut rng);
        let what = format!("graine {seed}, utilisateurs n°{i} : {text} ({page:?})");
        let ram = cache.list_users_filtered(&filter, page).await;
        let sql = pg.list_users_filtered(&filter, page).await;
        if let Ok(p) = &sql
            && p.total_results > 0
        {
            non_empty += 1;
        }
        accepted += usize::from(same_outcome(&what, ram, sql));
    }
    for i in 0..300 {
        let text = compose(&mut rng, 3, &|r| group_leaf(r, &world));
        let filter = parse_filter(&text).unwrap_or_else(|e| panic!("{text} : {e:?}"));
        let page = random_page(&mut rng);
        let what = format!("graine {seed}, groupes n°{i} : {text} ({page:?})");
        let ram = cache.list_groups_filtered(&filter, page).await;
        let sql = pg.list_groups_filtered(&filter, page).await;
        if let Ok(p) = &sql
            && p.total_results > 0
        {
            non_empty += 1;
        }
        accepted += usize::from(same_outcome(&what, ram, sql));
    }
    // Le générateur doit produire assez de filtres valides et non vides
    // pour que la comparaison porte sur quelque chose.
    assert!(accepted > 350, "{accepted} filtres acceptés sur 700");
    assert!(non_empty > 200, "{non_empty} filtres non vides sur 700");
}
