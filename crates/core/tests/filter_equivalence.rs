//! Tests d'équivalence FILTRES anti-divergence (Core).
//!
//! Sur des fixtures identiques (emails work/home, actifs/inactifs,
//! groupes avec membres), chaque filtre de la liste blanche — et les
//! composés `and`/`or`, `valuePath` — doit donner LE MÊME ensemble
//! d'utilisateurs via `PgDirectory::list_users_filtered` (SQL compilé)
//! et via le fake (`filter::eval`). Les `id` étant propres à chaque
//! adapter, la comparaison se fait sur les `userName`/`displayName` (les
//! filtres dépendants des UUID sont construits avec les ids de CHAQUE
//! adapter). Divergence SQL/eval → test rouge.
//!
//! Les filtres invalides doivent être refusés IDENTIQUEMENT (même
//! variante `DirectoryError::Invalid`) par les deux chemins.

use ldap_scim_core::directory::{Directory, PageReq, PgDirectory};
use ldap_scim_core::error::DirectoryError;
use ldap_scim_core::filter::parse_filter;
use ldap_scim_core::memory::InMemoryDirectory;
use ldap_scim_core::model::{Email, GroupInput, MemberRef, UserInput};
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
    "/ldap_scim_equiv"
);

static INIT: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();

async fn setup() {
    INIT.get_or_init(|| async {
        let admin = PgPool::connect(DEV_URL).await.expect(
            "PostgreSQL doit être joignable sur LDAP_SCIM_TEST_PG (défaut localhost:55432)",
        );
        let _ = sqlx::query("CREATE DATABASE ldap_scim_equiv")
            .execute(&admin)
            .await;
        admin.close().await;
        let pool = PgPool::connect(TEST_URL)
            .await
            .expect("connexion à ldap_scim_equiv");
        sqlx::migrate!("../../migrations")
            .run(&pool)
            .await
            .expect("migrations sur ldap_scim_equiv");
        for sql in [
            "SELECT setval('uid_number_seq', (SELECT COALESCE(MAX(uid_number), 1) FROM users))",
            "SELECT setval('gid_number_seq', (SELECT COALESCE(MAX(gid_number), 1) FROM groups))",
        ] {
            let _: (i64,) = sqlx::query_as(sql).fetch_one(&pool).await.unwrap();
        }
        pool.close().await;
    })
    .await;
}

// ---------------------------------------------------------------- fixtures

/// Ids d'une instance de fixture (propres à l'adapter qui l'a créée).
#[derive(Clone, Copy)]
struct Fix {
    alice: Uuid,
    bob: Uuid,
    carol: Uuid,
    dave: Uuid,
    eng: Uuid,
    sales: Uuid,
}

/// Peuple un adapter avec les fixtures ISOMORPHES (mêmes noms, mêmes
/// valeurs ; ids distincts par adapter). Retourne les ids locaux.
async fn populate<D: Directory>(dir: &D, s: &str) -> Fix {
    let user = |name: String, active: Option<bool>, emails: Vec<Email>| UserInput {
        external_id: Some(format!("ext-{name}")),
        user_name: name,
        name: None,
        display_name: None,
        emails,
        active,
        password: None,
        imported_hash: None,
        posix: None,
        enterprise: None,
    };
    // dave : manager d'alice, sans email.
    let dave = dir
        .create_user(user(format!("dave-{s}"), None, vec![]))
        .await
        .unwrap();
    // alice : active, emails work (primaire) + home, entreprise complète.
    let alice = dir
        .create_user(UserInput {
            external_id: Some(format!("ext-alice-{s}")),
            user_name: format!("alice-{s}"),
            name: Some(ldap_scim_core::model::Name {
                formatted: Some(format!("Alice Formatted {s}")),
                family_name: Some("Doe".into()),
                given_name: Some("Alice".into()),
            }),
            display_name: Some(format!("Alice Display {s}")),
            emails: vec![
                Email {
                    value: format!("alice-{s}@corp.example"),
                    email_type: Some("work".into()),
                    primary: Some(true),
                },
                Email {
                    value: format!("alice-{s}@home.example"),
                    email_type: Some("home".into()),
                    primary: None,
                },
            ],
            active: Some(true),
            password: None,
            imported_hash: None,
            posix: None,
            enterprise: Some(ldap_scim_core::model::EnterpriseUser {
                employee_number: Some(format!("E-42-{s}")),
                department: Some("Engineering".into()),
                manager: Some(ldap_scim_core::model::ManagerRef {
                    value: dave.id,
                    display: None,
                }),
            }),
        })
        .await
        .unwrap();
    // bob : INACTIF, un seul email work non primaire.
    let bob = dir
        .create_user(UserInput {
            external_id: Some(format!("ext-bob-{s}")),
            user_name: format!("bob-{s}"),
            display_name: Some(format!("Bob Display {s}")),
            emails: vec![Email {
                value: format!("bob-{s}@corp.example"),
                email_type: Some("work".into()),
                primary: Some(false),
            }],
            active: Some(false),
            ..Default::default()
        })
        .await
        .unwrap();
    // carol : active, AUCUN email.
    let carol = dir
        .create_user(user(format!("carol-{s}"), Some(true), vec![]))
        .await
        .unwrap();

    let group = |name: String, members: Vec<Uuid>| GroupInput {
        external_id: Some(format!("ext-{name}")),
        display_name: name,
        gid_number: None,
        members: members
            .into_iter()
            .map(|value| MemberRef {
                value,
                display: None,
                ref_: None,
            })
            .collect(),
    };
    let eng = dir
        .create_group(group(format!("engineering-{s}"), vec![alice.id, dave.id]))
        .await
        .unwrap();
    let sales = dir
        .create_group(group(format!("sales-{s}"), vec![carol.id]))
        .await
        .unwrap();

    Fix {
        alice: alice.id,
        bob: bob.id,
        carol: carol.id,
        dave: dave.id,
        eng: eng.id,
        sales: sales.id,
    }
}

fn page() -> PageReq {
    PageReq {
        start_index: 1,
        count: 100,
    }
}

/// Compare les réponses des deux adapters pour un filtre : soit les deux
/// renvoient les mêmes noms (bornés au suffixe du run : la base pg est
/// partagée entre les exécutions, le fake repart vide à chaque run), soit
/// les deux refusent en `Invalid`.
async fn assert_users_equiv(
    pg: &PgDirectory,
    fake: &InMemoryDirectory,
    s: &str,
    pg_filter: &str,
    fake_filter: &str,
) {
    let pg_f = parse_filter(pg_filter).expect("filtre pg parsable");
    let fake_f = parse_filter(fake_filter).expect("filtre fake parsable");
    // La base pg est partagée entre les exécutions : elle accumule les
    // fixtures des runs précédents. On consomme donc TOUTES les pages SQL
    // (sinon, au-delà de 100 users, la première page omet les fixtures du
    // run courant alors que le fake, vide au départ, les renvoie toutes).
    let mut pg_items = Vec::new();
    let mut pg_err = None;
    let mut start = 1i64;
    loop {
        match pg
            .list_users_filtered(
                &pg_f,
                PageReq {
                    start_index: start,
                    count: 100,
                },
            )
            .await
        {
            Ok(p) => {
                let n = p.items.len() as i64;
                pg_items.extend(p.items);
                if n == 0 || start + n > p.total_results {
                    break;
                }
                start += n;
            }
            Err(e) => {
                pg_err = Some(e);
                break;
            }
        }
    }
    match (pg_err, fake.list_users_filtered(&fake_f, page()).await) {
        (None, Ok(b)) => {
            // Seuls les fixtures de CE run doivent s'accorder.
            let mut na: Vec<_> = pg_items
                .iter()
                .filter(|u| u.user_name.ends_with(s))
                .map(|u| u.user_name.clone())
                .collect();
            let mut nb: Vec<_> = b
                .items
                .iter()
                .filter(|u| u.user_name.ends_with(s))
                .map(|u| u.user_name.clone())
                .collect();
            na.sort();
            nb.sort();
            assert_eq!(na, nb, "divergence SQL/eval pour {pg_filter}");
        }
        (Some(DirectoryError::Invalid(_)), Err(DirectoryError::Invalid(_))) => {}
        (a, b) => panic!("divergence d'issue pour {pg_filter} : pg={a:?} fake={b:?}"),
    }
}

async fn assert_groups_equiv(
    pg: &PgDirectory,
    fake: &InMemoryDirectory,
    s: &str,
    pg_filter: &str,
    fake_filter: &str,
) {
    let pg_f = parse_filter(pg_filter).expect("filtre pg parsable");
    let fake_f = parse_filter(fake_filter).expect("filtre fake parsable");
    // Même raison que assert_users_equiv : paginer tout le côté SQL.
    let mut pg_items = Vec::new();
    let mut pg_err = None;
    let mut start = 1i64;
    loop {
        match pg
            .list_groups_filtered(
                &pg_f,
                PageReq {
                    start_index: start,
                    count: 100,
                },
            )
            .await
        {
            Ok(p) => {
                let n = p.items.len() as i64;
                pg_items.extend(p.items);
                if n == 0 || start + n > p.total_results {
                    break;
                }
                start += n;
            }
            Err(e) => {
                pg_err = Some(e);
                break;
            }
        }
    }
    match (pg_err, fake.list_groups_filtered(&fake_f, page()).await) {
        (None, Ok(b)) => {
            let mut na: Vec<_> = pg_items
                .iter()
                .filter(|g| g.display_name.ends_with(s))
                .map(|g| g.display_name.clone())
                .collect();
            let mut nb: Vec<_> = b
                .items
                .iter()
                .filter(|g| g.display_name.ends_with(s))
                .map(|g| g.display_name.clone())
                .collect();
            na.sort();
            nb.sort();
            assert_eq!(na, nb, "divergence SQL/eval pour {pg_filter}");
        }
        (Some(DirectoryError::Invalid(_)), Err(DirectoryError::Invalid(_))) => {}
        (a, b) => panic!("divergence d'issue pour {pg_filter} : pg={a:?} fake={b:?}"),
    }
}

// ------------------------------------------------------------------ tests

/// Toute la liste blanche des attributs User (+ composés), SQL vs eval.
#[tokio::test]
async fn filtres_users_liste_blanche() {
    setup().await;
    let s = Uuid::new_v4().simple().to_string();
    let pg = PgDirectory::new(PgPool::connect(TEST_URL).await.unwrap());
    let fake = InMemoryDirectory::new();
    let pfix = populate(&pg, &s).await;
    let ffix = populate(&fake, &s).await;

    // (filtre pour pg, filtre pour le fake) — identiques sauf UUIDs.
    let cases: Vec<(String, String)> = vec![
        // ---- caseIgnore : eq / co / sw sans la casse
        (
            format!(r#"userName eq "ALICE-{s}""#),
            format!(r#"userName eq "ALICE-{s}""#),
        ),
        (
            format!(r#"userName co "ICE-{s}""#),
            format!(r#"userName co "ICE-{s}""#),
        ),
        (
            r#"userName sw "AL""#.to_string(),
            r#"userName sw "AL""#.to_string(),
        ),
        (
            r#"userName sw "zzz""#.to_string(),
            r#"userName sw "zzz""#.to_string(),
        ),
        // ---- caseExact : externalId / employeeNumber binaires
        (
            format!(r#"externalId eq "ext-alice-{s}""#),
            format!(r#"externalId eq "ext-alice-{s}""#),
        ),
        (
            format!(r#"externalId eq "EXT-ALICE-{s}""#),
            format!(r#"externalId eq "EXT-ALICE-{s}""#),
        ),
        (
            r#"externalId co "alice""#.to_string(),
            r#"externalId co "alice""#.to_string(),
        ),
        (
            format!(r#"employeeNumber eq "E-42-{s}""#),
            format!(r#"employeeNumber eq "E-42-{s}""#),
        ),
        (
            format!(r#"employeeNumber eq "e-42-{s}""#),
            format!(r#"employeeNumber eq "e-42-{s}""#),
        ),
        // ---- booléens
        (r#"active eq true"#.into(), r#"active eq true"#.into()),
        (r#"active eq false"#.into(), r#"active eq false"#.into()),
        // ---- champs texte
        (
            format!(r#"displayName eq "alice display {s}""#),
            format!(r#"displayName eq "alice display {s}""#),
        ),
        (
            r#"displayName co "DISPLAY""#.to_string(),
            r#"displayName co "DISPLAY""#.to_string(),
        ),
        (
            r#"name.formatted sw "Alice""#.to_string(),
            r#"name.formatted sw "Alice""#.to_string(),
        ),
        (
            r#"name.givenName co "li""#.to_string(),
            r#"name.givenName co "li""#.to_string(),
        ),
        (
            r#"name.familyName eq "doe""#.into(),
            r#"name.familyName eq "doe""#.into(),
        ),
        (
            r#"department eq "engineering""#.to_string(),
            r#"department eq "engineering""#.to_string(),
        ),
        (
            r#"department sw "ENG""#.to_string(),
            r#"department sw "ENG""#.to_string(),
        ),
        // ---- emails : EXISTS autonomes (éléments indépendants)
        (
            r#"emails.value co "CORP""#.into(),
            r#"emails.value co "CORP""#.into(),
        ),
        (
            r#"emails.type eq "work""#.into(),
            r#"emails.type eq "work""#.into(),
        ),
        (
            r#"emails.type eq "home""#.into(),
            r#"emails.type eq "home""#.into(),
        ),
        (
            r#"emails.primary eq true"#.into(),
            r#"emails.primary eq true"#.into(),
        ),
        (
            r#"emails.primary eq false"#.into(),
            r#"emails.primary eq false"#.into(),
        ),
        // ---- valuePath : TOUTES les conditions sur le MÊME élément
        (
            format!(r#"emails[type eq "work"].value sw "alice-{s}""#),
            format!(r#"emails[type eq "work"].value sw "alice-{s}""#),
        ),
        (
            r#"emails[type eq "work"].primary eq true"#.into(),
            r#"emails[type eq "work"].primary eq true"#.into(),
        ),
        (
            r#"emails[type eq "home"].value co "corp""#.into(),
            r#"emails[type eq "home"].value co "corp""#.into(),
        ),
        (
            r#"emails[type eq "work" and emails.primary eq true].value co "corp""#.into(),
            r#"emails[type eq "work" and emails.primary eq true].value co "corp""#.into(),
        ),
        // ---- valuePath nu (marqueur d'existence)
        (
            r#"emails[type eq "home"] eq true"#.into(),
            r#"emails[type eq "home"] eq true"#.into(),
        ),
        // ---- groups.value (appartenance réelle)
        (
            format!(r#"groups.value eq "{}""#, pfix.eng),
            format!(r#"groups.value eq "{}""#, ffix.eng),
        ),
        // ---- UUIDs : id et manager.value
        (
            format!(r#"id eq "{}""#, pfix.alice),
            format!(r#"id eq "{}""#, ffix.alice),
        ),
        (
            format!(r#"id eq "{}""#, pfix.bob),
            format!(r#"id eq "{}""#, ffix.bob),
        ),
        (
            format!(r#"manager.value eq "{}""#, pfix.dave),
            format!(r#"manager.value eq "{}""#, ffix.dave),
        ),
        // ---- composés and/or + précédence (and > or)
        (
            r#"userName sw "a" and active eq true"#.into(),
            r#"userName sw "a" and active eq true"#.into(),
        ),
        (
            format!(r#"userName eq "bob-{s}" or userName eq "carol-{s}""#),
            format!(r#"userName eq "bob-{s}" or userName eq "carol-{s}""#),
        ),
        // précédence : a... OU (b... ET actif) → alice seulement.
        (
            r#"userName sw "a" or userName sw "b" and active eq true"#.to_string(),
            r#"userName sw "a" or userName sw "b" and active eq true"#.to_string(),
        ),
        // parenthèses : (a OU b) ET actif → alice et (bob inactif exclu).
        (
            r#"(userName sw "a" or userName sw "b") and active eq true"#.to_string(),
            r#"(userName sw "a" or userName sw "b") and active eq true"#.to_string(),
        ),
    ];

    for (pf, ff) in cases {
        assert_users_equiv(&pg, &fake, &s, &pf, &ff).await;
    }
}

/// Liste blanche des groupes (+ membres, composés), SQL vs eval.
#[tokio::test]
async fn filtres_groups_liste_blanche() {
    setup().await;
    let s = Uuid::new_v4().simple().to_string();
    let pg = PgDirectory::new(PgPool::connect(TEST_URL).await.unwrap());
    let fake = InMemoryDirectory::new();
    let pfix = populate(&pg, &s).await;
    let ffix = populate(&fake, &s).await;

    let cases: Vec<(String, String)> = vec![
        (
            format!(r#"displayName eq "ENGINEERING-{s}""#),
            format!(r#"displayName eq "ENGINEERING-{s}""#),
        ),
        (
            r#"displayName co "GINEER""#.into(),
            r#"displayName co "GINEER""#.into(),
        ),
        (
            r#"displayName sw "sales""#.into(),
            r#"displayName sw "sales""#.into(),
        ),
        (
            format!(r#"externalId eq "ext-engineering-{s}""#),
            format!(r#"externalId eq "ext-engineering-{s}""#),
        ),
        (
            format!(r#"externalId eq "EXT-ENGINEERING-{s}""#),
            format!(r#"externalId eq "EXT-ENGINEERING-{s}""#),
        ),
        // members.value : existence autonome
        (
            format!(r#"members.value eq "{}""#, pfix.alice),
            format!(r#"members.value eq "{}""#, ffix.alice),
        ),
        // valuePath nu sur members (marqueur d'existence)
        (
            format!(r#"members[value eq "{}"] eq true"#, pfix.carol),
            format!(r#"members[value eq "{}"] eq true"#, ffix.carol),
        ),
        (
            format!(r#"id eq "{}""#, pfix.sales),
            format!(r#"id eq "{}""#, ffix.sales),
        ),
        (
            r#"displayName sw "e" and externalId co "engineering""#.to_string(),
            r#"displayName sw "e" and externalId co "engineering""#.to_string(),
        ),
    ];

    for (pf, ff) in cases {
        assert_groups_equiv(&pg, &fake, &s, &pf, &ff).await;
    }
}

/// Filtres invalides : même refus `Invalid` des deux côtés (attribut
/// inconnu, type impossible, valuePath interdit, sous-attribut inconnu).
#[tokio::test]
async fn filtres_invalides_refuses_identiquement() {
    setup().await;
    let s = Uuid::new_v4().simple().to_string();
    let pg = PgDirectory::new(PgPool::connect(TEST_URL).await.unwrap());
    let fake = InMemoryDirectory::new();
    let _ = populate(&pg, &s).await;
    let _ = populate(&fake, &s).await;

    for filter in [
        r#"unknownAttr eq "x""#,
        r#"userName co true"#,
        r#"active co true"#,
        r#"active eq "true""#,
        r#"active eq "yes""#,
        r#"emails eq "x""#,
        r#"name eq "x""#,
        r#"emails.unknownSub eq "x""#,
        r#"members.value eq "x""#, // members n'existe pas côté User
        r#"userName[type eq "work"] eq true"#,
        r#"groups.type eq "x""#,
        r#"emails[type eq "work"].unknown eq true"#,
        r#"department eq 42"#,
    ] {
        let f = parse_filter(filter).expect("parsable");
        let a = pg.list_users_filtered(&f, page()).await;
        let b = fake.list_users_filtered(&f, page()).await;
        match (&a, &b) {
            (Err(DirectoryError::Invalid(_)), Err(DirectoryError::Invalid(_))) => {}
            _ => panic!("divergence de refus pour {filter} : pg={a:?} fake={b:?}"),
        }
    }
}
