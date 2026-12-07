//! Tests d'intégration de l'adapter PostgreSQL du `Directory`, en lecture
//! seule contre la base de dev seedée (voir `migrations/0002_seed_dev.sql`).
//!
//! Les tests ne font aucune hypothèse sur un total exact : les totaux sont
//! comparés à un `COUNT(*)` exécuté dans le test, et les faits ciblés
//! proviennent du seed (alice/bob/carol, engineering/sales).

use ldap_scim_core::directory::{Directory, PageReq, PgDirectory};
use ldap_scim_core::model::{Email, EnterpriseUser, GroupRef, Name};
use sqlx::PgPool;
use uuid::Uuid;

const DATABASE_URL: &str = concat!(
    "postgresql://ldap_scim:ldap_scim@",
    env!("LDAP_SCIM_TEST_PG"),
    "/ldap_scim"
);

async fn pool() -> PgPool {
    PgPool::connect(DATABASE_URL)
        .await
        .expect("PostgreSQL doit être joignable sur LDAP_SCIM_TEST_PG (défaut localhost:55432)")
}

async fn count_users(pool: &PgPool) -> i64 {
    let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM users")
        .fetch_one(pool)
        .await
        .unwrap();
    n
}

#[tokio::test]
async fn list_users_page_1_est_rangee_par_user_name_avec_le_total_exact() {
    let pool = pool().await;
    let dir = PgDirectory::new(pool.clone());
    let total = count_users(&pool).await;

    let page = dir.list_users(PageReq::new(1, 100)).await.unwrap();

    assert_eq!(page.total_results, total, "totalResults = COUNT(*) en base");
    let names: Vec<&str> = page.items.iter().map(|u| u.user_name.as_str()).collect();
    let mut sorted = names.clone();
    sorted.sort();
    assert_eq!(names, sorted, "ordre stable par user_name");
    // Faits du seed : alice, bob et carol existent.
    for expected in ["alice", "bob", "carol"] {
        assert!(
            names.contains(&expected),
            "{expected} doit apparaître, trouvé : {names:?}"
        );
    }
}

#[tokio::test]
async fn list_users_start_index_zero_est_traite_comme_page_1() {
    let pool = pool().await;
    let dir = PgDirectory::new(pool.clone());
    let total = count_users(&pool).await;

    let page = dir.list_users(PageReq::new(0, 2)).await.unwrap();

    assert_eq!(page.total_results, total);
    assert_eq!(page.items.len(), 2);
    // Même page que start_index = 1 : les deux premiers par user_name.
    let reference = dir.list_users(PageReq::new(1, 2)).await.unwrap();
    let names: Vec<&str> = page.items.iter().map(|u| u.user_name.as_str()).collect();
    let expected: Vec<&str> = reference
        .items
        .iter()
        .map(|u| u.user_name.as_str())
        .collect();
    assert_eq!(names, expected);
}

#[tokio::test]
async fn list_users_count_zero_renvoie_aucun_item_mais_le_total_exact() {
    let pool = pool().await;
    let dir = PgDirectory::new(pool.clone());
    let total = count_users(&pool).await;

    let page = dir.list_users(PageReq::new(1, 0)).await.unwrap();

    assert!(page.items.is_empty(), "count = 0 => aucun item");
    assert_eq!(page.total_results, total, "totalResults reste calculé");
}

#[tokio::test]
async fn list_users_page_au_dela_de_la_fin_renvoie_vide_avec_le_total() {
    let pool = pool().await;
    let dir = PgDirectory::new(pool.clone());
    let total = count_users(&pool).await;

    let page = dir
        .list_users(PageReq::new(total + 1000, 10))
        .await
        .unwrap();

    assert!(page.items.is_empty());
    assert_eq!(page.total_results, total);
}

#[tokio::test]
async fn list_users_page_2_ne_repete_rien() {
    let pool = pool().await;
    let dir = PgDirectory::new(pool.clone());
    let total = count_users(&pool).await;
    // Si la base ne contient qu'un utilisateur, tout tenir sur une page.
    if total < 2 {
        return;
    }

    let p1 = dir.list_users(PageReq::new(1, 1)).await.unwrap();
    let p2 = dir.list_users(PageReq::new(2, 1)).await.unwrap();

    assert_eq!(p1.items.len(), 1);
    assert_eq!(p2.items.len(), 1);
    assert_ne!(p1.items[0].id, p2.items[0].id, "la page 2 avance d'un item");
    assert!(
        p1.items[0].user_name < p2.items[0].user_name,
        "ordre stable par user_name entre les pages"
    );
}

const ALICE_ID: Uuid = Uuid::from_u128(0x11111111_1111_1111_1111_111111111111);
const BOB_ID: Uuid = Uuid::from_u128(0x22222222_2222_2222_2222_222222222222);
const CAROL_ID: Uuid = Uuid::from_u128(0x33333333_3333_3333_3333_333333333333);
const ENGINEERING_ID: Uuid = Uuid::from_u128(0xaaaa1111_1111_1111_1111_111111111111);

#[tokio::test]
async fn get_user_alice_charge_le_mapping_complet_et_ses_groupes() {
    let pool = pool().await;
    let dir = PgDirectory::new(pool.clone());

    let alice = dir
        .get_user(ALICE_ID)
        .await
        .unwrap()
        .expect("alice est seedée");

    assert_eq!(alice.user_name, "alice");
    assert_eq!(alice.display_name.as_deref(), Some("Alice Martin"));
    assert_eq!(
        alice.name,
        Some(Name {
            formatted: Some("Alice Martin".into()),
            family_name: Some("Martin".into()),
            given_name: Some("Alice".into()),
        })
    );
    assert_eq!(
        alice.emails,
        vec![Email {
            value: "alice@example.org".into(),
            email_type: Some("work".into()),
            primary: Some(true),
        }]
    );
    assert!(alice.active);
    assert_eq!(
        alice.enterprise,
        Some(EnterpriseUser {
            employee_number: Some("E0001".into()),
            department: Some("Engineering".into()),
            manager: None,
        })
    );
    assert_eq!(alice.meta.resource_type, "User");
    assert!(alice.meta.location.is_none(), "la vue remplit location");

    // Faits du seed : alice appartient au groupe engineering.
    assert_eq!(
        alice.groups,
        vec![GroupRef {
            value: ENGINEERING_ID,
            display: Some("engineering".into()),
            ref_: None,
        }]
    );
}

#[tokio::test]
async fn get_user_inconnu_renvoie_none() {
    let dir = PgDirectory::new(pool().await);
    let unknown = Uuid::new_v4();
    assert!(dir.get_user(unknown).await.unwrap().is_none());
}

#[tokio::test]
async fn get_user_carol_sans_emails_name_partiel_et_inactive() {
    let pool = pool().await;
    let dir = PgDirectory::new(pool.clone());

    let carol = dir
        .get_user(CAROL_ID)
        .await
        .unwrap()
        .expect("carol est seedée");

    assert!(!carol.active, "carol est inactive dans le seed");
    assert!(
        carol.emails.is_empty(),
        "carol n'a aucun email (jsonb '[]')"
    );
    // formatted_name NULL, family/given renseignés : name reste présent,
    // avec formatted = None.
    assert_eq!(
        carol.name,
        Some(Name {
            formatted: None,
            family_name: Some("N/A".into()),
            given_name: Some("Carol".into()),
        })
    );
    // Aucun champ enterprise en base : extension entière absente (RFC 7643 §2.5).
    assert_eq!(carol.enterprise, None);

    // Groupes de carol : comparés à la vérité en base (lecture seule,
    // aucune hypothèse sur un total exact). Le seed la met dans « sales ».
    let expected: Vec<Uuid> = sqlx::query_scalar(
        "SELECT g.id FROM memberships m JOIN groups g ON g.id = m.group_id \
         WHERE m.user_id = $1 ORDER BY g.display_name",
    )
    .bind(CAROL_ID)
    .fetch_all(&pool)
    .await
    .unwrap();
    let got: Vec<Uuid> = carol.groups.iter().map(|g| g.value).collect();
    assert_eq!(got, expected);
}

#[tokio::test]
async fn get_user_bob_a_deux_emails() {
    let dir = PgDirectory::new(pool().await);

    let bob = dir.get_user(BOB_ID).await.unwrap().expect("bob est seedé");

    assert_eq!(bob.emails.len(), 2, "bob a deux emails dans le seed");
    assert_eq!(bob.emails[0].value, "bob@example.org");
    assert_eq!(bob.emails[0].email_type.as_deref(), Some("work"));
    assert_eq!(bob.emails[1].value, "bob.perso@example.org");
    assert_eq!(bob.emails[1].email_type.as_deref(), Some("home"));
    assert_eq!(bob.emails[0].primary, None, "aucun primary dans le seed");
}

#[tokio::test]
async fn list_groups_est_rangee_par_display_name_avec_le_total_exact() {
    let pool = pool().await;
    let dir = PgDirectory::new(pool.clone());
    let (total,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM groups")
        .fetch_one(&pool)
        .await
        .unwrap();

    let page = dir.list_groups(PageReq::new(1, 100)).await.unwrap();

    assert_eq!(page.total_results, total);
    let names: Vec<&str> = page.items.iter().map(|g| g.display_name.as_str()).collect();
    let mut sorted = names.clone();
    sorted.sort();
    assert_eq!(names, sorted, "ordre stable par display_name");
    for expected in ["engineering", "sales"] {
        assert!(names.contains(&expected), "{expected} doit apparaître");
    }
}

#[tokio::test]
async fn get_group_engineering_charge_ses_membres_avec_user_name_en_display() {
    let dir = PgDirectory::new(pool().await);

    let engineering = dir
        .get_group(ENGINEERING_ID)
        .await
        .unwrap()
        .expect("engineering est seedé");

    assert_eq!(engineering.display_name, "engineering");
    assert_eq!(engineering.meta.resource_type, "Group");
    assert!(engineering.meta.location.is_none());

    let mut members: Vec<(Uuid, Option<&str>)> = engineering
        .members
        .iter()
        .map(|m| (m.value, m.display.as_deref()))
        .collect();
    members.sort();
    let expected = vec![(ALICE_ID, Some("alice")), (BOB_ID, Some("bob"))];
    assert_eq!(
        members, expected,
        "value = id utilisateur, display = user_name"
    );
}

#[tokio::test]
async fn get_group_inconnu_renvoie_none() {
    let dir = PgDirectory::new(pool().await);
    assert!(dir.get_group(Uuid::new_v4()).await.unwrap().is_none());
}

#[tokio::test]
async fn list_users_charge_les_groupes_de_chaque_utilisateur() {
    let dir = PgDirectory::new(pool().await);

    let page = dir.list_users(PageReq::new(1, 100)).await.unwrap();

    let alice = page
        .items
        .iter()
        .find(|u| u.id == ALICE_ID)
        .expect("alice dans la page");
    assert_eq!(
        alice.groups,
        vec![GroupRef {
            value: ENGINEERING_ID,
            display: Some("engineering".into()),
            ref_: None,
        }],
        "un attribut groups omis voudrait dire « non assigné » (RFC 7643 §2.5)"
    );
    let carol = page
        .items
        .iter()
        .find(|u| u.id == CAROL_ID)
        .expect("carol dans la page");
    assert!(
        carol
            .groups
            .iter()
            .any(|g| g.display.as_deref() == Some("sales")),
        "carol est dans sales d'après le seed"
    );
}

#[tokio::test]
async fn list_groups_charge_les_membres_de_chaque_groupe() {
    let dir = PgDirectory::new(pool().await);

    let page = dir.list_groups(PageReq::new(1, 100)).await.unwrap();

    let engineering = page
        .items
        .iter()
        .find(|g| g.id == ENGINEERING_ID)
        .expect("engineering dans la page");
    let mut members: Vec<Uuid> = engineering.members.iter().map(|m| m.value).collect();
    members.sort();
    assert_eq!(members, vec![ALICE_ID, BOB_ID]);
}

#[tokio::test]
async fn list_users_filtered_user_name_eq_insensible_a_la_casse() {
    let dir = PgDirectory::new(pool().await);
    let filter = ldap_scim_core::filter::parse_filter(r#"userName eq "ALICE""#).unwrap();

    let page = dir
        .list_users_filtered(&filter, PageReq::new(1, 100))
        .await
        .unwrap();

    assert_eq!(page.total_results, 1);
    assert_eq!(page.items[0].user_name, "alice");
}

#[tokio::test]
async fn list_groups_filtered_members_value_eq() {
    let dir = PgDirectory::new(pool().await);
    // alice ∈ engineering : le filtre par membre renvoie engineering mais pas sales.
    let filter =
        ldap_scim_core::filter::parse_filter(&format!(r#"members.value eq "{ALICE_ID}""#)).unwrap();

    let page = dir
        .list_groups_filtered(&filter, PageReq::new(1, 100))
        .await
        .unwrap();

    assert_eq!(page.total_results, 1);
    assert_eq!(page.items[0].display_name, "engineering");
}
