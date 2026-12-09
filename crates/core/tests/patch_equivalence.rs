//! Tests d'équivalence PATCH anti-divergence (Core).
//!
//! Pour une série d'opérations PATCH représentatives, le résultat via le
//! fake (`ldap_scim_core::memory`) et via `PgDirectory` (base dédiée
//! `ldap_scim_equiv`) doit être ÉGAL champ à champ : le fake consomme la
//! même source de vérité (`core::patch`) et ne peut plus dériver. Une
//! divergence ici signifie que l'un des deux adapters a bifurqué de la
//! sémantique RFC 7644 §3.5.2 → test rouge.
//!
//! Les `id` et `meta` sont ignorés (attribués par chaque adapter) ; les
//! UUIDs référencés (manager, membres) sont normalisés via la table
//! d'équivalence fake ↔ pg établie par les fixtures.

use ldap_scim_core::directory::{Directory, PgDirectory};
use ldap_scim_core::error::DirectoryError;
use ldap_scim_core::filter::{AttrPath, ScimFilter, ScimValue};
use ldap_scim_core::memory::InMemoryDirectory;
use ldap_scim_core::model::{Email, Group, GroupInput, MemberRef, PatchOp, User, UserInput};
use serde_json::{Value, json};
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

/// Installation une seule fois : base dédiée + migrations + séquences
/// (même harnais que `pg_crud.rs`, base distincte).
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

async fn pg() -> PgDirectory {
    setup().await;
    PgDirectory::new(PgPool::connect(TEST_URL).await.expect("pool"))
}

// ---------------------------------------------------------------- helpers

/// `valuePath` simple : `attr[filter].sub`.
fn filtered_sub_path(attr: &str, filter: ScimFilter, sub: &str) -> AttrPath {
    AttrPath {
        attr: attr.to_ascii_lowercase(),
        sub_attr: Some(sub.to_ascii_lowercase()),
        value_filter: Some(Box::new(filter)),
    }
}

fn filtered_path(attr: &str, filter: ScimFilter) -> AttrPath {
    AttrPath {
        attr: attr.to_ascii_lowercase(),
        sub_attr: None,
        value_filter: Some(Box::new(filter)),
    }
}

fn eq_path(attr: &str, value: &str) -> ScimFilter {
    ScimFilter::Eq(
        AttrPath {
            attr: attr.to_ascii_lowercase(),
            sub_attr: None,
            value_filter: None,
        },
        ScimValue::Str(value.to_string()),
    )
}

/// Utilisateur initial IDENTIQUE sur les deux adapters (noms uniques par
/// run : la base `ldap_scim_equiv` est partagée entre les exécutions).
fn initial_input(prefix: &str) -> UserInput {
    UserInput {
        imported_hash: None,
        posix: None,
        external_id: Some(format!("{prefix}-ext-42")),
        user_name: format!("{prefix}-user-{}", suffix()),
        name: Some(ldap_scim_core::model::Name {
            formatted: Some(format!("{prefix} Formatted")),
            family_name: Some("OldFamily".into()),
            given_name: Some("OldGiven".into()),
        }),
        display_name: Some(format!("{prefix} Display")),
        emails: vec![
            Email {
                value: format!("{prefix}@corp.example"),
                email_type: Some("work".into()),
                primary: Some(true),
            },
            Email {
                value: format!("{prefix}@home.example"),
                email_type: Some("home".into()),
                primary: None,
            },
        ],
        active: Some(true),
        password: None,
        enterprise: None,
    }
}

fn suffix() -> String {
    Uuid::new_v4().simple().to_string()
}

/// Normalise un modèle sérialisé : retire `id`/`meta` (attribués par
/// l'adapter) et remplace les UUIDs du fake par ceux de pg (table
/// d'équivalence), pour comparer champ à champ.
fn normalize(mut value: Value, id_map: &[(Uuid, Uuid)]) -> Value {
    fn walk(v: &mut Value, id_map: &[(Uuid, Uuid)]) {
        match v {
            Value::Object(map) => {
                map.remove("id");
                map.remove("meta");
                for (_, v) in map.iter_mut() {
                    walk(v, id_map);
                }
            }
            Value::Array(items) => {
                for v in items.iter_mut() {
                    walk(v, id_map);
                }
            }
            Value::String(s) => {
                for (fake_id, pg_id) in id_map {
                    if s == &fake_id.to_string() {
                        *s = pg_id.to_string();
                    }
                }
            }
            _ => {}
        }
    }
    walk(&mut value, id_map);
    value
}

/// Le même scénario exécuté sur les DEUX adapters doit donner le même
/// `User` champ à champ (hors id/meta).
async fn assert_user_equiv(ops: &[PatchOp]) {
    let pg_dir = pg().await;
    let fake_dir = InMemoryDirectory::new();
    let input = initial_input("equiv");

    let pg_user = pg_dir.create_user(input.clone()).await.expect("create pg");
    let fake_user = fake_dir.create_user(input).await.expect("create fake");
    let id_map = vec![(fake_user.id, pg_user.id)];

    let pg_patched = pg_dir.patch_user(pg_user.id, ops.to_vec()).await;
    let fake_patched = fake_dir.patch_user(fake_user.id, ops.to_vec()).await;

    match (pg_patched, fake_patched) {
        (Ok(a), Ok(b)) => {
            let a = normalize(serde_json::to_value(&a).unwrap(), &id_map);
            let b = normalize(serde_json::to_value(&b).unwrap(), &id_map);
            assert_eq!(a, b, "divergence fake/pg sur {ops:?}");
        }
        (Err(DirectoryError::Invalid(a)), Err(DirectoryError::Invalid(b))) => {
            // Même refus : les messages sont ceux de core::patch (unique).
            assert_eq!(a, b, "divergence des refus fake/pg");
        }
        (a, b) => panic!("divergence fake/pg : pg={a:?} fake={b:?}"),
    }
}

// ------------------------------------------------------------------ tests

/// Fusion `add` sans path : les attributs fournis fusionnent (name
/// partiel, emails ajoutés), les autres restent.
#[tokio::test]
async fn add_sans_path_fusionne() {
    assert_user_equiv(&[PatchOp::Add {
        path: None,
        value: json!({
            "displayName": "Nouveau Display",
            "name": { "givenName": "NewGiven" },
            "emails": [{ "value": "added@example.net", "type": "other" }]
        }),
    }])
    .await;
}

/// `replace` sans path : les attributs fournis remplacent.
#[tokio::test]
async fn replace_sans_path_remplace() {
    assert_user_equiv(&[PatchOp::Replace {
        path: None,
        value: json!({
            "name": { "formatted": "Seul Formatted" },
            "emails": [{ "value": "unique@example.net" }],
            "active": false
        }),
    }])
    .await;
}

/// `remove` sans path est invalide (RFC 7644 §3.5.2) — même refus.
#[tokio::test]
async fn remove_sans_path_invalide() {
    assert_user_equiv(&[PatchOp::Remove { path: None }]).await;
}

/// valuePath + sous-attribut : `emails[type eq "work"].value` remplace la
/// valeur de l'email ciblé, l'autre email reste intact.
#[tokio::test]
async fn valuepath_email_sub() {
    assert_user_equiv(&[PatchOp::Add {
        path: Some(filtered_sub_path(
            "emails",
            eq_path("type", "work"),
            "value",
        )),
        value: json!("remplaced@corp.example"),
    }])
    .await;
}

/// valuePath nu (marqueur d'existence `Eq(Bool(true))` du parser) en PATCH :
/// `add`/`replace` refusent (valeur ni tableau ni objet) — refus IDENTIQUE
/// des deux côtés, preuve que le marqueur suit `core::patch` partout.
#[tokio::test]
async fn valuepath_nu_marqueur_refuse_identiquement() {
    let ScimFilter::Eq(path, ScimValue::Bool(true)) =
        ldap_scim_core::filter::parse_filter("emails[type eq \"work\"] eq true").unwrap()
    else {
        unreachable!("marqueur valuePath nu")
    };
    assert_user_equiv(&[PatchOp::Replace {
        path: Some(path),
        value: json!(true),
    }])
    .await;
}

/// valuePath + tableau : les éléments matchants sont remplacés.
#[tokio::test]
async fn valuepath_tableau_remplace() {
    assert_user_equiv(&[PatchOp::Replace {
        path: Some(filtered_path("emails", eq_path("type", "work"))),
        value: json!([{ "value": "new-work@corp.example", "type": "work", "primary": false }]),
    }])
    .await;
}

/// valuePath + objet : fusion dans chaque élément matchant.
#[tokio::test]
async fn valuepath_objet_fusionne() {
    assert_user_equiv(&[PatchOp::Add {
        path: Some(filtered_path("emails", eq_path("type", "work"))),
        value: json!({ "primary": false }),
    }])
    .await;
}

/// Remove filtré : `emails[type eq "home"]` retire l'élément ciblé.
#[tokio::test]
async fn remove_filtre_email() {
    assert_user_equiv(&[PatchOp::Remove {
        path: Some(filtered_path("emails", eq_path("type", "home"))),
    }])
    .await;
}

/// Remove d'un sous-attribut filtré : `emails[type eq "work"].primary`.
#[tokio::test]
async fn remove_filtre_sous_attribut() {
    assert_user_equiv(&[PatchOp::Remove {
        path: Some(filtered_sub_path(
            "emails",
            eq_path("type", "work"),
            "primary",
        )),
    }])
    .await;
}

/// Champs protégés et contraintes : id immuable, userName non
/// supprimable, remove id → même refus.
#[tokio::test]
async fn champs_proteges() {
    let id_path = AttrPath {
        attr: "id".into(),
        sub_attr: None,
        value_filter: None,
    };
    let username_path = AttrPath {
        attr: "userName".into(),
        sub_attr: None,
        value_filter: None,
    };
    // id immuable : refus identique des deux côtés
    assert_user_equiv(&[PatchOp::Replace {
        path: Some(id_path),
        value: json!("x"),
    }])
    .await;
    // userName non supprimable (requis, RFC 7643 §7)
    assert_user_equiv(&[PatchOp::Remove {
        path: Some(username_path),
    }])
    .await;
}

/// Extension enterprise par son URN dans un objet partiel : même fusion
/// des deux côtés (clé matchée sans la casse par `core::patch`).
#[tokio::test]
async fn extension_enterprise_urn() {
    assert_user_equiv(&[PatchOp::Add {
        path: None,
        value: json!({
            "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User": {
                "employeeNumber": "E-777",
                "department": "Engineering"
            }
        }),
    }])
    .await;
}

/// manager : objet {value, display} — display recalculé à la lecture
/// (userName du manager) : identique des deux côtés.
#[tokio::test]
async fn patch_manager_recalcule_display() {
    let prefix = format!("mgr-{}", suffix());

    let pg_dir = pg().await;
    let fake_dir = InMemoryDirectory::new();
    let input = initial_input(&prefix);

    // Le manager existe dans CHAQUE adapter avec son propre id.
    let manager_input = UserInput {
        user_name: format!("{prefix}-manager"),
        ..Default::default()
    };
    let pg_manager = pg_dir.create_user(manager_input.clone()).await.unwrap();
    let fake_manager = fake_dir.create_user(manager_input).await.unwrap();

    let pg_user = pg_dir.create_user(input.clone()).await.unwrap();
    let fake_user = fake_dir.create_user(input).await.unwrap();
    let id_map = vec![(fake_user.id, pg_user.id), (fake_manager.id, pg_manager.id)];

    let ops_for = |manager: Uuid| {
        vec![PatchOp::Add {
            path: None,
            value: json!({ "manager": { "value": manager.to_string() } }),
        }]
    };
    let a = pg_dir
        .patch_user(pg_user.id, ops_for(pg_manager.id))
        .await
        .unwrap();
    let b = fake_dir
        .patch_user(fake_user.id, ops_for(fake_manager.id))
        .await
        .unwrap();

    let a = normalize(serde_json::to_value(&a).unwrap(), &id_map);
    let b = normalize(serde_json::to_value(&b).unwrap(), &id_map);
    assert_eq!(a, b);
    // Le display du manager est le userName, recalculé à la lecture.
    let pg_full: User = pg_dir.get_user(pg_user.id).await.unwrap().unwrap();
    assert_eq!(
        pg_full
            .enterprise
            .unwrap()
            .manager
            .unwrap()
            .display
            .as_deref(),
        Some(format!("{prefix}-manager").as_str())
    );
}

// ------------------------------------------------------------ groupes

/// Équivalence PATCH des groupes : add members (dédoublonnage), remove
/// filtré, replace exact — mêmes `Group` résultants champ à champ.
#[tokio::test]
async fn patch_group_equivalence() {
    let prefix = format!("grp-{}", suffix());

    let dir = pg().await;
    let fake = InMemoryDirectory::new();

    // Deux membres par adapter (ids propres à chacun).
    let member_input = |name: String| UserInput {
        user_name: name,
        ..Default::default()
    };
    let pg_m1 = dir
        .create_user(member_input(format!("{prefix}-m1")))
        .await
        .unwrap();
    let pg_m2 = dir
        .create_user(member_input(format!("{prefix}-m2")))
        .await
        .unwrap();
    let fake_m1 = fake
        .create_user(member_input(format!("{prefix}-m1")))
        .await
        .unwrap();
    let fake_m2 = fake
        .create_user(member_input(format!("{prefix}-m2")))
        .await
        .unwrap();
    let id_map = vec![(fake_m1.id, pg_m1.id), (fake_m2.id, pg_m2.id)];

    let group_input = |members: Vec<Uuid>| GroupInput {
        gid_number: None,
        display_name: format!("{prefix}-team"),
        external_id: Some(format!("{prefix}-gext")),
        members: members
            .into_iter()
            .map(|value| MemberRef {
                value,
                display: None,
                ref_: None,
            })
            .collect(),
    };
    // Doublon à la création : dédoublonné par les deux adapters.
    let pg_group = dir
        .create_group(group_input(vec![pg_m1.id, pg_m1.id, pg_m2.id]))
        .await
        .unwrap();
    let fake_group = fake
        .create_group(group_input(vec![fake_m1.id, fake_m1.id, fake_m2.id]))
        .await
        .unwrap();

    let cmp = |a: Group, b: Group, what: &str| {
        let a = normalize(serde_json::to_value(&a).unwrap(), &id_map);
        let b = normalize(serde_json::to_value(&b).unwrap(), &id_map);
        assert_eq!(a, b, "divergence fake/pg sur {what}");
    };

    // add members sans path : union dédoublonnée (m2 déjà membre).
    let add = |m2: Uuid| {
        vec![PatchOp::Add {
            path: None,
            value: json!({ "members": [{ "value": m2.to_string() }] }),
        }]
    };
    cmp(
        dir.patch_group(pg_group.id, add(pg_m2.id)).await.unwrap(),
        fake.patch_group(fake_group.id, add(fake_m2.id))
            .await
            .unwrap(),
        "add members",
    );

    // remove members[value eq m1] : retrait ciblé du membre.
    let remove = |m1: Uuid| {
        let path = filtered_path("members", eq_path("value", &m1.to_string()));
        vec![PatchOp::Remove { path: Some(path) }]
    };
    cmp(
        dir.patch_group(pg_group.id, remove(pg_m1.id))
            .await
            .unwrap(),
        fake.patch_group(fake_group.id, remove(fake_m1.id))
            .await
            .unwrap(),
        "remove members[value eq ...]",
    );

    // replace members : liste exacte ; le doublon fourni est dédoublonné.
    let replace = |members: Vec<Uuid>| {
        let mut list: Vec<Value> = members
            .iter()
            .map(|m| json!({ "value": m.to_string() }))
            .collect();
        list.push(json!({ "value": members[0].to_string() }));
        vec![PatchOp::Replace {
            path: None,
            value: json!({ "members": list }),
        }]
    };
    cmp(
        dir.patch_group(pg_group.id, replace(vec![pg_m1.id, pg_m2.id]))
            .await
            .unwrap(),
        fake.patch_group(fake_group.id, replace(vec![fake_m1.id, fake_m2.id]))
            .await
            .unwrap(),
        "replace members",
    );

    // displayName non supprimable (RDN LDAP) : même refus.
    let dn = AttrPath {
        attr: "displayName".into(),
        sub_attr: None,
        value_filter: None,
    };
    let a = dir
        .patch_group(
            pg_group.id,
            vec![PatchOp::Remove {
                path: Some(dn.clone()),
            }],
        )
        .await;
    let b = fake
        .patch_group(fake_group.id, vec![PatchOp::Remove { path: Some(dn) }])
        .await;
    match (a, b) {
        (Err(DirectoryError::Invalid(a)), Err(DirectoryError::Invalid(b))) => assert_eq!(a, b),
        (a, b) => panic!("divergence des refus : pg={a:?} fake={b:?}"),
    }
}
