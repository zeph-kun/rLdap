//! Tests d'intégration CRUD + PATCH (M2) de l'adapter PostgreSQL.
//!
//! Base dédiée `ldap_scim_crud` : la base de dev seedée n'est JAMAIS écrite
//! ici. La base est créée une seule fois (OnceCell) puis migrée ; le seed
//! y insère des `uidNumber`/`gidNumber` explicites sans avancer les
//! séquences, donc le harnais les repositionne au-delà des lignes existantes.
//!
//! Chaque test crée ses propres ressources avec des noms uniques (suffixe
//! UUID) : aucune collision, même en parallèle.

use ldap_scim_core::directory::{Directory, PgDirectory};
use ldap_scim_core::error::DirectoryError;
use ldap_scim_core::filter::{AttrPath, ScimFilter, ScimValue};
use ldap_scim_core::model::{
    Email, EnterpriseUser, GroupInput, MemberRef, Name, PatchOp, UserInput,
};
use serde_json::json;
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
    "/ldap_scim_crud"
);

static INIT: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();

/// Installation une seule fois : création de la base dédiée si absente (l'
/// erreur « already exists » est ignorée volontairement), migrations, puis
/// repositionnement des séquences POSIX (le seed insère des numéros fixes
/// sans les consommer). Les pools utilisés ici vivent et meurent dans le
/// runtime du test appelant.
async fn setup() {
    INIT.get_or_init(|| async {
        let admin = PgPool::connect(DEV_URL).await.expect(
            "PostgreSQL doit être joignable sur LDAP_SCIM_TEST_PG (défaut localhost:55432)",
        );
        let _ = sqlx::query("CREATE DATABASE ldap_scim_crud")
            .execute(&admin)
            .await;
        admin.close().await;

        let pool = PgPool::connect(TEST_URL)
            .await
            .expect("connexion à ldap_scim_crud");
        sqlx::migrate!("../../migrations")
            .run(&pool)
            .await
            .expect("migrations sur ldap_scim_crud");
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

/// Pool dédié au test appelant : chaque `#[tokio::test]` a son propre runtime
/// et les connexions d'un pool sont liées au runtime qui les a créées.
async fn pool() -> PgPool {
    setup().await;
    PgPool::connect(TEST_URL)
        .await
        .expect("connexion à ldap_scim_crud")
}

// ---------------------------------------------------------------- helpers

fn unique(prefix: &str) -> String {
    format!("{prefix}-{}", Uuid::new_v4().simple())
}

fn user_input(name: &str) -> UserInput {
    UserInput {
        user_name: name.into(),
        ..Default::default()
    }
}

fn group_input(display: &str) -> GroupInput {
    GroupInput {
        display_name: display.into(),
        ..Default::default()
    }
}

fn member(id: Uuid) -> MemberRef {
    MemberRef {
        value: id,
        display: None,
        ref_: None,
    }
}

fn path(attr: &str) -> AttrPath {
    AttrPath {
        attr: attr.to_ascii_lowercase(),
        sub_attr: None,
        value_filter: None,
    }
}

fn sub_path(attr: &str, sub: &str) -> AttrPath {
    AttrPath {
        attr: attr.to_ascii_lowercase(),
        sub_attr: Some(sub.to_ascii_lowercase()),
        value_filter: None,
    }
}

fn filtered_path(attr: &str, filter: ScimFilter) -> AttrPath {
    AttrPath {
        attr: attr.to_ascii_lowercase(),
        sub_attr: None,
        value_filter: Some(Box::new(filter)),
    }
}

/// `emails[type eq "work"].value` : filtre de valeur + sous-attribut.
fn filtered_sub_path(attr: &str, filter: ScimFilter, sub: &str) -> AttrPath {
    AttrPath {
        attr: attr.to_ascii_lowercase(),
        sub_attr: Some(sub.to_ascii_lowercase()),
        value_filter: Some(Box::new(filter)),
    }
}

fn eq(attr: &str, value: &str) -> ScimFilter {
    ScimFilter::Eq(path(attr), ScimValue::Str(value.into()))
}

async fn password_hash_of(pool: &PgPool, id: Uuid) -> Option<String> {
    sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn memberships_of_user(pool: &PgPool, id: Uuid) -> i64 {
    let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM memberships WHERE user_id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap();
    n
}

async fn memberships_of_group(pool: &PgPool, id: Uuid) -> i64 {
    let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM memberships WHERE group_id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap();
    n
}

// ------------------------------------------------------------ create_user

#[tokio::test]
async fn create_user_alloue_id_uid_gid_home_et_hache_le_mot_de_passe() {
    let pool = pool().await;
    let pool = &pool;
    let dir = PgDirectory::new(pool.clone());
    let n1 = unique("create-a");
    let n2 = unique("create-b");

    let u1 = dir
        .create_user(UserInput {
            password: Some("s3cret!".into()),
            ..user_input(&n1)
        })
        .await
        .unwrap();
    let u2 = dir.create_user(user_input(&n2)).await.unwrap();

    assert!(!u1.id.is_nil(), "id généré par le serveur");
    assert_ne!(u1.id, u2.id);
    assert!(u1.active, "active omis => true");

    let (uid1, gid1, home, hash): (i32, i32, Option<String>, Option<String>) = sqlx::query_as(
        "SELECT uid_number, gid_number, home_directory, password_hash \
                        FROM users WHERE id = $1",
    )
    .bind(u1.id)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(uid1, gid1, "gid_number = uid_number à la création");
    assert_eq!(
        home.as_deref(),
        Some(format!("/home/{n1}").as_str()),
        "home_directory = /home/<userName>"
    );
    let hash = hash.expect("password fourni => hash stocké");
    assert!(
        hash.starts_with("$argon2"),
        "le hash stocké est une chaîne PHC argon2 : {hash}"
    );
    assert_ne!(hash, "s3cret!", "jamais le mot de passe en clair");

    let (uid2,): (i32,) = sqlx::query_as("SELECT uid_number FROM users WHERE id = $1")
        .bind(u2.id)
        .fetch_one(pool)
        .await
        .unwrap();
    assert_ne!(uid1, uid2, "deux créations allouent des numéros distincts");

    let u1_rel = dir.get_user(u1.id).await.unwrap().unwrap();
    assert_eq!(u1_rel.user_name, n1);
    assert!(u1_rel.meta.resource_type == "User");
}

#[tokio::test]
async fn create_user_refuse_un_doublon_de_user_name_insensible_a_la_casse() {
    let dir = PgDirectory::new(pool().await.clone());
    let base = format!("Dup-{}", Uuid::new_v4().simple());

    dir.create_user(user_input(&base)).await.unwrap();

    let err = dir.create_user(user_input(&base.to_lowercase())).await;
    assert!(
        matches!(err, Err(DirectoryError::Uniqueness(_))),
        "« {base} » puis « {} » => Uniqueness",
        base.to_lowercase()
    );
}

// ----------------------------------------------------------- create_group

#[tokio::test]
async fn create_group_refuse_un_doublon_de_display_name_insensible_a_la_casse() {
    let dir = PgDirectory::new(pool().await.clone());
    let base = format!("Team-{}", Uuid::new_v4().simple());

    dir.create_group(group_input(&base)).await.unwrap();

    let err = dir.create_group(group_input(&base.to_lowercase())).await;
    assert!(
        matches!(err, Err(DirectoryError::Uniqueness(_))),
        "doublon de displayName => Uniqueness"
    );
}

#[tokio::test]
async fn create_group_avec_un_membre_inconnu_est_invalide() {
    let dir = PgDirectory::new(pool().await.clone());
    let name = unique("ghost-team");

    let err = dir
        .create_group(GroupInput {
            members: vec![member(Uuid::new_v4())],
            ..group_input(&name)
        })
        .await;
    assert!(
        matches!(err, Err(DirectoryError::Invalid(_))),
        "membre inexistant => Invalid (FK)"
    );
    // Le groupe n'a pas été créé à moitié.
    let page = dir
        .list_groups(ldap_scim_core::directory::PageReq::new(1, 0))
        .await
        .unwrap();
    assert!(
        page.items.is_empty() || !page.items.iter().any(|g| g.display_name == name),
        "échec membres => pas de groupe résiduel"
    );
}

// ----------------------------------------------------------- replace_user

#[tokio::test]
async fn replace_user_efface_les_attributs_omis_mais_conserve_password_et_active() {
    let pool = pool().await;
    let pool = &pool;
    let dir = PgDirectory::new(pool.clone());
    let name = unique("put");

    let created = dir
        .create_user(UserInput {
            external_id: Some("ext-1".into()),
            name: Some(Name {
                formatted: Some("F".into()),
                family_name: Some("L".into()),
                given_name: Some("G".into()),
            }),
            display_name: Some("Disp".into()),
            emails: vec![Email {
                value: "a@example.org".into(),
                email_type: Some("work".into()),
                primary: None,
            }],
            active: Some(false),
            password: Some("pw-1".into()),
            enterprise: Some(EnterpriseUser {
                employee_number: Some("E1".into()),
                department: Some("D1".into()),
                manager: None,
            }),
            ..user_input(&name)
        })
        .await
        .unwrap();
    let hash_before = password_hash_of(pool, created.id).await;

    // PUT sans emails, name, displayName, externalId, enterprise,
    // password, active : tout est effacé SAUF password et active.
    let replaced = dir
        .replace_user(created.id, user_input(&name))
        .await
        .unwrap();
    assert_eq!(replaced.name, None, "name omis => effacé");
    assert!(replaced.emails.is_empty(), "emails omis => '[]'");
    assert_eq!(replaced.display_name, None);
    assert_eq!(replaced.external_id, None);
    assert_eq!(replaced.enterprise, None, "extension omise => NULL");
    assert!(!replaced.active, "active omis => conservé");

    let hash_after = password_hash_of(pool, created.id).await;
    assert_eq!(
        hash_before, hash_after,
        "password omis => hash inchangé (vérifié en SQL direct)"
    );

    // active fourni explicitement le change ; password fourni le change.
    let replaced2 = dir
        .replace_user(
            created.id,
            UserInput {
                active: Some(true),
                password: Some("pw-2".into()),
                ..user_input(&name)
            },
        )
        .await
        .unwrap();
    assert!(replaced2.active);
    let hash2 = password_hash_of(pool, created.id).await;
    assert_ne!(hash2, hash_after, "password fourni => rehaché");
    assert!(hash2.unwrap().starts_with("$argon2"));

    // PUT d'un id inexistant => NotFound.
    let err = dir
        .replace_user(Uuid::new_v4(), user_input(&unique("nobody")))
        .await;
    assert!(matches!(err, Err(DirectoryError::NotFound)));
}

#[tokio::test]
async fn replace_user_avec_manager_inconnu_est_invalide() {
    let dir = PgDirectory::new(pool().await.clone());
    let name = unique("mgr-ko");

    let created = dir.create_user(user_input(&name)).await.unwrap();
    let err = dir
        .replace_user(
            created.id,
            UserInput {
                enterprise: Some(EnterpriseUser {
                    manager: Some(ldap_scim_core::model::ManagerRef {
                        value: Uuid::new_v4(),
                        display: None,
                    }),
                    ..Default::default()
                }),
                ..user_input(&name)
            },
        )
        .await;
    assert!(
        matches!(err, Err(DirectoryError::Invalid(_))),
        "manager inexistant => Invalid (FK)"
    );
}

// ------------------------------------------------------------ patch_user

#[tokio::test]
async fn patch_user_add_email_concatene_le_tableau_fourni() {
    let dir = PgDirectory::new(pool().await.clone());
    let created = dir
        .create_user(UserInput {
            emails: vec![Email {
                value: "a@example.org".into(),
                email_type: Some("work".into()),
                primary: None,
            }],
            ..user_input(&unique("add-mail"))
        })
        .await
        .unwrap();

    dir.patch_user(
        created.id,
        vec![PatchOp::Add {
            path: Some(path("emails")),
            value: json!([{ "value": "b@example.org", "type": "home" }]),
        }],
    )
    .await
    .unwrap();

    let u = dir.get_user(created.id).await.unwrap().unwrap();
    let values: Vec<&str> = u.emails.iter().map(|e| e.value.as_str()).collect();
    assert_eq!(values, ["a@example.org", "b@example.org"], "add concatène");
}

#[tokio::test]
async fn patch_user_replace_la_sous_valeur_des_emails_filtres() {
    let dir = PgDirectory::new(pool().await.clone());
    let created = dir
        .create_user(UserInput {
            emails: vec![
                Email {
                    value: "work@example.org".into(),
                    email_type: Some("work".into()),
                    primary: None,
                },
                Email {
                    value: "home@example.org".into(),
                    email_type: Some("home".into()),
                    primary: None,
                },
            ],
            ..user_input(&unique("sub-value"))
        })
        .await
        .unwrap();

    dir.patch_user(
        created.id,
        vec![PatchOp::Replace {
            path: Some(filtered_sub_path("emails", eq("type", "work"), "value")),
            value: json!("new-work@example.org"),
        }],
    )
    .await
    .unwrap();

    let u = dir.get_user(created.id).await.unwrap().unwrap();
    assert_eq!(u.emails.len(), 2);
    let work = u
        .emails
        .iter()
        .find(|e| e.email_type.as_deref() == Some("work"))
        .unwrap();
    assert_eq!(work.value, "new-work@example.org", "sous-valeur remplacée");
    let home = u
        .emails
        .iter()
        .find(|e| e.email_type.as_deref() == Some("home"))
        .unwrap();
    assert_eq!(home.value, "home@example.org", "l'autre email est intact");
}

#[tokio::test]
async fn patch_user_remove_les_emails_matchant_le_filtre() {
    let dir = PgDirectory::new(pool().await.clone());
    let created = dir
        .create_user(UserInput {
            emails: vec![
                Email {
                    value: "w@example.org".into(),
                    email_type: Some("work".into()),
                    primary: None,
                },
                Email {
                    value: "h@example.org".into(),
                    email_type: Some("home".into()),
                    primary: None,
                },
                Email {
                    value: "o@example.org".into(),
                    email_type: Some("other".into()),
                    primary: None,
                },
            ],
            ..user_input(&unique("rm-mail"))
        })
        .await
        .unwrap();

    dir.patch_user(
        created.id,
        vec![PatchOp::Remove {
            path: Some(filtered_path("emails", eq("type", "home"))),
        }],
    )
    .await
    .unwrap();

    let u = dir.get_user(created.id).await.unwrap().unwrap();
    let types: Vec<&str> = u
        .emails
        .iter()
        .filter_map(|e| e.email_type.as_deref())
        .collect();
    assert_eq!(types, ["work", "other"], "seul l'email « home » est retiré");

    // remove sans filtre vide tout le tableau.
    dir.patch_user(
        created.id,
        vec![PatchOp::Remove {
            path: Some(path("emails")),
        }],
    )
    .await
    .unwrap();
    let u = dir.get_user(created.id).await.unwrap().unwrap();
    assert!(u.emails.is_empty());
}

#[tokio::test]
async fn patch_user_replace_sans_path_fusionne_les_attributs_fournis() {
    let dir = PgDirectory::new(pool().await.clone());
    let created = dir
        .create_user(UserInput {
            display_name: Some("Old".into()),
            name: Some(Name {
                formatted: None,
                family_name: Some("Martin".into()),
                given_name: None,
            }),
            ..user_input(&unique("merge"))
        })
        .await
        .unwrap();

    dir.patch_user(
        created.id,
        vec![PatchOp::Replace {
            path: None,
            value: json!({ "displayName": "New", "active": false }),
        }],
    )
    .await
    .unwrap();

    let u = dir.get_user(created.id).await.unwrap().unwrap();
    assert_eq!(
        u.display_name.as_deref(),
        Some("New"),
        "attribut fourni remplacé"
    );
    assert!(!u.active, "attribut fourni remplacé");
    assert_eq!(
        u.name.as_ref().unwrap().family_name.as_deref(),
        Some("Martin"),
        "attribut omis conservé"
    );
    assert_eq!(u.user_name, created.user_name, "attribut omis conservé");
}

#[tokio::test]
async fn patch_user_add_sans_path_ajoute_les_attributs_fournis() {
    let dir = PgDirectory::new(pool().await.clone());
    let created = dir
        .create_user(user_input(&unique("add-nopath")))
        .await
        .unwrap();

    dir.patch_user(
        created.id,
        vec![PatchOp::Add {
            path: None,
            value: json!({ "displayName": "Added", "emails": [{ "value": "x@example.org" }] }),
        }],
    )
    .await
    .unwrap();

    let u = dir.get_user(created.id).await.unwrap().unwrap();
    assert_eq!(u.display_name.as_deref(), Some("Added"));
    assert_eq!(u.emails.len(), 1);
    assert_eq!(u.emails[0].value, "x@example.org");
}

#[tokio::test]
async fn patch_user_est_atomique_une_operation_invalide_annule_tout() {
    let pool = pool().await;
    let pool = &pool;
    let dir = PgDirectory::new(pool.clone());
    let created = dir
        .create_user(UserInput {
            display_name: Some("Before".into()),
            ..user_input(&unique("atomic"))
        })
        .await
        .unwrap();

    let ops = vec![
        PatchOp::Replace {
            path: Some(path("displayname")),
            value: json!("After"),
        },
        PatchOp::Add {
            path: Some(path("inconnu")),
            value: json!("x"),
        },
    ];
    let err = dir.patch_user(created.id, ops).await;
    assert!(
        matches!(err, Err(DirectoryError::Invalid(_))),
        "attribut inconnu => Invalid"
    );

    // Vérification en base : la première opération n'a PAS été appliquée.
    let (dn,): (Option<String>,) = sqlx::query_as("SELECT display_name FROM users WHERE id = $1")
        .bind(created.id)
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(dn.as_deref(), Some("Before"), "aucune opération appliquée");
}

#[tokio::test]
async fn patch_user_sur_groups_est_rejete() {
    let dir = PgDirectory::new(pool().await.clone());
    let created = dir
        .create_user(user_input(&unique("ro-groups")))
        .await
        .unwrap();

    let err = dir
        .patch_user(
            created.id,
            vec![PatchOp::Replace {
                path: Some(path("groups")),
                value: json!([]),
            }],
        )
        .await;
    assert!(
        matches!(err, Err(DirectoryError::Invalid(_))),
        "User.groups est en lecture seule (invariant)"
    );
}

#[tokio::test]
async fn patch_user_renomme_user_name() {
    let dir = PgDirectory::new(pool().await.clone());
    let old = unique("rename-old");
    let created = dir.create_user(user_input(&old)).await.unwrap();

    let new = unique("rename-new");
    dir.patch_user(
        created.id,
        vec![PatchOp::Replace {
            path: Some(path("username")),
            value: json!(new),
        }],
    )
    .await
    .unwrap();

    let u = dir.get_user(created.id).await.unwrap().unwrap();
    assert_eq!(u.user_name, new, "userName est modifiable (renommage)");
    assert_eq!(u.id, created.id, "l'identité (id) est stable");
}

#[tokio::test]
async fn patch_user_manager_valide_puis_inconnu() {
    let dir = PgDirectory::new(pool().await.clone());
    let boss = dir.create_user(user_input(&unique("boss"))).await.unwrap();
    let emp = dir.create_user(user_input(&unique("emp"))).await.unwrap();

    // Manager valide : objet {value, display}.
    dir.patch_user(
        emp.id,
        vec![PatchOp::Add {
            path: Some(path("manager")),
            value: json!({ "value": boss.id.to_string(), "display": "boss" }),
        }],
    )
    .await
    .unwrap();
    let u = dir.get_user(emp.id).await.unwrap().unwrap();
    assert_eq!(
        u.enterprise
            .as_ref()
            .unwrap()
            .manager
            .as_ref()
            .unwrap()
            .value,
        boss.id
    );

    // manager.value vers un utilisateur inexistant => Invalid (FK).
    let err = dir
        .patch_user(
            emp.id,
            vec![PatchOp::Replace {
                path: Some(sub_path("manager", "value")),
                value: json!(Uuid::new_v4().to_string()),
            }],
        )
        .await;
    assert!(matches!(err, Err(DirectoryError::Invalid(_))));
    // Et le manager valide est toujours en place (atomicité).
    let u = dir.get_user(emp.id).await.unwrap().unwrap();
    assert_eq!(
        u.enterprise
            .as_ref()
            .unwrap()
            .manager
            .as_ref()
            .unwrap()
            .value,
        boss.id
    );
}

#[tokio::test]
async fn patch_user_remove_sans_path_est_invalide() {
    let dir = PgDirectory::new(pool().await.clone());
    let created = dir
        .create_user(user_input(&unique("rm-nopath")))
        .await
        .unwrap();

    let err = dir
        .patch_user(created.id, vec![PatchOp::Remove { path: None }])
        .await;
    assert!(matches!(err, Err(DirectoryError::Invalid(_))));
}

#[tokio::test]
async fn patch_user_sur_un_id_absent_est_not_found() {
    let dir = PgDirectory::new(pool().await.clone());
    let err = dir
        .patch_user(
            Uuid::new_v4(),
            vec![PatchOp::Remove {
                path: Some(path("emails")),
            }],
        )
        .await;
    assert!(matches!(err, Err(DirectoryError::NotFound)));
}

#[tokio::test]
async fn patch_user_hache_un_nouveau_mot_de_passe() {
    let pool = pool().await;
    let pool = &pool;
    let dir = PgDirectory::new(pool.clone());
    let created = dir
        .create_user(UserInput {
            password: Some("pw-1".into()),
            ..user_input(&unique("pw-patch"))
        })
        .await
        .unwrap();
    let before = password_hash_of(pool, created.id).await;

    dir.patch_user(
        created.id,
        vec![PatchOp::Replace {
            path: Some(path("password")),
            value: json!("pw-2"),
        }],
    )
    .await
    .unwrap();

    let after = password_hash_of(pool, created.id).await;
    assert_ne!(before, after, "le hash change");
    assert!(after.unwrap().starts_with("$argon2"));
    // Le mot de passe n'apparaît jamais dans le modèle renvoyé.
    let u = dir.get_user(created.id).await.unwrap().unwrap();
    let _ = u; // User n'a pas de champ password par construction.
}

// ---------------------------------------------------------- patch/replace_group

#[tokio::test]
async fn replace_group_remplace_exactement_les_membres() {
    let dir = PgDirectory::new(pool().await.clone());
    let u1 = dir.create_user(user_input(&unique("m1"))).await.unwrap();
    let u2 = dir.create_user(user_input(&unique("m2"))).await.unwrap();
    let u3 = dir.create_user(user_input(&unique("m3"))).await.unwrap();
    let gname = unique("team");

    let g = dir
        .create_group(GroupInput {
            members: vec![member(u1.id), member(u2.id)],
            ..group_input(&gname)
        })
        .await
        .unwrap();

    let replaced = dir
        .replace_group(
            g.id,
            GroupInput {
                members: vec![member(u2.id), member(u3.id)],
                ..group_input(&gname)
            },
        )
        .await
        .unwrap();
    let mut got: Vec<Uuid> = replaced.members.iter().map(|m| m.value).collect();
    got.sort();
    let mut want = vec![u2.id, u3.id];
    want.sort();
    assert_eq!(got, want, "PUT remplace exactement le tableau");

    // Membre inconnu => Invalid ET membres inchangés (transaction).
    let err = dir
        .replace_group(
            g.id,
            GroupInput {
                members: vec![member(u1.id), member(Uuid::new_v4())],
                ..group_input(&gname)
            },
        )
        .await;
    assert!(matches!(err, Err(DirectoryError::Invalid(_))));
    let g_after = dir.get_group(g.id).await.unwrap().unwrap();
    let mut got: Vec<Uuid> = g_after.members.iter().map(|m| m.value).collect();
    got.sort();
    let mut want = vec![u2.id, u3.id];
    want.sort();
    assert_eq!(got, want, "échec du remplacement => inchangé");

    // Remplacement par un id inexistant => NotFound.
    let err = dir
        .replace_group(Uuid::new_v4(), group_input(&unique("nope")))
        .await;
    assert!(matches!(err, Err(DirectoryError::NotFound)));
}

#[tokio::test]
async fn patch_group_ajoute_dedoublonne_puis_retire_les_membres() {
    let dir = PgDirectory::new(pool().await.clone());
    let u1 = dir.create_user(user_input(&unique("pm1"))).await.unwrap();
    let u2 = dir.create_user(user_input(&unique("pm2"))).await.unwrap();
    let gname = unique("patch-team");

    let g = dir
        .create_group(GroupInput {
            members: vec![member(u1.id)],
            ..group_input(&gname)
        })
        .await
        .unwrap();

    // add : u1 déjà présent (dédoublonné), u2 ajouté.
    dir.patch_group(
        g.id,
        vec![PatchOp::Add {
            path: Some(path("members")),
            value: json!([{ "value": u1.id.to_string() }, { "value": u2.id.to_string() }]),
        }],
    )
    .await
    .unwrap();
    let g2 = dir.get_group(g.id).await.unwrap().unwrap();
    let mut got: Vec<Uuid> = g2.members.iter().map(|m| m.value).collect();
    got.sort();
    let mut expected = vec![u1.id, u2.id];
    expected.sort();
    assert_eq!(got, expected, "add dédoublonne");

    // remove members[value eq "<u1>"].
    dir.patch_group(
        g.id,
        vec![PatchOp::Remove {
            path: Some(filtered_path("members", eq("value", &u1.id.to_string()))),
        }],
    )
    .await
    .unwrap();
    let g3 = dir.get_group(g.id).await.unwrap().unwrap();
    assert_eq!(
        g3.members.iter().map(|m| m.value).collect::<Vec<_>>(),
        vec![u2.id]
    );

    // remove members sans filtre => tous.
    dir.patch_group(
        g.id,
        vec![PatchOp::Remove {
            path: Some(path("members")),
        }],
    )
    .await
    .unwrap();
    let g4 = dir.get_group(g.id).await.unwrap().unwrap();
    assert!(g4.members.is_empty());

    // displayName patchable ; remove displayName invalide (requis).
    dir.patch_group(
        g.id,
        vec![PatchOp::Replace {
            path: Some(path("displayname")),
            value: json!(unique("renamed")),
        }],
    )
    .await
    .unwrap();
    let err = dir
        .patch_group(
            g.id,
            vec![PatchOp::Remove {
                path: Some(path("displayname")),
            }],
        )
        .await;
    assert!(matches!(err, Err(DirectoryError::Invalid(_))));
}

#[tokio::test]
async fn patch_group_avec_membre_inconnu_est_invalide_et_atomique() {
    let dir = PgDirectory::new(pool().await.clone());
    let u1 = dir.create_user(user_input(&unique("am1"))).await.unwrap();
    let gname = unique("atomic-team");
    let g = dir
        .create_group(GroupInput {
            members: vec![member(u1.id)],
            ..group_input(&gname)
        })
        .await
        .unwrap();

    let ops = vec![
        PatchOp::Replace {
            path: Some(path("displayname")),
            value: json!("devrait-echouer"),
        },
        PatchOp::Add {
            path: Some(path("members")),
            value: json!([{ "value": Uuid::new_v4().to_string() }]),
        },
    ];
    let err = dir.patch_group(g.id, ops).await;
    assert!(matches!(err, Err(DirectoryError::Invalid(_))));
    let g_after = dir.get_group(g.id).await.unwrap().unwrap();
    assert_eq!(g_after.display_name, gname, "aucune opération appliquée");
    assert_eq!(g_after.members.len(), 1);
}

// ------------------------------------------------------------- delete

#[tokio::test]
async fn delete_user_absent_est_not_found() {
    let dir = PgDirectory::new(pool().await.clone());
    assert!(matches!(
        dir.delete_user(Uuid::new_v4()).await,
        Err(DirectoryError::NotFound)
    ));
    assert!(matches!(
        dir.delete_group(Uuid::new_v4()).await,
        Err(DirectoryError::NotFound)
    ));
}

#[tokio::test]
async fn delete_user_supprime_les_memberships_et_libere_le_user_name() {
    let pool = pool().await;
    let pool = &pool;
    let dir = PgDirectory::new(pool.clone());
    let name = unique("bye");
    let u = dir.create_user(user_input(&name)).await.unwrap();
    let g = dir
        .create_group(GroupInput {
            members: vec![member(u.id)],
            ..group_input(&unique("bye-team"))
        })
        .await
        .unwrap();
    assert_eq!(memberships_of_user(pool, u.id).await, 1);

    dir.delete_user(u.id).await.unwrap();

    assert!(dir.get_user(u.id).await.unwrap().is_none());
    assert_eq!(
        memberships_of_user(pool, u.id).await,
        0,
        "memberships en cascade"
    );
    let g_after = dir.get_group(g.id).await.unwrap().unwrap();
    assert!(g_after.members.is_empty(), "le groupe survit, vidé");

    // Le userName est de nouveau disponible.
    let again = dir.create_user(user_input(&name)).await.unwrap();
    assert_ne!(again.id, u.id);
}

#[tokio::test]
async fn delete_group_supprime_ses_memberships() {
    let pool = pool().await;
    let pool = &pool;
    let dir = PgDirectory::new(pool.clone());
    let u = dir.create_user(user_input(&unique("dg-u"))).await.unwrap();
    let g = dir
        .create_group(GroupInput {
            members: vec![member(u.id)],
            ..group_input(&unique("dg-g"))
        })
        .await
        .unwrap();

    dir.delete_group(g.id).await.unwrap();

    assert!(dir.get_group(g.id).await.unwrap().is_none());
    assert_eq!(
        memberships_of_group(pool, g.id).await,
        0,
        "memberships en cascade"
    );
    // L'utilisateur survit.
    assert!(dir.get_user(u.id).await.unwrap().is_some());
    // Double suppression => NotFound.
    assert!(matches!(
        dir.delete_group(g.id).await,
        Err(DirectoryError::NotFound)
    ));
}
