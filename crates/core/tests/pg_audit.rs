//! Tests d'intégration M6 : journal d'audit persistant (`audit_log`).
//!
//! Base dédiée `ldap_scim_audit` : créée si absente, migrée, séquences POSIX
//! alignées (même harnais que `crates/core/tests/pg_crud.rs`). Chaque test
//! crée ses ressources avec des noms uniques (suffixe UUID).
//!
//! Critères « Terminé quand » de M6 :
//! - chaque type d'écriture (create/replace/patch/delete, user + group)
//!   produit une entrée d'audit avec la bonne action/source/resource_id ;
//! - bind succès / échec / readonly produisent les entrées correctes ;
//! - l'audit d'un PATCH en échec n'existe pas (transaction roulée back) ;
//! - aucun mot de passe (ni hash) n'apparaît dans l'audit.

use ldap_scim_core::directory::{Directory, PgDirectory};
use ldap_scim_core::filter::AttrPath;
use ldap_scim_core::model::{GroupInput, PatchOp, UserInput};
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
    "/ldap_scim_audit"
);

static INIT: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();

/// Installation une seule fois : création de la base dédiée si absente
/// (l'erreur « already exists » est ignorée volontairement), migrations,
/// puis alignement des séquences POSIX (comme pg_crud.rs).
async fn setup() {
    INIT.get_or_init(|| async {
        let admin = PgPool::connect(DEV_URL).await.expect(
            "PostgreSQL doit être joignable sur LDAP_SCIM_TEST_PG (défaut localhost:55432)",
        );
        let _ = sqlx::query("CREATE DATABASE ldap_scim_audit")
            .execute(&admin)
            .await;
        admin.close().await;

        let pool = PgPool::connect(TEST_URL)
            .await
            .expect("connexion à ldap_scim_audit");
        sqlx::migrate!("../../migrations")
            .run(&pool)
            .await
            .expect("migrations sur ldap_scim_audit");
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

/// Pool dédié au test appelant (chaque `#[tokio::test]` a son runtime).
async fn pool() -> PgPool {
    setup().await;
    PgPool::connect(TEST_URL)
        .await
        .expect("connexion à ldap_scim_audit")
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

fn path(attr: &str) -> AttrPath {
    AttrPath {
        attr: attr.to_ascii_lowercase(),
        sub_attr: None,
        value_filter: None,
    }
}

/// Une ligne d'audit, telle que lue en SQL direct.
#[derive(sqlx::FromRow)]
struct AuditRow {
    source: String,
    actor: String,
    action: String,
    resource_type: Option<String>,
    resource_id: Option<Uuid>,
    detail: Option<serde_json::Value>,
}

/// Entrées d'audit d'une ressource, les plus récentes en dernier.
async fn audit_of(pool: &PgPool, resource_id: Uuid) -> Vec<AuditRow> {
    sqlx::query_as::<_, AuditRow>(
        "SELECT source, actor, action, resource_type, resource_id, detail \
         FROM audit_log WHERE resource_id = $1 ORDER BY id",
    )
    .bind(resource_id)
    .fetch_all(pool)
    .await
    .unwrap()
}

/// Toutes les entrées d'audit dont l'actor contient `needle` (aucune
/// n'est écrite sans actor). A2 : l'audit des binds part par l'écrivain
/// asynchrone ; `flush_audit` attend que tout ce qui a été accepté soit
/// écrit avant de lire.
async fn audit_by_actor(dir: &PgDirectory, pool: &PgPool, needle: &str) -> Vec<AuditRow> {
    dir.flush_audit().await;
    let pattern = format!("%{needle}%");
    sqlx::query_as::<_, AuditRow>(
        "SELECT source, actor, action, resource_type, resource_id, detail \
         FROM audit_log WHERE actor LIKE $1 ORDER BY id",
    )
    .bind(pattern)
    .fetch_all(pool)
    .await
    .unwrap()
}

// -------------------------------------------------- écritures : utilisateur

#[tokio::test]
async fn chaque_ecriture_utilisateur_produit_une_entree_d_audit() {
    let pool = pool().await;
    let dir = PgDirectory::new(pool.clone());
    let name = unique("audit-u");
    let created = dir.create_user(user_input(&name)).await.unwrap();

    let rows = audit_of(&pool, created.id).await;
    assert_eq!(rows.len(), 1, "create => exactement une entrée");
    assert_eq!(rows[0].source, "scim");
    assert_eq!(rows[0].actor, "scim-client");
    assert_eq!(rows[0].action, "create");
    assert_eq!(rows[0].resource_type.as_deref(), Some("user"));
    assert_eq!(rows[0].resource_id, Some(created.id));
    // Le détail porte un attribut public, jamais un secret.
    assert_eq!(rows[0].detail.as_ref().unwrap()["userName"], json!(name));

    dir.replace_user(created.id, user_input(&name))
        .await
        .unwrap();
    let rows = audit_of(&pool, created.id).await;
    assert_eq!(rows.len(), 2, "replace => une entrée de plus");
    assert_eq!(rows[1].action, "replace");
    assert_eq!(rows[1].source, "scim");

    dir.patch_user(
        created.id,
        vec![PatchOp::Replace {
            path: Some(path("displayname")),
            value: json!("Patched"),
        }],
    )
    .await
    .unwrap();
    let rows = audit_of(&pool, created.id).await;
    assert_eq!(rows.len(), 3, "patch => une entrée de plus");
    assert_eq!(rows[2].action, "patch");
    assert_eq!(rows[2].source, "scim");
    assert_eq!(rows[2].resource_type.as_deref(), Some("user"));

    dir.delete_user(created.id).await.unwrap();
    let rows = audit_of(&pool, created.id).await;
    assert_eq!(rows.len(), 4, "delete => une entrée de plus");
    assert_eq!(rows[3].action, "delete");
    assert_eq!(rows[3].source, "scim");
    assert_eq!(rows[3].resource_id, Some(created.id));
}

// ------------------------------------------------------- écritures : groupe

#[tokio::test]
async fn chaque_ecriture_groupe_produit_une_entree_d_audit() {
    let pool = pool().await;
    let dir = PgDirectory::new(pool.clone());
    let display = unique("audit-g");
    let created = dir.create_group(group_input(&display)).await.unwrap();

    let rows = audit_of(&pool, created.id).await;
    assert_eq!(rows.len(), 1, "create => exactement une entrée");
    assert_eq!(rows[0].source, "scim");
    assert_eq!(rows[0].actor, "scim-client");
    assert_eq!(rows[0].action, "create");
    assert_eq!(rows[0].resource_type.as_deref(), Some("group"));
    assert_eq!(
        rows[0].detail.as_ref().unwrap()["displayName"],
        json!(display)
    );

    dir.replace_group(created.id, group_input(&display))
        .await
        .unwrap();
    dir.patch_group(
        created.id,
        vec![PatchOp::Replace {
            path: Some(path("externalid")),
            value: json!("ext-1"),
        }],
    )
    .await
    .unwrap();
    dir.delete_group(created.id).await.unwrap();

    let rows = audit_of(&pool, created.id).await;
    let actions: Vec<&str> = rows.iter().map(|r| r.action.as_str()).collect();
    assert_eq!(actions, ["create", "replace", "patch", "delete"]);
    assert!(
        rows.iter()
            .all(|r| r.resource_type.as_deref() == Some("group"))
    );
    assert!(rows.iter().all(|r| r.source == "scim"));
}

// --------------------------------------------------------------- binds

#[tokio::test]
async fn bind_reussi_produit_une_entree_bind_success() {
    let pool = pool().await;
    let dir = PgDirectory::new(pool.clone());
    let name = unique("bind-ok");
    let created = dir
        .create_user(UserInput {
            password: Some("s3cret-bind!".into()),
            ..user_input(&name)
        })
        .await
        .unwrap();

    let user = dir.verify_bind(&name, "s3cret-bind!").await.unwrap();
    assert!(user.is_some(), "le bind doit réussir");

    let rows = audit_by_actor(&dir, &pool, &name).await;
    let binds: Vec<&AuditRow> = rows.iter().filter(|r| r.action.contains("bind")).collect();
    assert_eq!(binds.len(), 1, "un bind => une entrée de bind");
    assert_eq!(binds[0].source, "ldap");
    assert_eq!(binds[0].action, "bind_success");
    assert_eq!(
        binds[0].actor, name,
        "actor = userName tenté (le Core ne connaît pas le DN)"
    );
    assert_eq!(binds[0].resource_type.as_deref(), Some("user"));
    assert_eq!(binds[0].resource_id, Some(created.id));
}

#[tokio::test]
async fn bind_echoue_produit_une_entree_bind_failure() {
    let pool = pool().await;
    let dir = PgDirectory::new(pool.clone());
    let name = unique("bind-ko");
    let created = dir
        .create_user(UserInput {
            password: Some("bon-mot-de-passe".into()),
            ..user_input(&name)
        })
        .await
        .unwrap();

    // Mauvais mot de passe : utilisateur connu => resource_id renseigné.
    let user = dir.verify_bind(&name, "mauvais").await.unwrap();
    assert!(user.is_none());
    let rows = audit_by_actor(&dir, &pool, &name).await;
    let binds: Vec<&AuditRow> = rows.iter().filter(|r| r.action.contains("bind")).collect();
    assert_eq!(binds.len(), 1);
    assert_eq!(binds[0].source, "ldap");
    assert_eq!(binds[0].action, "bind_failure");
    assert_eq!(binds[0].resource_id, Some(created.id));

    // Utilisateur inconnu : resource_id NULL (rien n'est divulgué au client,
    // l'audit interne sait seulement que l'actor est inconnu).
    let ghost = unique("ghost");
    let user = dir.verify_bind(&ghost, "peu importe").await.unwrap();
    assert!(user.is_none());
    let rows = audit_by_actor(&dir, &pool, &ghost).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].action, "bind_failure");
    assert_eq!(rows[0].resource_id, None);

    // Mot de passe vide : refusé, audité comme échec.
    let user = dir.verify_bind(&name, "").await.unwrap();
    assert!(user.is_none());
    let rows = audit_by_actor(&dir, &pool, &name).await;
    let binds: Vec<&AuditRow> = rows.iter().filter(|r| r.action.contains("bind")).collect();
    assert_eq!(binds.len(), 2, "le bind à mot de passe vide est audité");
    assert_eq!(binds[1].action, "bind_failure");
}

#[tokio::test]
async fn bind_readonly_est_audite_avec_ressource_null() {
    let pool = pool().await;
    let dir = PgDirectory::new(pool.clone());
    // DN unique par exécution : la base de test persiste entre les runs,
    // le harnais ne doit compter QUE ses propres entrées (comme pg_crud).
    // Le compte readonly n'est PAS un utilisateur du Core : l'événement
    // est quand même journalisé, avec resource_id NULL (choix M6).
    let ro_dn = format!("cn=readonly-{},dc=example,dc=org", Uuid::new_v4().simple());
    dir.audit_service_bind(&ro_dn, true).await.unwrap();
    dir.audit_service_bind(&ro_dn, false).await.unwrap();

    let rows = audit_by_actor(&dir, &pool, &ro_dn).await;
    assert_eq!(rows.len(), 2, "succès et échec du bind readonly audités");
    assert_eq!(rows[0].action, "bind_success");
    assert_eq!(rows[1].action, "bind_failure");
    assert!(rows.iter().all(|r| r.source == "ldap"));
    assert!(rows.iter().all(|r| r.actor == ro_dn));
    assert!(rows.iter().all(|r| r.resource_id.is_none()));
    assert!(rows.iter().all(|r| r.resource_type.is_none()));
}

// ---------------------------------------------------- atomicité de l'audit

#[tokio::test]
async fn le_audit_d_un_patch_en_echec_n_existe_pas() {
    let pool = pool().await;
    let dir = PgDirectory::new(pool.clone());
    let created = dir
        .create_user(user_input(&unique("patch-ko")))
        .await
        .unwrap();

    // Opérations : la première est valide, la seconde invalide => le
    // PATCH entier échoue, la transaction roule back : AUCUNE entrée
    // d'audit « patch » ne doit exister (l'entrée « create » reste).
    let ops = vec![
        PatchOp::Replace {
            path: Some(path("displayname")),
            value: json!("Après"),
        },
        PatchOp::Add {
            path: Some(path("inconnu")),
            value: json!("x"),
        },
    ];
    let err = dir.patch_user(created.id, ops).await;
    assert!(err.is_err(), "le patch doit échouer");

    let rows = audit_of(&pool, created.id).await;
    assert_eq!(rows.len(), 1, "seule l'entrée create existe");
    assert_eq!(rows[0].action, "create");
}

#[tokio::test]
async fn le_audit_d_un_delete_inconnu_n_existe_pas() {
    let pool = pool().await;
    let dir = PgDirectory::new(pool.clone());
    let ghost = Uuid::new_v4();

    assert!(dir.delete_user(ghost).await.is_err());
    assert!(
        audit_of(&pool, ghost).await.is_empty(),
        "rien d'audité : l'écriture n'a pas eu lieu"
    );
}

// ------------------------------------------------------------- secrets

#[tokio::test]
async fn aucun_mot_de_passe_ni_hash_dans_l_audit() {
    let pool = pool().await;
    let dir = PgDirectory::new(pool.clone());
    let name = unique("no-secret");
    let secret = "S3cret-Audit!";
    let created = dir
        .create_user(UserInput {
            password: Some(secret.into()),
            ..user_input(&name)
        })
        .await
        .unwrap();

    // Le mot de passe est rehaché puis re-vérifié pour déclencher un bind.
    let _ = dir.verify_bind(&name, secret).await.unwrap().unwrap();

    // La colonne password_hash existe bien (le hash est stocké)…
    let hash: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1")
        .bind(created.id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(hash.starts_with("$argon2"));

    // …mais ni le clair ni le hash n'apparaissent dans l'audit.
    let rows = audit_by_actor(&dir, &pool, &name).await;
    assert!(!rows.is_empty());
    for r in &rows {
        let detail = r.detail.as_ref().map(|d| d.to_string()).unwrap_or_default();
        assert!(
            !detail.to_lowercase().contains(&secret.to_lowercase()),
            "le mot de passe en clair ne doit jamais apparaître : {detail}"
        );
        assert!(
            !detail.contains("argon2") && !detail.contains("password"),
            "aucun hash ni champ password dans detail : {detail}"
        );
    }
}
