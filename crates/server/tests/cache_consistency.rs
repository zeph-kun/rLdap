//! Tests de cohérence de l'index RAM partagé (`CachedDirectory`).
//!
//! Le binaire sert les deux vues depuis UNE instance partagée du
//! `CachedDirectory` : ce fichier prouve ce câblage — une écriture via la
//! vue SCIM est visible immédiatement par la vue LDAP, sans rechargement,
//! parce que les deux clones partagent le même état en RAM. PostgreSQL
//! reste la source de vérité (write-through).
//!
//! À la différence de m5_consistency (vues montées sur PgDirectory
//! direct), chaque test ici construit le harnais avec le CACHE.

use http_body_util::BodyExt;
use ldap_scim_core::cache::CachedDirectory;
use ldap_scim_core::directory::PgDirectory;
use ldap_scim_ldap::{LdapConfig, serve};
use ldap3::{Ldap, LdapConnAsync, Scope};
use serde_json::{Value, json};
use sqlx::PgPool;
use std::net::SocketAddr;
use std::sync::Arc;
use tower::ServiceExt;
use uuid::Uuid;

const MIGRATIONS: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

const TOKEN: &str = "token-de-test-cache";
const ADMIN_URL: &str = concat!(
    "postgresql://ldap_scim:ldap_scim@",
    env!("LDAP_SCIM_TEST_PG"),
    "/ldap_scim"
);
const TEST_URL: &str = concat!(
    "postgresql://ldap_scim:ldap_scim@",
    env!("LDAP_SCIM_TEST_PG"),
    "/ldap_scim_cachewired"
);
const RO_DN: &str = "cn=readonly,dc=example,dc=org";
const RO_PW: &str = "ro-secret-cachewired";

// ------------------------------------------------------------- harnais

struct Harness {
    app: axum::Router,
    addr: SocketAddr,
}

/// Les deux vues sur UN MÊME CachedDirectory (clones partageant l'état) :
/// c'est exactement le câblage de `main.rs`.
async fn harness(prefix: &str) -> Harness {
    let pool = pool(prefix).await;

    // Un seul index RAM pour les deux vues, exactement comme main.rs.
    let directory = CachedDirectory::load(PgDirectory::new(pool))
        .await
        .expect("cache chargé");

    let app = ldap_scim_scim::router(directory.clone(), TOKEN);

    let addr = serve(
        Arc::new(directory),
        LdapConfig {
            bind: "127.0.0.1:0".parse().unwrap(),
            readonly_dn: RO_DN.into(),
            readonly_password: RO_PW.into(),
            ..Default::default()
        },
    )
    .await
    .expect("serveur LDAP démarré");

    Harness { app, addr }
}

async fn pool(prefix: &str) -> PgPool {
    let admin = PgPool::connect(ADMIN_URL)
        .await
        .expect("PostgreSQL joignable (docker compose up)");
    let _ = sqlx::query("CREATE DATABASE ldap_scim_cachewired")
        .execute(&admin)
        .await;
    admin.close().await;

    let pool = PgPool::connect(TEST_URL).await.expect("base de test");
    MIGRATIONS.run(&pool).await.expect("migrations");
    // users d'abord (CASCADE memberships), puis groups.
    for (table, column) in [("users", "user_name"), ("groups", "display_name")] {
        sqlx::query(&format!(
            "DELETE FROM {table} WHERE {column} LIKE $1 || '%'"
        ))
        .bind(format!("{prefix}%"))
        .execute(&pool)
        .await
        .unwrap();
    }
    pool
}

async fn request(app: &axum::Router, method: &str, uri: &str, body: Option<Value>) -> (u16, Value) {
    let mut builder = axum::http::Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {TOKEN}"));
    let body = match body {
        Some(v) => {
            builder = builder.header("content-type", "application/scim+json");
            axum::body::Body::from(serde_json::to_vec(&v).unwrap())
        }
        None => axum::body::Body::empty(),
    };
    let response = app
        .clone()
        .oneshot(builder.body(body).unwrap())
        .await
        .unwrap();
    let status = response.status().as_u16();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let json: Value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).expect("corps JSON SCIM")
    };
    (status, json)
}

/// Connexion cliente liée au compte readonly (même harnais que m5).
async fn ro_bound(addr: SocketAddr) -> Ldap {
    let (conn, mut ldap) = LdapConnAsync::new(&format!("ldap://{addr}")).await.unwrap();
    ldap3::drive!(conn);
    ldap.simple_bind(RO_DN, RO_PW)
        .await
        .unwrap()
        .success()
        .unwrap();
    ldap
}

async fn ldap_search_one(
    addr: SocketAddr,
    base: &str,
    filter: &str,
    attrs: &[&str],
) -> Option<ldap3::SearchEntry> {
    let mut ldap = ro_bound(addr).await;
    let (raw, _res) = ldap
        .search(base, Scope::Subtree, filter, attrs)
        .await
        .unwrap()
        .success()
        .unwrap();
    ldap.unbind().await.unwrap();
    raw.into_iter().next().map(ldap3::SearchEntry::construct)
}

fn unique(prefix: &str) -> String {
    format!("{prefix}_{}", Uuid::new_v4().simple())
}

// ---------------------------------------------------------------- tests

/// Le cœur du câblage : écrit SCIM → lecture LDAP IMMÉDIATE, sans reload.
#[tokio::test]
async fn ecriture_scim_visible_immediatement_cote_ldap() {
    let prefix = unique("cache1");
    let h = harness(&prefix).await;
    let name = format!("u-{prefix}");

    // SCIM : création.
    let (status, user) = request(
        &h.app,
        "POST",
        "/scim/v2/Users",
        Some(json!({
            "userName": name,
            "displayName": format!("Cached {prefix}"),
            "active": true
        })),
    )
    .await;
    assert_eq!(status, 201, "{user}");
    let id = user["id"].as_str().unwrap().to_string();

    // LDAP : visible immédiatement (index RAM partagé, pas de relecture SQL).
    let entry = ldap_search_one(
        h.addr,
        "ou=people,dc=example,dc=org",
        &format!("(uid={name})"),
        &["uid", "entryUUID"],
    )
    .await
    .expect("créé via SCIM, visible côté LDAP");
    assert_eq!(
        entry
            .attrs
            .get("entryUUID")
            .and_then(|v| v.first().map(String::as_str)),
        Some(id.as_str())
    );
}

/// Renommage via SCIM : l'index uid en RAM suit SANS relecture SQL.
#[tokio::test]
async fn renommage_scim_suivi_par_l_index_ram() {
    let prefix = unique("cache2");
    let h = harness(&prefix).await;
    let name = format!("u-{prefix}");
    let new_name = format!("v-{prefix}");

    let (_, user) = request(
        &h.app,
        "POST",
        "/scim/v2/Users",
        Some(json!({ "userName": name, "displayName": "Avant" })),
    )
    .await;
    let id = user["id"].as_str().unwrap().to_string();

    // SCIM : renommage (D4).
    let (status, _) = request(
        &h.app,
        "PATCH",
        &format!("/scim/v2/Users/{id}"),
        Some(json!({
            "Operations": [
                { "op": "replace", "path": "userName", "value": new_name }
            ]
        })),
    )
    .await;
    assert_eq!(status, 200);

    // LDAP : ancien nom introuvable, nouveau présent, même entryUUID.
    assert!(
        ldap_search_one(
            h.addr,
            "ou=people,dc=example,dc=org",
            &format!("(uid={name})"),
            &["uid"]
        )
        .await
        .is_none(),
        "l'ancien userName ne doit plus exister côté LDAP"
    );
    let entry = ldap_search_one(
        h.addr,
        "ou=people,dc=example,dc=org",
        &format!("(uid={new_name})"),
        &["uid", "entryUUID"],
    )
    .await
    .expect("nouveau userName visible immédiatement");
    assert_eq!(
        entry
            .attrs
            .get("entryUUID")
            .and_then(|v| v.first().map(String::as_str)),
        Some(id.as_str()),
        "identité stable par entryUUID"
    );
}

/// Membres de groupe : write-through du cache inverse d'appartenance.
#[tokio::test]
async fn membres_de_groupe_suivis_par_le_cache_partage() {
    let prefix = unique("cache3");
    let h = harness(&prefix).await;
    let uname = format!("u-{prefix}");
    let gname = format!("g-{prefix}");

    let (_, user) = request(
        &h.app,
        "POST",
        "/scim/v2/Users",
        Some(json!({ "userName": uname })),
    )
    .await;
    let uid = user["id"].as_str().unwrap().to_string();

    let (_, group) = request(
        &h.app,
        "POST",
        "/scim/v2/Groups",
        Some(json!({ "displayName": gname, "members": [{ "value": uid }] })),
    )
    .await;
    let gid = group["id"].as_str().unwrap().to_string();

    // LDAP : member + memberOf visibles immédiatement.
    let g = ldap_search_one(
        h.addr,
        "ou=groups,dc=example,dc=org",
        &format!("(cn={gname})"),
        &["member"],
    )
    .await
    .expect("groupe visible");
    assert_eq!(
        g.attrs
            .get("member")
            .and_then(|v| v.first().map(String::as_str)),
        Some(format!("uid={uname},ou=people,dc=example,dc=org").as_str())
    );
    let u = ldap_search_one(
        h.addr,
        "ou=people,dc=example,dc=org",
        &format!("(uid={uname})"),
        &["memberOf"],
    )
    .await
    .expect("utilisateur visible");
    assert_eq!(
        u.attrs
            .get("memberOf")
            .and_then(|v| v.first().map(String::as_str)),
        Some(format!("cn={gname},ou=groups,dc=example,dc=org").as_str())
    );

    // SCIM : retrait du membre.
    let (status, _) = request(
        &h.app,
        "PATCH",
        &format!("/scim/v2/Groups/{gid}"),
        Some(json!({
            "Operations": [
                { "op": "remove", "path": format!("members[value eq \"{uid}\"]") }
            ]
        })),
    )
    .await;
    assert_eq!(status, 200);

    // LDAP : member et memberOf disparus sans relecture SQL.
    let g = ldap_search_one(
        h.addr,
        "ou=groups,dc=example,dc=org",
        &format!("(cn={gname})"),
        &["member"],
    )
    .await
    .expect("groupe toujours là");
    assert!(!g.attrs.contains_key("member"), "member retiré : {g:?}");
    let u = ldap_search_one(
        h.addr,
        "ou=people,dc=example,dc=org",
        &format!("(uid={uname})"),
        &["memberOf"],
    )
    .await
    .expect("utilisateur toujours là");
    assert!(!u.attrs.contains_key("memberOf"), "memberOf retiré : {u:?}");
}

/// Suppression via SCIM : disparition immédiate côté LDAP (les deux vues).
#[tokio::test]
async fn suppression_scim_disparait_immediatement_cote_ldap() {
    let prefix = unique("cache4");
    let h = harness(&prefix).await;
    let name = format!("u-{prefix}");

    let (_, user) = request(
        &h.app,
        "POST",
        "/scim/v2/Users",
        Some(json!({ "userName": name })),
    )
    .await;
    let id = user["id"].as_str().unwrap().to_string();

    let (status, _) = request(&h.app, "DELETE", &format!("/scim/v2/Users/{id}"), None).await;
    assert_eq!(status, 204);

    assert!(
        ldap_search_one(
            h.addr,
            "ou=people,dc=example,dc=org",
            &format!("(uid={name})"),
            &["uid"]
        )
        .await
        .is_none(),
        "supprimé en SCIM = introuvable en LDAP"
    );
}
