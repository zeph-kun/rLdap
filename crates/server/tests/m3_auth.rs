//! Tests d'intégration M3 : authentification Bearer et robustesse, sur une
//! base de test dédiée (`ldap_scim_m3`), comme `m2_scim_crud` avec
//! `ldap_scim_integ` : migrations, noms uniques par test, nettoyage des
//! préfixes en début de test.
//!
//! Critères « Terminé quand » de M3 :
//! - chaque code d'erreur (400, 401, 404, 409) a un test de son format ;
//! - requêtes rejouées : POST → 409, PUT → même état, DELETE → 404 ;
//! - deux POST concurrents sur le même userName → un 201 et un 409
//!   (unicité garantie par la contrainte en base, pas par un
//!   check-then-insert).

use http_body_util::BodyExt;
use ldap_scim_core::directory::PgDirectory;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

const MIGRATIONS: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

/// Token Bearer accepté par le router sous test (M3 : exigé partout).
const TOKEN: &str = "token-de-test-m3";

const DATABASE_URL_ADMIN: &str = concat!(
    "postgresql://ldap_scim:ldap_scim@",
    env!("LDAP_SCIM_TEST_PG"),
    "/ldap_scim"
);
const DATABASE_URL_M3: &str = concat!(
    "postgresql://ldap_scim:ldap_scim@",
    env!("LDAP_SCIM_TEST_PG"),
    "/ldap_scim_m3"
);

const ERROR_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:Error";

// --- Harnais : base dédiée, app, requêtes -------------------------------

async fn pool() -> PgPool {
    // Base de test dédiée, isolée du seed de dev et de ldap_scim_integ.
    let admin = PgPool::connect(DATABASE_URL_ADMIN)
        .await
        .expect("PostgreSQL doit être joignable (docker compose up)");
    let _ = sqlx::query("CREATE DATABASE ldap_scim_m3")
        .execute(&admin)
        .await;
    admin.close().await;

    let pool = PgPool::connect(DATABASE_URL_M3)
        .await
        .expect("base ldap_scim_m3");
    MIGRATIONS.run(&pool).await.expect("migrations");
    pool
}

async fn app() -> axum::Router {
    let pool = pool().await;
    ldap_scim_scim::router(PgDirectory::new(pool), TOKEN)
}

/// Requête authentifiée (Bearer) contre une app fraîche.
async fn request(method: &str, uri: &str, body: Option<Value>) -> (u16, Value) {
    request_auth(method, uri, body, Some(&format!("Bearer {TOKEN}"))).await
}

/// Requête avec contrôle fin du header `Authorization` (None = absent),
/// contre une app fraîche.
async fn request_auth(
    method: &str,
    uri: &str,
    body: Option<Value>,
    authorization: Option<&str>,
) -> (u16, Value) {
    let app = app().await;
    oneshot(app, method, uri, body, authorization).await
}

/// Requête contre une app donnée : les tests qui enchaînent partagent le
/// même annuaire ; les tests concurrents clonent le router.
async fn oneshot(
    app: axum::Router,
    method: &str,
    uri: &str,
    body: Option<Value>,
    authorization: Option<&str>,
) -> (u16, Value) {
    let mut builder = axum::http::Request::builder().method(method).uri(uri);
    if let Some(auth) = authorization {
        builder = builder.header("authorization", auth);
    }
    let body = match body {
        Some(json) => {
            builder = builder.header("content-type", "application/scim+json");
            axum::body::Body::from(serde_json::to_vec(&json).unwrap())
        }
        None => axum::body::Body::empty(),
    };
    let response = app.oneshot(builder.body(body).unwrap()).await.unwrap();
    let status = response.status().as_u16();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let json: Value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or_else(|_| {
            panic!(
                "corps doit être du JSON SCIM : {}",
                String::from_utf8_lossy(&bytes)
            )
        })
    };
    (status, json)
}

/// Nettoie les résidus des exécutions précédentes (la base dédiée persiste
/// entre les runs ; chaque test recrée ses fixtures avec des noms uniques).
async fn cleanup(prefixes: &[&str]) {
    let pool = pool().await;
    for prefix in prefixes {
        sqlx::query("DELETE FROM users WHERE user_name LIKE $1 || '%'")
            .bind(prefix)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM groups WHERE display_name LIKE $1 || '%'")
            .bind(prefix)
            .execute(&pool)
            .await
            .unwrap();
    }
}

/// Nom unique par test : les tests peuvent tourner en parallèle.
fn unique(prefix: &str) -> String {
    format!("{}_{}", prefix, uuid::Uuid::new_v4().simple())
}

/// Vérifie l'enveloppe d'erreur SCIM (RFC 7644 §3.12) : schema Error,
/// `status` en chaîne, `detail` non vide, et `scimType` présent seulement
/// quand la RFC en définit un pour ce code (uniqueness, invalidFilter...).
fn assert_error_envelope(expected_status: u16, scim_type: Option<&str>, body: &Value) {
    assert_eq!(
        body["schemas"][0], ERROR_SCHEMA,
        "schemas[0] doit être le schema Error : {body}"
    );
    assert_eq!(
        body["status"],
        json!(expected_status.to_string()),
        "status doit être la chaîne « {expected_status} » : {body}"
    );
    assert!(
        body["detail"].as_str().is_some_and(|d| !d.is_empty()),
        "detail requis : {body}"
    );
    match scim_type {
        Some(expected) => assert_eq!(
            body["scimType"], expected,
            "scimType attendu pour {expected_status} : {body}"
        ),
        None => assert!(
            body.get("scimType").is_none() || body["scimType"].is_null(),
            "pas de scimType défini par la RFC pour {expected_status} : {body}"
        ),
    }
}

fn urlencode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Copie d'une ressource sans `meta.lastModified` ni `meta.version` :
/// l'état « identique » après deux PUT porte sur les données, pas sur
/// l'horodatage ni sur le compteur d'écritures (chaque PUT en est une).
fn sans_last_modified(v: &Value) -> Value {
    let mut copy = v.clone();
    if let Some(meta) = copy["meta"].as_object_mut() {
        meta.remove("lastModified");
        meta.remove("version");
    }
    copy
}

// --- Requêtes rejouées (SPEC.md M3) ---------------------------------------

#[tokio::test]
async fn post_rejoue_meme_corps_puis_409_uniqueness() {
    cleanup(&["m3post"]).await;
    let name = unique("m3post");
    let body = json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
        "userName": name,
        "displayName": "Rejoué",
        "emails": [{ "value": format!("{name}@example.org"), "type": "work" }]
    });

    let (status, created) = request("POST", "/scim/v2/Users", Some(body.clone())).await;
    assert_eq!(status, 201, "premier POST : 201 : {created}");

    // Rejouer exactement le même corps : le userName existe déjà.
    let (status, err) = request("POST", "/scim/v2/Users", Some(body)).await;
    assert_eq!(status, 409, "rejeu du POST : 409 : {err}");
    assert_error_envelope(409, Some("uniqueness"), &err);
}

#[tokio::test]
async fn put_rejoue_le_meme_corps_deux_fois_200_etat_identique() {
    cleanup(&["m3put"]).await;
    let name = unique("m3put");
    let (status, created) = request(
        "POST",
        "/scim/v2/Users",
        Some(json!({ "userName": name, "active": true })),
    )
    .await;
    assert_eq!(status, 201, "{created}");
    let id = created["id"].as_str().unwrap().to_string();

    let body = json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
        "userName": name,
        "displayName": "Toujours Pareil",
        "emails": [{ "value": format!("{name}@example.org") }]
    });

    // PUT n°1 : 200. PUT n°2 avec le même corps : encore 200 (PUT est
    // idempotent), et l'état après le second est identique au premier.
    let (status, put1) = request("PUT", &format!("/scim/v2/Users/{id}"), Some(body.clone())).await;
    assert_eq!(status, 200, "premier PUT : 200 : {put1}");

    let (status, put2) = request("PUT", &format!("/scim/v2/Users/{id}"), Some(body)).await;
    assert_eq!(status, 200, "rejeu du PUT : 200 : {put2}");
    assert_eq!(
        sans_last_modified(&put1),
        sans_last_modified(&put2),
        "l'état renvoyé par les deux PUT doit être identique (hors lastModified)"
    );

    // L'état en base est identique : GET compare.
    let (status, got1) = request("GET", &format!("/scim/v2/Users/{id}"), None).await;
    assert_eq!(status, 200);
    let (status, got2) = request("GET", &format!("/scim/v2/Users/{id}"), None).await;
    assert_eq!(status, 200);
    assert_eq!(sans_last_modified(&got1), sans_last_modified(&got2));
    assert_eq!(got2["displayName"], "Toujours Pareil");
}

#[tokio::test]
async fn delete_rejoue_puis_404() {
    cleanup(&["m3del"]).await;
    let name = unique("m3del");
    let (status, created) =
        request("POST", "/scim/v2/Users", Some(json!({ "userName": name }))).await;
    assert_eq!(status, 201, "{created}");
    let id = created["id"].as_str().unwrap().to_string();

    let (status, _) = request("DELETE", &format!("/scim/v2/Users/{id}"), None).await;
    assert_eq!(status, 204, "premier DELETE : 204");

    // Rejouer le DELETE : la ressource n'existe plus → 404 au format SCIM.
    let (status, err) = request("DELETE", &format!("/scim/v2/Users/{id}"), None).await;
    assert_eq!(status, 404, "rejeu du DELETE : 404 : {err}");
    assert_error_envelope(404, None, &err);
}

// --- POST concurrent (SPEC.md M3) -----------------------------------------

#[tokio::test]
async fn post_concurrent_meme_username_exactement_un_201_et_un_409() {
    cleanup(&["m3conc"]).await;
    let name = unique("m3conc");
    let body = json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
        "userName": name
    });

    // Deux POST réellement simultanés sur le même router (même pool).
    // L'unicité est portée par l'index unique users_user_name_ci : le
    // perdant reçoit 23505 → DirectoryError::Uniqueness → 409, jamais un
    // check-then-insert qui laisserait passer les deux.
    let app = app().await;
    let auth = format!("Bearer {TOKEN}");
    let (first, second) = tokio::join!(
        oneshot(
            app.clone(),
            "POST",
            "/scim/v2/Users",
            Some(body.clone()),
            Some(&auth)
        ),
        oneshot(app, "POST", "/scim/v2/Users", Some(body), Some(&auth)),
    );

    let mut statuses = vec![first.0, second.0];
    statuses.sort_unstable();
    assert_eq!(
        statuses,
        vec![201, 409],
        "exactement un 201 et un 409, reçu {:?} / {:?}",
        first.1,
        second.1
    );
    let loser = if first.0 == 409 { &first.1 } else { &second.1 };
    assert_error_envelope(409, Some("uniqueness"), loser);
}

// --- Format de chaque code d'erreur (critère M3) --------------------------
//
// 409 et 404 sont déjà couverts ci-dessus (rejeux) ; ici : 400 et 401,
// chacun vérifié sur son enveloppe complète.

#[tokio::test]
async fn erreur_400_filtre_invalide_au_format_scim() {
    let (status, err) = request(
        "GET",
        &format!("/scim/v2/Users?filter={}", urlencode("userName eq")),
        None,
    )
    .await;
    assert_eq!(status, 400, "{err}");
    assert_error_envelope(400, Some("invalidFilter"), &err);
}

#[tokio::test]
async fn erreur_401_sans_token_au_format_scim() {
    // Sans header Authorization du tout.
    let (status, err) = request_auth("GET", "/scim/v2/Users", None, None).await;
    assert_eq!(status, 401, "{err}");
    assert_error_envelope(401, None, &err);

    // Mauvais token : même enveloppe, pas de distinction exploitable.
    let (status, err) = request_auth(
        "GET",
        "/scim/v2/Users",
        None,
        Some("Bearer token-de-test-m4"),
    )
    .await;
    assert_eq!(status, 401, "{err}");
    assert_error_envelope(401, None, &err);
}

#[tokio::test]
async fn erreur_404_id_inconnu_au_format_scim() {
    let (status, err) = request(
        "GET",
        &format!("/scim/v2/Users/{}", uuid::Uuid::new_v4()),
        None,
    )
    .await;
    assert_eq!(status, 404, "{err}");
    assert_error_envelope(404, None, &err);
}

#[tokio::test]
async fn erreur_409_doublon_au_format_scim() {
    cleanup(&["m3err409"]).await;
    let name = unique("m3err409");
    let (status, _) = request("POST", "/scim/v2/Users", Some(json!({ "userName": name }))).await;
    assert_eq!(status, 201);

    let (status, err) = request("POST", "/scim/v2/Users", Some(json!({ "userName": name }))).await;
    assert_eq!(status, 409, "{err}");
    assert_error_envelope(409, Some("uniqueness"), &err);
}
