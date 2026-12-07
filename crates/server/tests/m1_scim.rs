//! Tests d'intégration M1 : la vue SCIM branchée sur le Core PostgreSQL
//! réel (docker compose, seed de dev). Critère « Terminé quand » de M1 :
//! chaque endpoint a un test d'intégration qui vérifie la forme de la
//! réponse, plus les cas limites de pagination et le 404 SCIM.

use http_body_util::BodyExt;
use ldap_scim_core::directory::{Directory, PageReq, PgDirectory};
use serde_json::Value;
use sqlx::PgPool;
use tower::ServiceExt;

const DATABASE_URL: &str = concat!(
    "postgresql://ldap_scim:ldap_scim@",
    env!("LDAP_SCIM_TEST_PG"),
    "/ldap_scim"
);
const ALICE_ID: &str = "11111111-1111-1111-1111-111111111111";
const ENGINEERING_ID: &str = "aaaa1111-1111-1111-1111-111111111111";
/// Token Bearer accepté par le router sous test (M3 : exigé partout).
const TOKEN: &str = "token-de-test-m3";

async fn app() -> axum::Router {
    let pool = PgPool::connect(DATABASE_URL)
        .await
        .expect("PostgreSQL doit être joignable sur LDAP_SCIM_TEST_PG (défaut localhost:55432) (docker compose up)");
    ldap_scim_scim::router(PgDirectory::new(pool), TOKEN)
}

async fn get(uri: &str) -> (u16, axum::http::HeaderMap, Value) {
    let response = app()
        .await
        .oneshot(
            axum::http::Request::builder()
                .uri(uri)
                .header("authorization", format!("Bearer {TOKEN}"))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let json: Value = serde_json::from_slice(&body).unwrap_or_else(|_| {
        panic!(
            "corps doit être du JSON SCIM valide: {}",
            String::from_utf8_lossy(&body)
        )
    });
    (status, headers, json)
}

fn content_type(headers: &axum::http::HeaderMap) -> String {
    headers
        .get("content-type")
        .expect("content-type présent")
        .to_str()
        .unwrap()
        .to_string()
}

#[tokio::test]
async fn service_provider_config_a_la_forme_exige() {
    let (status, headers, json) = get("/scim/v2/ServiceProviderConfig").await;
    assert_eq!(status, 200);
    assert_eq!(content_type(&headers), "application/scim+json");
    assert_eq!(
        json["schemas"][0],
        "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"
    );
    // N'annonce QUE les capacités implémentées (invariant SPEC.md) :
    // bulk n'est pas implémenté ; patch et filter le sont depuis M2.
    assert_eq!(json["patch"]["supported"], true);
    assert_eq!(json["filter"]["supported"], true);
    assert_eq!(json["bulk"]["supported"], false);
    // M3 : le bearer token est implémenté et exigé — annoncé comme tel.
    assert_eq!(json["authenticationSchemes"][0]["type"], "oauthbearertoken");
    assert_eq!(json["authenticationSchemes"][0]["supported"], true);
}

#[tokio::test]
async fn resource_types_anonce_user_et_group() {
    let (status, _, json) = get("/scim/v2/ResourceTypes").await;
    assert_eq!(status, 200);
    let resources = json["Resources"].as_array().expect("Resources");
    let ids: Vec<&str> = resources
        .iter()
        .map(|r| r["id"].as_str().unwrap())
        .collect();
    assert!(ids.contains(&"User") && ids.contains(&"Group"));
    let user = resources.iter().find(|r| r["id"] == "User").unwrap();
    assert_eq!(user["schema"], "urn:ietf:params:scim:schemas:core:2.0:User");
    assert_eq!(
        user["schemaExtensions"][0]["schema"],
        "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"
    );
}

#[tokio::test]
async fn schemas_expose_user_group_et_enterprise() {
    let (status, _, json) = get("/scim/v2/Schemas").await;
    assert_eq!(status, 200);
    let ids: Vec<&str> = json["Resources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_str().unwrap())
        .collect();
    assert!(ids.contains(&"urn:ietf:params:scim:schemas:core:2.0:User"));
    assert!(ids.contains(&"urn:ietf:params:scim:schemas:core:2.0:Group"));
    assert!(ids.contains(&"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"));
}

#[tokio::test]
async fn get_users_est_un_list_response_refletant_la_base() {
    let pool = PgPool::connect(DATABASE_URL).await.unwrap();
    let dir = PgDirectory::new(pool.clone());
    let reference = dir.list_users(PageReq::new(1, 100)).await.unwrap();

    let (status, headers, json) = get("/scim/v2/Users").await;
    assert_eq!(status, 200);
    assert_eq!(content_type(&headers), "application/scim+json");
    assert_eq!(
        json["schemas"][0],
        "urn:ietf:params:scim:api:messages:2.0:ListResponse"
    );
    assert_eq!(
        json["totalResults"].as_i64().unwrap(),
        reference.total_results
    );
    assert_eq!(json["startIndex"].as_i64().unwrap(), 1);
    assert_eq!(
        json["itemsPerPage"].as_i64().unwrap(),
        reference.items.len() as i64
    );

    // Chaque ressource a son meta, et alice apparaît avec ses groupes.
    let alice = json["Resources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["userName"] == "alice")
        .expect("alice seedée");
    assert_eq!(alice["meta"]["resourceType"], "User");
    assert!(alice["meta"]["created"].is_string());
    assert!(alice["meta"]["lastModified"].is_string());
    assert_eq!(alice["groups"][0]["value"], ENGINEERING_ID);
    assert!(
        alice["meta"]["location"]
            .as_str()
            .unwrap()
            .ends_with(&format!("/scim/v2/Users/{ALICE_ID}"))
    );
}

#[tokio::test]
async fn get_user_par_id_avec_schemas_et_meta() {
    let (status, _, json) = get(&format!("/scim/v2/Users/{ALICE_ID}")).await;
    assert_eq!(status, 200);
    assert_eq!(json["id"], ALICE_ID);
    assert_eq!(json["userName"], "alice");
    assert!(
        json["schemas"]
            .as_array()
            .unwrap()
            .contains(&"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User".into())
    );
    assert_eq!(
        json["urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"]["employeeNumber"],
        "E0001"
    );
    assert_eq!(json["meta"]["resourceType"], "User");
}

#[tokio::test]
async fn get_groups_avec_membres() {
    let (status, _, json) = get("/scim/v2/Groups").await;
    assert_eq!(status, 200);
    let engineering = json["Resources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["displayName"] == "engineering")
        .expect("engineering seedé");
    assert_eq!(engineering["meta"]["resourceType"], "Group");
    let members: Vec<&str> = engineering["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["display"].as_str().unwrap())
        .collect();
    assert!(members.contains(&"alice") && members.contains(&"bob"));
}

#[tokio::test]
async fn get_group_par_id() {
    let (status, _, json) = get(&format!("/scim/v2/Groups/{ENGINEERING_ID}")).await;
    assert_eq!(status, 200);
    assert_eq!(json["id"], ENGINEERING_ID);
    assert_eq!(json["displayName"], "engineering");
    assert_eq!(json["members"].as_array().unwrap().len(), 2);
}

// --- Cas limites de pagination (critères M1), contre la vraie base ---

#[tokio::test]
async fn pagination_start_index_inferieur_a_1_est_clampe_a_1() {
    let (_, _, json) = get("/scim/v2/Users?startIndex=0&count=2").await;
    assert_eq!(json["startIndex"].as_i64().unwrap(), 1);
    assert!(!json["Resources"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn pagination_count_zero_renvoie_vide_avec_total_exact() {
    let pool = PgPool::connect(DATABASE_URL).await.unwrap();
    let (total,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM users")
        .fetch_one(&pool)
        .await
        .unwrap();
    let (_, _, json) = get("/scim/v2/Users?count=0").await;
    assert_eq!(json["totalResults"].as_i64().unwrap(), total);
    assert_eq!(json["Resources"].as_array().unwrap().len(), 0);
    assert_eq!(json["itemsPerPage"].as_i64().unwrap(), 0);
}

#[tokio::test]
async fn pagination_apres_la_fin_renvoie_vide_avec_total_exact() {
    let pool = PgPool::connect(DATABASE_URL).await.unwrap();
    let (total,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM users")
        .fetch_one(&pool)
        .await
        .unwrap();
    let (_, _, json) = get(&format!(
        "/scim/v2/Users?startIndex={}&count=5",
        total + 1000
    ))
    .await;
    assert_eq!(json["totalResults"].as_i64().unwrap(), total);
    assert!(json["Resources"].as_array().unwrap().is_empty());
}

// --- 404 au format SCIM (critère M1) ---

#[tokio::test]
async fn user_inconnu_renvoie_404_au_format_scim() {
    let (status, headers, json) = get(&format!("/scim/v2/Users/{}", uuid::Uuid::new_v4())).await;
    assert_eq!(status, 404);
    assert_eq!(content_type(&headers), "application/scim+json");
    assert_eq!(
        json["schemas"][0],
        "urn:ietf:params:scim:api:messages:2.0:Error"
    );
    assert_eq!(json["status"], "404", "status est une chaîne");
    assert!(json["detail"].is_string());
}

#[tokio::test]
async fn group_inconnu_renvoie_404_au_format_scim() {
    let (status, _, json) = get(&format!("/scim/v2/Groups/{}", uuid::Uuid::new_v4())).await;
    assert_eq!(status, 404);
    assert_eq!(json["status"], "404");
}
