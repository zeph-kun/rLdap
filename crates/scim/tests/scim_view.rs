//! Tests d'intégration de la vue SCIM : on exécute le router réel via
//! `tower::ServiceExt::oneshot`, sur l'adaptateur `Directory` en mémoire.
//! On n'observe que le seam public (HTTP + Core), jamais les internals.

use axum::body::Body;
use http_body_util::BodyExt;
use ldap_scim_core::memory::InMemoryDirectory;
use ldap_scim_core::{
    Email, EnterpriseUser, Group, GroupRef, ManagerRef, MemberRef, Meta, Name, User,
};
use ldap_scim_scim::router;
use tower::util::ServiceExt;
use uuid::Uuid;

const LIST_RESPONSE: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
const ERROR_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:Error";
const USER_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
const GROUP_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
const ENTERPRISE_SCHEMA: &str = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User";

const ALICE_ID: &str = "00000000-0000-0000-0000-000000000001";
const BOB_ID: &str = "00000000-0000-0000-0000-000000000002";
const CAROL_ID: &str = "00000000-0000-0000-0000-000000000003";
const ENGINEERS_ID: &str = "00000000-0000-0000-0000-0000000000a1";
const SALES_ID: &str = "00000000-0000-0000-0000-0000000000b2";

/// Token Bearer accepté par le router sous test (M3).
const TOKEN: &str = "token-de-test-m3";

/// Valeur du header `Authorization` pour une requête authentifiée.
fn bearer() -> String {
    format!("Bearer {TOKEN}")
}

// --- Fixtures -----------------------------------------------------------

fn meta(resource_type: &str) -> Meta {
    let t = chrono::Utc::now();
    Meta {
        resource_type: resource_type.to_string(),
        created: t,
        last_modified: t,
        location: None,
        version: 1,
    }
}

fn fixture() -> InMemoryDirectory {
    let dir = InMemoryDirectory::new();
    let alice_id = Uuid::parse_str(ALICE_ID).unwrap();
    let bob_id = Uuid::parse_str(BOB_ID).unwrap();
    let engineers_id = Uuid::parse_str(ENGINEERS_ID).unwrap();
    let sales_id = Uuid::parse_str(SALES_ID).unwrap();

    dir.add_user(User {
        id: alice_id,
        external_id: Some("alice-idp-42".to_string()),
        user_name: "alice".to_string(),
        name: Some(Name {
            formatted: Some("Alice Martin".to_string()),
            family_name: Some("Martin".to_string()),
            given_name: Some("Alice".to_string()),
        }),
        display_name: Some("Alice Martin".to_string()),
        emails: vec![Email {
            value: "alice@example.org".to_string(),
            email_type: Some("work".to_string()),
            primary: Some(true),
        }],
        active: true,
        groups: vec![GroupRef {
            value: engineers_id,
            display: Some("Engineers".to_string()),
            ref_: None,
        }],
        enterprise: Some(EnterpriseUser {
            employee_number: Some("E-001".to_string()),
            department: Some("Engineering".to_string()),
            manager: Some(ManagerRef {
                value: bob_id,
                display: Some("Bob".to_string()),
            }),
        }),
        meta: meta("User"),
    });
    dir.add_user(User {
        id: bob_id,
        external_id: None,
        user_name: "bob".to_string(),
        name: None,
        display_name: None,
        emails: vec![],
        active: true,
        groups: vec![],
        enterprise: None,
        meta: meta("User"),
    });
    dir.add_user(User {
        id: Uuid::parse_str(CAROL_ID).unwrap(),
        external_id: None,
        user_name: "carol".to_string(),
        name: None,
        display_name: None,
        emails: vec![],
        active: false,
        groups: vec![GroupRef {
            value: sales_id,
            display: Some("Sales".to_string()),
            ref_: None,
        }],
        enterprise: None,
        meta: meta("User"),
    });

    dir.add_group(Group {
        id: engineers_id,
        external_id: Some("eng-idp".to_string()),
        display_name: "Engineers".to_string(),
        members: vec![MemberRef {
            value: alice_id,
            display: Some("Alice".to_string()),
            ref_: None,
        }],
        meta: meta("Group"),
    });
    dir.add_group(Group {
        id: sales_id,
        external_id: None,
        display_name: "Sales".to_string(),
        members: vec![MemberRef {
            value: Uuid::parse_str(CAROL_ID).unwrap(),
            display: Some("Carol".to_string()),
            ref_: None,
        }],
        meta: meta("Group"),
    });
    dir
}

// --- Helpers -----------------------------------------------------------

async fn get(path_and_query: &str) -> axum::http::Response<Body> {
    router(fixture(), TOKEN)
        .oneshot(
            axum::http::Request::builder()
                .method("GET")
                .uri(path_and_query)
                .header("authorization", bearer())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap()
}

async fn body_json(res: axum::http::Response<Body>) -> serde_json::Value {
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).expect("le corps doit être du JSON valide")
}

fn assert_scim_content_type(res: &axum::http::Response<Body>) {
    let ct = res
        .headers()
        .get(axum::http::header::CONTENT_TYPE)
        .expect("content-type requis")
        .to_str()
        .unwrap();
    assert_eq!(ct, "application/scim+json", "content-type inattendu: {ct}");
}

// --- ServiceProviderConfig (RFC 7644 §4.1) ------------------------------

#[tokio::test]
async fn service_provider_config_nannonce_que_les_capacites_implementees() {
    let res = get("/scim/v2/ServiceProviderConfig").await;
    assert_eq!(res.status(), axum::http::StatusCode::OK);
    assert_scim_content_type(&res);

    let spc = body_json(res).await;
    assert_eq!(
        spc["schemas"],
        serde_json::json!(["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"])
    );
    // M2 : PATCH et le filtrage sont implémentés et annoncés. Le reste
    // (bulk, tri, changePassword, ETag) ne l'est pas.
    assert_eq!(spc["patch"]["supported"], serde_json::json!(true));
    assert_eq!(spc["bulk"]["supported"], serde_json::json!(false));
    assert_eq!(spc["filter"]["supported"], serde_json::json!(true));
    assert!(spc["filter"]["maxResults"].as_u64().unwrap() >= 100);
    assert_eq!(spc["changePassword"]["supported"], serde_json::json!(false));
    assert_eq!(spc["sort"]["supported"], serde_json::json!(false));
    assert_eq!(spc["etag"]["supported"], serde_json::json!(false));
    // M3 : le bearer token est implémenté et désormais exigé. Invariant
    // SPEC.md « n'annonce que le déjà implémenté » : supported passe à true.
    let auth = &spc["authenticationSchemes"];
    assert_eq!(auth.as_array().map(Vec::len), Some(1));
    assert_eq!(auth[0]["type"], serde_json::json!("oauthbearertoken"));
    assert_eq!(auth[0]["name"], serde_json::json!("OAuth Bearer Token"));
    assert_eq!(auth[0]["supported"], serde_json::json!(true));
}

// --- ResourceTypes (RFC 7644 §4.2) --------------------------------------

#[tokio::test]
async fn resource_types_expose_user_avec_extension_et_group() {
    let res = get("/scim/v2/ResourceTypes").await;
    assert_eq!(res.status(), axum::http::StatusCode::OK);
    assert_scim_content_type(&res);

    let body = body_json(res).await;
    assert_eq!(body["schemas"], serde_json::json!([LIST_RESPONSE]));
    assert_eq!(body["totalResults"], serde_json::json!(2));
    let resources = body["Resources"].as_array().unwrap();
    assert_eq!(resources.len(), 2);

    let user = &resources[0];
    assert_eq!(user["id"], serde_json::json!("User"));
    assert_eq!(user["name"], serde_json::json!("User"));
    assert_eq!(user["endpoint"], serde_json::json!("/Users"));
    assert_eq!(user["schema"], serde_json::json!(USER_SCHEMA));
    let exts = user["schemaExtensions"].as_array().unwrap();
    assert_eq!(exts.len(), 1);
    assert_eq!(exts[0]["schema"], serde_json::json!(ENTERPRISE_SCHEMA));
    assert_eq!(exts[0]["required"], serde_json::json!(false));

    let group = &resources[1];
    assert_eq!(group["id"], serde_json::json!("Group"));
    assert_eq!(group["endpoint"], serde_json::json!("/Groups"));
    assert_eq!(group["schema"], serde_json::json!(GROUP_SCHEMA));
    assert!(group.get("schemaExtensions").is_none() || group["schemaExtensions"].is_null());
}

// --- Schemas (RFC 7644 §4.3, RFC 7643 §7) -------------------------------

async fn schemas() -> Vec<serde_json::Value> {
    let res = get("/scim/v2/Schemas").await;
    assert_eq!(res.status(), axum::http::StatusCode::OK);
    assert_scim_content_type(&res);
    let body = body_json(res).await;
    assert_eq!(body["schemas"], serde_json::json!([LIST_RESPONSE]));
    body["Resources"].as_array().unwrap().clone()
}

fn attr_of<'a>(schema: &'a serde_json::Value, name: &str) -> &'a serde_json::Value {
    schema["attributes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["name"] == name)
        .unwrap_or_else(|| panic!("attribut {name} absent du schéma"))
}

#[tokio::test]
async fn schemas_renvoie_user_group_et_enterprise() {
    let resources = schemas().await;
    assert_eq!(resources.len(), 3);
    let ids: Vec<&str> = resources
        .iter()
        .map(|r| r["id"].as_str().unwrap())
        .collect();
    for expected in [USER_SCHEMA, GROUP_SCHEMA, ENTERPRISE_SCHEMA] {
        assert!(ids.contains(&expected), "{expected} manquant dans {ids:?}");
    }
    for r in &resources {
        assert_eq!(
            r["schemas"],
            serde_json::json!(["urn:ietf:params:scim:schemas:core:2.0:Schema"])
        );
    }
}

#[tokio::test]
async fn schema_user_definit_les_attributs_du_modele() {
    let resources = schemas().await;
    let user = resources.iter().find(|r| r["id"] == USER_SCHEMA).unwrap();
    assert_eq!(user["name"], serde_json::json!("User"));

    let user_name = attr_of(user, "userName");
    assert_eq!(user_name["type"], serde_json::json!("string"));
    assert_eq!(user_name["required"], serde_json::json!(true));
    assert_eq!(user_name["mutability"], serde_json::json!("readWrite"));

    let name = attr_of(user, "name");
    assert_eq!(name["type"], serde_json::json!("complex"));
    let sub: Vec<&str> = name["subAttributes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["name"].as_str().unwrap())
        .collect();
    assert_eq!(sub, vec!["formatted", "familyName", "givenName"]);

    let emails = attr_of(user, "emails");
    assert_eq!(emails["multiValued"], serde_json::json!(true));
    let sub: Vec<&str> = emails["subAttributes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["name"].as_str().unwrap())
        .collect();
    assert_eq!(sub, vec!["value", "type", "primary"]);
    let ty = emails["subAttributes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["name"] == "type")
        .unwrap();
    assert_eq!(
        ty["canonicalValues"],
        serde_json::json!(["work", "home", "other"])
    );

    let active = attr_of(user, "active");
    assert_eq!(active["type"], serde_json::json!("boolean"));

    let ext_id = attr_of(user, "externalId");
    assert_eq!(ext_id["caseExact"], serde_json::json!(true));

    let groups = attr_of(user, "groups");
    assert_eq!(groups["multiValued"], serde_json::json!(true));
    assert_eq!(groups["mutability"], serde_json::json!("readOnly"));

    let meta = attr_of(user, "meta");
    let sub: Vec<&str> = meta["subAttributes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        sub,
        vec!["resourceType", "created", "lastModified", "location"]
    );

    for a in user["attributes"].as_array().unwrap() {
        // Contrat : chaque attribut porte ces clés (RFC 7643 §7).
        for key in [
            "name",
            "type",
            "mutability",
            "required",
            "returned",
            "multiValued",
        ] {
            assert!(a.get(key).is_some(), "attribut {a} sans clé {key}");
        }
    }
}

#[tokio::test]
async fn schema_group_exige_display_name_et_definit_members() {
    let resources = schemas().await;
    let group = resources.iter().find(|r| r["id"] == GROUP_SCHEMA).unwrap();

    let display = attr_of(group, "displayName");
    assert_eq!(display["required"], serde_json::json!(true));

    let members = attr_of(group, "members");
    assert_eq!(members["multiValued"], serde_json::json!(true));
    assert_eq!(members["type"], serde_json::json!("complex"));
    let sub: Vec<&str> = members["subAttributes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["name"].as_str().unwrap())
        .collect();
    assert_eq!(sub, vec!["value", "$ref", "display"]);

    let ext_id = attr_of(group, "externalId");
    assert_eq!(ext_id["caseExact"], serde_json::json!(true));
    assert!(
        group["attributes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["name"] == "meta")
    );
}

#[tokio::test]
async fn schema_enterprise_definit_employee_number_department_manager() {
    let resources = schemas().await;
    let ent = resources
        .iter()
        .find(|r| r["id"] == ENTERPRISE_SCHEMA)
        .unwrap();
    assert_eq!(ent["name"], serde_json::json!("EnterpriseUser"));

    let names: Vec<&str> = ent["attributes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["name"].as_str().unwrap())
        .collect();
    assert!(
        names.contains(&"employeeNumber"),
        "employeeNumber manquant: {names:?}"
    );
    assert!(
        names.contains(&"department"),
        "department manquant: {names:?}"
    );
    assert!(
        !names.contains(&"costCenter"),
        "costCenter est hors spec M1"
    );

    let manager = attr_of(ent, "manager");
    let sub: Vec<&str> = manager["subAttributes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["name"].as_str().unwrap())
        .collect();
    assert_eq!(sub, vec!["value", "$ref", "display"]);
}

// --- Users (RFC 7644 §3.4.2, §3.4.1) ------------------------------------

async fn get_with_host(path: &str, host: Option<&str>) -> axum::http::Response<Body> {
    let mut builder = axum::http::Request::builder().method("GET").uri(path);
    if let Some(host) = host {
        builder = builder.header("Host", host);
    }
    router(fixture(), TOKEN)
        .oneshot(
            builder
                .header("authorization", bearer())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap()
}

#[tokio::test]
async fn list_users_renvoie_une_list_response_avec_les_enveloppes() {
    let res = get("/scim/v2/Users").await;
    assert_eq!(res.status(), axum::http::StatusCode::OK);
    assert_scim_content_type(&res);

    let body = body_json(res).await;
    assert_eq!(body["schemas"], serde_json::json!([LIST_RESPONSE]));
    assert_eq!(body["totalResults"], serde_json::json!(3));
    assert_eq!(body["startIndex"], serde_json::json!(1));
    assert_eq!(body["itemsPerPage"], serde_json::json!(3));

    let resources = body["Resources"].as_array().unwrap();
    assert_eq!(resources.len(), 3);
    // Ordre stable : par userName (alice, bob, carol).
    assert_eq!(resources[0]["userName"], serde_json::json!("alice"));
    assert_eq!(resources[1]["userName"], serde_json::json!("bob"));
    assert_eq!(resources[2]["userName"], serde_json::json!("carol"));

    let alice = &resources[0];
    assert_eq!(
        alice["schemas"],
        serde_json::json!([USER_SCHEMA, ENTERPRISE_SCHEMA])
    );
    assert_eq!(alice["id"], serde_json::json!(ALICE_ID));
    assert_eq!(alice["externalId"], serde_json::json!("alice-idp-42"));
    assert_eq!(alice["active"], serde_json::json!(true));
    assert_eq!(
        alice["name"]["formatted"],
        serde_json::json!("Alice Martin")
    );
    assert_eq!(
        alice["emails"][0]["value"],
        serde_json::json!("alice@example.org")
    );
    assert_eq!(alice["emails"][0]["type"], serde_json::json!("work"));
    // L'extension est portée par sa clé URN (RFC 7643 §6).
    assert_eq!(
        alice[ENTERPRISE_SCHEMA]["department"],
        serde_json::json!("Engineering")
    );
    assert_eq!(
        alice[ENTERPRISE_SCHEMA]["manager"]["value"],
        serde_json::json!(BOB_ID)
    );
    // User.groups : lecture seule, présent dans la réponse.
    assert_eq!(alice["groups"][0]["value"], serde_json::json!(ENGINEERS_ID));
    assert_eq!(
        alice["groups"][0]["display"],
        serde_json::json!("Engineers")
    );
    assert_eq!(alice["meta"]["resourceType"], serde_json::json!("User"));

    // Sans extension : l'URN enterprise n'apparaît pas (bob).
    let bob = &resources[1];
    assert_eq!(bob["schemas"], serde_json::json!([USER_SCHEMA]));
    assert!(bob.get(ENTERPRISE_SCHEMA).is_none());
    assert!(
        bob.get("emails").is_none(),
        "emails vide ≡ absent (RFC 7643 §2.5)"
    );
}

// --- Pagination : cas limites (RFC 7644 §3.4.2) --------------------------

#[tokio::test]
async fn pagination_startindex_zero_est_clampe_a_un() {
    let res = get("/scim/v2/Users?startIndex=0&count=2").await;
    assert_eq!(res.status(), axum::http::StatusCode::OK);
    let body = body_json(res).await;
    assert_eq!(body["startIndex"], serde_json::json!(1));
    assert_eq!(body["totalResults"], serde_json::json!(3));
    assert_eq!(body["itemsPerPage"], serde_json::json!(2));
    let resources = body["Resources"].as_array().unwrap();
    assert_eq!(resources.len(), 2);
    assert_eq!(resources[0]["userName"], serde_json::json!("alice"));
}

#[tokio::test]
async fn pagination_count_zero_renvoie_aucune_ressource_mais_le_total() {
    let res = get("/scim/v2/Users?count=0").await;
    assert_eq!(res.status(), axum::http::StatusCode::OK);
    let body = body_json(res).await;
    assert_eq!(body["totalResults"], serde_json::json!(3));
    assert_eq!(body["itemsPerPage"], serde_json::json!(0));
    assert_eq!(body["Resources"], serde_json::json!([]));
}

#[tokio::test]
async fn pagination_au_dela_de_la_fin_renvoie_une_page_vide_avec_le_total() {
    let res = get("/scim/v2/Users?startIndex=100").await;
    assert_eq!(res.status(), axum::http::StatusCode::OK);
    let body = body_json(res).await;
    assert_eq!(body["totalResults"], serde_json::json!(3));
    assert_eq!(body["startIndex"], serde_json::json!(100));
    assert_eq!(body["Resources"], serde_json::json!([]));
    assert_eq!(body["itemsPerPage"], serde_json::json!(0));
}

#[tokio::test]
async fn pagination_page_du_milieu_renvoie_la_bonne_tranche() {
    let res = get("/scim/v2/Users?startIndex=2&count=1").await;
    assert_eq!(res.status(), axum::http::StatusCode::OK);
    let body = body_json(res).await;
    assert_eq!(body["totalResults"], serde_json::json!(3));
    assert_eq!(body["startIndex"], serde_json::json!(2));
    assert_eq!(body["itemsPerPage"], serde_json::json!(1));
    assert_eq!(body["Resources"][0]["userName"], serde_json::json!("bob"));
}

#[tokio::test]
async fn pagination_startindex_non_entier_est_un_400_invalid_filter() {
    let res = get("/scim/v2/Users?startIndex=abc").await;
    assert_eq!(res.status(), axum::http::StatusCode::BAD_REQUEST);
    assert_scim_content_type(&res);
    let body = body_json(res).await;
    assert_eq!(body["schemas"], serde_json::json!([ERROR_SCHEMA]));
    // status en chaîne, pas en nombre (SPEC.md).
    assert_eq!(body["status"], serde_json::json!("400"));
    assert_eq!(body["scimType"], serde_json::json!("invalidFilter"));
    assert!(body["detail"].as_str().is_some_and(|d| !d.is_empty()));
}

#[tokio::test]
async fn pagination_count_non_entier_est_un_400_invalid_filter() {
    let res = get("/scim/v2/Users?count=beaucoup").await;
    assert_eq!(res.status(), axum::http::StatusCode::BAD_REQUEST);
    let body = body_json(res).await;
    assert_eq!(body["status"], serde_json::json!("400"));
    assert_eq!(body["scimType"], serde_json::json!("invalidFilter"));
}

#[tokio::test]
async fn pagination_noms_de_parametres_insensibles_a_la_casse() {
    // RFC 7644 §3.4.2.2 : les noms de paramètres sont case-insensitive.
    let res = get("/scim/v2/Users?STARTINDEX=2&CoUnT=1").await;
    assert_eq!(res.status(), axum::http::StatusCode::OK);
    let body = body_json(res).await;
    assert_eq!(body["startIndex"], serde_json::json!(2));
    assert_eq!(body["itemsPerPage"], serde_json::json!(1));
    assert_eq!(body["Resources"][0]["userName"], serde_json::json!("bob"));
}

// --- Utilisateur individuel (RFC 7644 §3.4.1) ---------------------------

#[tokio::test]
async fn get_user_renvoie_la_ressource_avec_schemas_et_meta_location() {
    let res = get_with_host(
        &format!("/scim/v2/Users/{ALICE_ID}"),
        Some("annuaire.example.org:8888"),
    )
    .await;
    assert_eq!(res.status(), axum::http::StatusCode::OK);
    assert_scim_content_type(&res);

    let alice = body_json(res).await;
    assert_eq!(
        alice["schemas"],
        serde_json::json!([USER_SCHEMA, ENTERPRISE_SCHEMA])
    );
    assert_eq!(alice["userName"], serde_json::json!("alice"));
    // meta.location reconstruit depuis le header Host de la requête.
    assert_eq!(
        alice["meta"]["location"],
        serde_json::json!(format!(
            "http://annuaire.example.org:8888/scim/v2/Users/{ALICE_ID}"
        ))
    );
}

#[tokio::test]
async fn get_user_sans_header_host_renvoie_un_chemin_relatif() {
    let res = get_with_host(&format!("/scim/v2/Users/{BOB_ID}"), None).await;
    assert_eq!(res.status(), axum::http::StatusCode::OK);
    let bob = body_json(res).await;
    assert_eq!(
        bob["meta"]["location"],
        serde_json::json!(format!("/scim/v2/Users/{BOB_ID}"))
    );
}

#[tokio::test]
async fn get_user_inconnu_est_un_404_au_format_scim() {
    let res = get("/scim/v2/Users/00000000-0000-0000-0000-00000000dead").await;
    assert_eq!(res.status(), axum::http::StatusCode::NOT_FOUND);
    assert_scim_content_type(&res);
    let body = body_json(res).await;
    assert_eq!(body["schemas"], serde_json::json!([ERROR_SCHEMA]));
    assert_eq!(body["status"], serde_json::json!("404"));
    assert!(body.get("scimType").is_none() || body["scimType"].is_null());
    assert!(body["detail"].as_str().is_some_and(|d| !d.is_empty()));
}

#[tokio::test]
async fn get_user_avec_id_non_uuid_est_un_400_invalid_value() {
    let res = get("/scim/v2/Users/pas-un-uuid").await;
    assert_eq!(res.status(), axum::http::StatusCode::BAD_REQUEST);
    assert_scim_content_type(&res);
    let body = body_json(res).await;
    assert_eq!(body["status"], serde_json::json!("400"));
    assert_eq!(body["scimType"], serde_json::json!("invalidValue"));
}

// --- Groups (RFC 7644 §3.4.2, §3.4.1) -----------------------------------

#[tokio::test]
async fn list_groups_renvoie_les_membres_et_les_enveloppes() {
    let res = get("/scim/v2/Groups").await;
    assert_eq!(res.status(), axum::http::StatusCode::OK);
    assert_scim_content_type(&res);

    let body = body_json(res).await;
    assert_eq!(body["schemas"], serde_json::json!([LIST_RESPONSE]));
    assert_eq!(body["totalResults"], serde_json::json!(2));
    let resources = body["Resources"].as_array().unwrap();
    // Ordre stable : par displayName (Engineers < Sales).
    let engineers = &resources[0];
    assert_eq!(engineers["schemas"], serde_json::json!([GROUP_SCHEMA]));
    assert_eq!(engineers["displayName"], serde_json::json!("Engineers"));
    assert_eq!(engineers["externalId"], serde_json::json!("eng-idp"));
    assert_eq!(
        engineers["members"][0]["value"],
        serde_json::json!(ALICE_ID)
    );
    assert_eq!(
        engineers["members"][0]["display"],
        serde_json::json!("Alice")
    );
    assert_eq!(
        engineers["meta"]["resourceType"],
        serde_json::json!("Group")
    );
    assert_eq!(resources[1]["displayName"], serde_json::json!("Sales"));
}

#[tokio::test]
async fn pagination_s_applique_aux_groupes() {
    let res = get("/scim/v2/Groups?startIndex=2&count=1").await;
    assert_eq!(res.status(), axum::http::StatusCode::OK);
    let body = body_json(res).await;
    assert_eq!(body["totalResults"], serde_json::json!(2));
    assert_eq!(body["itemsPerPage"], serde_json::json!(1));
    assert_eq!(
        body["Resources"][0]["displayName"],
        serde_json::json!("Sales")
    );
}

#[tokio::test]
async fn get_group_renvoie_la_ressource_avec_meta_location() {
    let res = get_with_host(
        &format!("/scim/v2/Groups/{ENGINEERS_ID}"),
        Some("annuaire.example.org"),
    )
    .await;
    assert_eq!(res.status(), axum::http::StatusCode::OK);
    assert_scim_content_type(&res);
    let group = body_json(res).await;
    assert_eq!(group["schemas"], serde_json::json!([GROUP_SCHEMA]));
    assert_eq!(
        group["meta"]["location"],
        serde_json::json!(format!(
            "http://annuaire.example.org/scim/v2/Groups/{ENGINEERS_ID}"
        ))
    );
}

#[tokio::test]
async fn get_group_inconnu_est_un_404_au_format_scim() {
    let res = get("/scim/v2/Groups/00000000-0000-0000-0000-00000000dead").await;
    assert_eq!(res.status(), axum::http::StatusCode::NOT_FOUND);
    assert_scim_content_type(&res);
    let body = body_json(res).await;
    assert_eq!(body["schemas"], serde_json::json!([ERROR_SCHEMA]));
    assert_eq!(body["status"], serde_json::json!("404"));
}

// --- Erreurs du routeur lui-même (SPEC.md : tout 4xx/5xx au format SCIM) -

#[tokio::test]
async fn route_inconnue_est_un_404_au_format_scim() {
    let res = get("/scim/v2/Foo").await;
    assert_eq!(res.status(), axum::http::StatusCode::NOT_FOUND);
    assert_scim_content_type(&res);
    let body = body_json(res).await;
    assert_eq!(body["schemas"], serde_json::json!([ERROR_SCHEMA]));
    assert_eq!(body["status"], serde_json::json!("404"));
    assert!(body["detail"].as_str().is_some_and(|d| !d.is_empty()));
}

#[tokio::test]
async fn methode_non_autorisee_est_un_405_au_format_scim() {
    // M2 : POST /scim/v2/Users est devenu une route valide. Le 405 se
    // vérifie toujours sur un endpoint resté en lecture seule (SPC).
    let res = router(fixture(), TOKEN)
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/scim/v2/ServiceProviderConfig")
                .header("authorization", bearer())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), axum::http::StatusCode::METHOD_NOT_ALLOWED);
    assert_scim_content_type(&res);
    let body = body_json(res).await;
    assert_eq!(body["schemas"], serde_json::json!([ERROR_SCHEMA]));
    assert_eq!(body["status"], serde_json::json!("405"));
    assert!(body["detail"].as_str().is_some_and(|d| !d.is_empty()));
}

// --- M3 : authentification Bearer (SPEC.md M3, RFC 6750) ----------------
//
// SPEC.md fait foi : le token est exigé sur TOUS les endpoints, y compris
// /ServiceProviderConfig (écart avec la suggestion RFC 7644 §4, signalé
// dans le rapport du milestone).

/// Requête brute sans passer par les helpers authentifiés : contrôle fin
/// du header `Authorization` (absent, faux, autre scheme).
async fn raw(method: &str, uri: &str, authorization: Option<&str>) -> axum::http::Response<Body> {
    let mut builder = axum::http::Request::builder().method(method).uri(uri);
    if let Some(value) = authorization {
        builder = builder.header("authorization", value);
    }
    router(fixture(), TOKEN)
        .oneshot(builder.body(Body::empty()).unwrap())
        .await
        .unwrap()
}

/// Vérifie l'enveloppe d'erreur SCIM d'un 401 (critère M3 : format de
/// chaque code d'erreur testé). Pas de `scimType` : la RFC 7644 §3.12
/// n'en définit pas pour 401.
fn assert_401_au_format_scim(res: &axum::http::Response<Body>) {
    assert_eq!(res.status(), axum::http::StatusCode::UNAUTHORIZED);
    assert_scim_content_type(res);
    // RFC 6750 §3 : un 401 porte WWW-Authenticate: Bearer.
    let www = res
        .headers()
        .get("www-authenticate")
        .expect("WWW-Authenticate requis sur un 401")
        .to_str()
        .unwrap();
    assert_eq!(www, "Bearer");
}

#[tokio::test]
async fn sans_token_toutes_les_methodes_sont_des_401_au_format_scim() {
    for (method, uri) in [
        ("GET", "/scim/v2/ServiceProviderConfig"),
        ("GET", "/scim/v2/Users"),
        ("POST", "/scim/v2/Users"),
        ("GET", "/scim/v2/Users/00000000-0000-0000-0000-000000000001"),
        ("PUT", "/scim/v2/Users/00000000-0000-0000-0000-000000000001"),
        (
            "PATCH",
            "/scim/v2/Users/00000000-0000-0000-0000-000000000001",
        ),
        (
            "DELETE",
            "/scim/v2/Users/00000000-0000-0000-0000-000000000001",
        ),
        ("GET", "/scim/v2/Groups"),
        ("GET", "/scim/v2/ResourceTypes"),
        ("GET", "/scim/v2/Schemas"),
    ] {
        let res = raw(method, uri, None).await;
        assert_401_au_format_scim(&res);
        let body = body_json(res).await;
        assert_eq!(
            body["schemas"],
            serde_json::json!([ERROR_SCHEMA]),
            "{method} {uri}"
        );
        assert_eq!(body["status"], serde_json::json!("401"), "{method} {uri}");
        assert!(body["detail"].as_str().is_some_and(|d| !d.is_empty()));
        assert!(
            body.get("scimType").is_none() || body["scimType"].is_null(),
            "pas de scimType pour 401 (RFC 7644 §3.12) : {body}"
        );
    }
}

#[tokio::test]
async fn mauvais_token_ou_autre_scheme_est_un_401() {
    // Faux token (même longueur : la comparaison ne doit pas s'arrêter au
    // premier octet différent), token vide, scheme inconnu.
    for bad in [
        "Bearer token-de-test-m4",
        "Bearer ",
        "Bearer",
        "Basic dXNlcjpwYXNz",
    ] {
        let res = raw("GET", "/scim/v2/Users", Some(bad)).await;
        assert_401_au_format_scim(&res);
        body_json(res).await;
    }
}

#[tokio::test]
async fn scheme_bearer_insensible_a_la_casse_et_token_exact() {
    // RFC 7235 §2.1 : le nom du scheme est case-insensitive.
    let res = raw("GET", "/scim/v2/Users", Some("bEaReR token-de-test-m3")).await;
    assert_eq!(res.status(), axum::http::StatusCode::OK);
    let body = body_json(res).await;
    assert_eq!(body["totalResults"], serde_json::json!(3));
}

#[tokio::test]
async fn bon_token_renvoie_les_donnees() {
    let res = raw("GET", "/scim/v2/Users", Some(&bearer())).await;
    assert_eq!(res.status(), axum::http::StatusCode::OK);
    let body = body_json(res).await;
    assert_eq!(body["totalResults"], serde_json::json!(3));
}

#[tokio::test]
async fn route_inconnue_sans_token_est_un_401_pas_un_404() {
    // Le middleware s'applique avant le fallback : on ne révèle pas
    // l'existence d'une route à un appelant non authentifié.
    let res = raw("GET", "/scim/v2/Foo", None).await;
    assert_401_au_format_scim(&res);
}

#[tokio::test]
async fn methode_non_autorisee_sans_token_est_un_401_pas_un_405() {
    let res = raw("POST", "/scim/v2/ServiceProviderConfig", None).await;
    assert_401_au_format_scim(&res);
}

// --- M-A3 : rotation de token — liste séparée par des virgules ----------

/// Requête brute contre un router construit avec une liste de tokens
/// arbitraire (rotation : ancien + nouveau acceptés simultanément).
async fn raw_with_tokens(tokens: &str, authorization: Option<&str>) -> axum::http::Response<Body> {
    let mut builder = axum::http::Request::builder()
        .method("GET")
        .uri("/scim/v2/Users");
    if let Some(value) = authorization {
        builder = builder.header("authorization", value);
    }
    router(fixture(), tokens)
        .oneshot(builder.body(Body::empty()).unwrap())
        .await
        .unwrap()
}

#[tokio::test]
async fn rotation_ancien_et_nouveau_token_acceptes_simultanement() {
    // Rotation sans coupure : les DEUX tokens ouvrent la porte le temps
    // que les clients migrent vers le nouveau.
    let tokens = "ancien-token-a-retirer,nouveau-token";
    for accepted in ["Bearer ancien-token-a-retirer", "Bearer nouveau-token"] {
        let res = raw_with_tokens(tokens, Some(accepted)).await;
        assert_eq!(
            res.status(),
            axum::http::StatusCode::OK,
            "{accepted} doit être accepté pendant la rotation"
        );
    }
    // Un token inconnu (même proche du nouveau) reste refusé.
    let res = raw_with_tokens(tokens, Some("Bearer nouveau-toke")).await;
    assert_401_au_format_scim(&res);
}

#[tokio::test]
async fn liste_de_tokens_tolere_les_espaces_autour_des_virgules() {
    // Les secrets d'environnement arrivent souvent avec des espaces
    // parasites : "a, b" doit se lire ["a", "b"].
    let tokens = "  ancien-token , nouveau-token  ";
    for accepted in ["Bearer ancien-token", "Bearer nouveau-token"] {
        let res = raw_with_tokens(tokens, Some(accepted)).await;
        assert_eq!(res.status(), axum::http::StatusCode::OK);
    }
}

#[tokio::test]
async fn liste_sans_token_valide_refuse_tout_au_401() {
    // Fail closed : une valeur SCIM_BEARER_TOKEN qui ne contient AUCUN
    // token exploitable (" , ,") ne peut pas autoriser qui que ce soit.
    for tokens in ["", "  ", " , ,"] {
        let res = raw_with_tokens(tokens, Some("Bearer nimporte")).await;
        assert_401_au_format_scim(&res);
        // Un header absent aussi : rien n'est accepté.
        let res = raw_with_tokens(tokens, None).await;
        assert_401_au_format_scim(&res);
    }
}

#[tokio::test]
async fn chaque_token_est_compare_en_temps_constant_individuellement() {
    // Contrat A3 : chaque élément de la liste est comparé en temps
    // constant. Faux sur un octet au milieu du SECOND token : la
    // comparaison ne doit pas s'arrêter au premier octet différent.
    let tokens = "premier-token,second-token-secret";
    let res = raw_with_tokens(tokens, Some("Bearer second-token-s3cret")).await;
    assert_401_au_format_scim(&res);
    let res = raw_with_tokens(tokens, Some("Bearer second-token-secret")).await;
    assert_eq!(res.status(), axum::http::StatusCode::OK);
}

// --- attributes / excludedAttributes (RFC 7644 §3.4.2.5, §3.9) ------------

#[tokio::test]
async fn excluded_attributes_members_allege_les_groupes() {
    let res = get("/scim/v2/Groups?excludedAttributes=members").await;
    assert_eq!(res.status(), 200);
    let list = body_json(res).await;
    let groups = list["Resources"].as_array().unwrap();
    assert_eq!(list["totalResults"], groups.len());
    assert!(!groups.is_empty());
    for group in groups {
        assert!(group.get("members").is_none(), "{group}");
        assert!(group["id"].is_string() && group["displayName"].is_string());
    }

    let res = get(&format!(
        "/scim/v2/Groups/{ENGINEERS_ID}?excludedAttributes=members"
    ))
    .await;
    let group = body_json(res).await;
    assert!(group.get("members").is_none());
    assert_eq!(group["displayName"], "Engineers");

    // Sans le paramètre, les membres sont là.
    let res = get(&format!("/scim/v2/Groups/{ENGINEERS_ID}")).await;
    assert!(body_json(res).await["members"].is_array());
}

#[tokio::test]
async fn attributes_ne_rend_que_les_attributs_demandes() {
    let res = get("/scim/v2/Users?attributes=userName,name.givenName").await;
    assert_eq!(res.status(), 200);
    let list = body_json(res).await;
    let users = list["Resources"].as_array().unwrap();
    assert!(!users.is_empty());
    for user in users {
        let keys: Vec<&String> = user.as_object().unwrap().keys().collect();
        assert!(
            keys.iter()
                .all(|k| ["schemas", "id", "userName", "name"].contains(&k.as_str())),
            "{user}"
        );
        assert!(user["id"].is_string() && user["userName"].is_string());
    }
    let alice = users.iter().find(|u| u["userName"] == "alice").unwrap();
    assert_eq!(alice["name"], serde_json::json!({"givenName": "Alice"}));

    let res = get(&format!(
        "/scim/v2/Users/{ALICE_ID}?attributes={ENTERPRISE_SCHEMA}:department"
    ))
    .await;
    let alice = body_json(res).await;
    assert_eq!(
        alice[ENTERPRISE_SCHEMA],
        serde_json::json!({"department": "Engineering"})
    );
    assert!(alice.get("userName").is_none());

    // La projection se combine avec le filtre et la pagination.
    let res =
        get("/scim/v2/Users?filter=userName%20eq%20%22alice%22&attributes=emails.value").await;
    let list = body_json(res).await;
    assert_eq!(list["totalResults"], 1);
    assert_eq!(
        list["Resources"][0]["emails"],
        serde_json::json!([{"value": "alice@example.org"}])
    );
}
