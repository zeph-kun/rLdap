//! Tests M2 de la vue SCIM : CRUD, PATCH et filtrage, exécutés comme les
//! tests M1 — le router réel via `tower::ServiceExt::oneshot` sur
//! l'adaptateur `Directory` en mémoire. On n'observe que HTTP + le Core.

use axum::body::Body;
use http_body_util::BodyExt;
use ldap_scim_core::memory::InMemoryDirectory;
use ldap_scim_core::{
    Email, EnterpriseUser, Group, GroupRef, ManagerRef, MemberRef, Meta, Name, User,
};
use ldap_scim_scim::router;
use serde_json::json;
use tower::util::ServiceExt;
use uuid::Uuid;

const ENTERPRISE_SCHEMA: &str = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User";

const ALICE_ID: &str = "00000000-0000-0000-0000-000000000001";
const BOB_ID: &str = "00000000-0000-0000-0000-000000000002";
const CAROL_ID: &str = "00000000-0000-0000-0000-000000000003";
const ENGINEERS_ID: &str = "00000000-0000-0000-0000-0000000000a1";
const SALES_ID: &str = "00000000-0000-0000-0000-0000000000b2";
const INCONNU_ID: &str = "00000000-0000-0000-0000-00000000dead";

/// Token Bearer accepté par le router sous test (M3).
const TOKEN: &str = "token-de-test-m3";

// --- Fixtures (mêmes données que les tests M1) ---------------------------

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

// --- Helpers ------------------------------------------------------------

async fn request(
    method: &str,
    uri: &str,
    body: Option<serde_json::Value>,
) -> axum::http::Response<Body> {
    oneshot(router(fixture(), TOKEN), method, uri, body).await
}

/// Exécute une requête contre une application donnée : les tests qui
/// enchaînent (créer puis relire, patcher puis vérifier) partagent le
/// même annuaire.
async fn oneshot(
    app: axum::Router,
    method: &str,
    uri: &str,
    body: Option<serde_json::Value>,
) -> axum::http::Response<Body> {
    let mut builder = axum::http::Request::builder().method(method).uri(uri);
    let body = match body {
        Some(json) => {
            builder = builder.header("content-type", "application/scim+json");
            Body::from(serde_json::to_string(&json).unwrap())
        }
        None => Body::empty(),
    };
    // M3 : toutes les requêtes portent le header Bearer.
    app.oneshot(
        builder
            .header("authorization", format!("Bearer {TOKEN}"))
            .body(body)
            .unwrap(),
    )
    .await
    .unwrap()
}

async fn get(path_and_query: &str) -> axum::http::Response<Body> {
    request("GET", path_and_query, None).await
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

/// Le paramètre `filter` arrive percent-encodé dans une URL réelle.
fn filter_query(filter: &str) -> String {
    format!("/scim/v2/Users?filter={}", urlencode(filter))
}

/// Encodage minimal pour centrer les filtres dans l'URI de test.
fn urlencode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

// --- POST /Users (RFC 7644 §3.3) ----------------------------------------

#[tokio::test]
async fn post_user_repond_201_avec_location_et_ne_renvoie_jamais_le_password() {
    let app = router(fixture(), TOKEN);
    let res = oneshot(
        app.clone(),
        "POST",
        "/scim/v2/Users",
        Some(json!({
            "userName": "dave",
            "password": "s3cret!",
            "externalId": "dave-idp",
        })),
    )
    .await;
    assert_eq!(res.status(), axum::http::StatusCode::CREATED);
    assert_scim_content_type(&res);

    let location = res
        .headers()
        .get(axum::http::header::LOCATION)
        .expect("header Location requis (RFC 7644 §3.3)")
        .to_str()
        .unwrap()
        .to_string();
    let body = body_json(res).await;
    let id = body["id"].as_str().expect("id attribué par le serveur");
    assert!(
        location.ends_with(&format!("/scim/v2/Users/{id}")),
        "Location inattendu: {location}"
    );

    assert_eq!(body["userName"], json!("dave"));
    assert_eq!(body["externalId"], json!("dave-idp"));
    // active absent ≡ true (sémantique POST du Core).
    assert_eq!(body["active"], json!(true));
    assert_eq!(body["meta"]["resourceType"], json!("User"));
    // Invariant sécurité SPEC.md : le mot de passe ne sort jamais.
    assert!(
        body.get("password").is_none(),
        "password ne doit jamais apparaître: {body}"
    );

    // La ressource est réellement lisible à l'URL annoncée.
    let res = oneshot(app, "GET", &format!("/scim/v2/Users/{id}"), None).await;
    assert_eq!(res.status(), axum::http::StatusCode::OK);
    let body = body_json(res).await;
    assert!(body.get("password").is_none());
}

#[tokio::test]
async fn post_user_accepte_les_cles_json_insensibles_a_la_casse() {
    // RFC 7643 §2.1 : les noms d'attributs sont case-insensitive ; Entra
    // envoie camelCase, d'autres clients du PascalCase. Les valeurs de
    // chaînes restent intactes.
    let res = request(
        "POST",
        "/scim/v2/Users",
        Some(json!({
            "USERNAME": "Eve",
            "ExternalID": "eve-idp",
            "DisplayName": "Eve L.",
            "Name": { "FamilyName": "Lemaire", "GivenName": "Eve" },
            "ACTIVE": false,
            "EMAILS": [{ "VALUE": "Eve@Example.ORG", "TYPE": "home", "PRIMARY": true }],
            "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User": {
                "EmployeeNumber": "E-42",
                "Department": "RH",
                "Manager": { "value": BOB_ID },
            },
        })),
    )
    .await;
    assert_eq!(res.status(), axum::http::StatusCode::CREATED);
    let body = body_json(res).await;
    assert_eq!(body["userName"], json!("Eve"));
    assert_eq!(body["externalId"], json!("eve-idp"));
    assert_eq!(body["displayName"], json!("Eve L."));
    assert_eq!(body["name"]["familyName"], json!("Lemaire"));
    assert_eq!(body["name"]["givenName"], json!("Eve"));
    assert_eq!(body["active"], json!(false));
    assert_eq!(body["emails"][0]["value"], json!("Eve@Example.ORG"));
    assert_eq!(body["emails"][0]["type"], json!("home"));
    assert_eq!(body[ENTERPRISE_SCHEMA]["employeeNumber"], json!("E-42"));
    assert_eq!(body[ENTERPRISE_SCHEMA]["manager"]["value"], json!(BOB_ID));
}

#[tokio::test]
async fn post_user_urn_extension_casse_canonique_et_deformee() {
    // RFC 7643 §6 : l'URN de schéma de l'extension est un identifiant, pas
    // un nom d'attribut — `normalize_keys` préserve sa casse et la vue la
    // compare à l'URN canonique SANS la casse (robustesse clients). Un POST
    // avec la casse canonique ET un avec une casse déformée doivent tous
    // deux fonctionner et produire la même extension.
    for (urn, user) in [
        (
            "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User",
            "urn-canonique",
        ),
        (
            "URN:IETF:PARAMS:SCIM:SCHEMAS:EXTENSION:ENTERPRISE:2.0:USER",
            "urn-deforme",
        ),
    ] {
        let body = json!({
            "userName": user,
            "urn__ext": urn, // placeholder remplacé ci-dessous
        });
        // serde_json! ne peut pas interpoler une clé : on reconstruit l'objet.
        let mut body = body;
        body.as_object_mut().unwrap().remove("urn__ext");
        body.as_object_mut().unwrap().insert(
            urn.to_string(),
            json!({ "employeeNumber": "E-99", "department": "Dev" }),
        );

        let res = request("POST", "/scim/v2/Users", Some(body)).await;
        assert_eq!(
            res.status(),
            axum::http::StatusCode::CREATED,
            "l'URN {urn} doit être acceptée"
        );
        let body = body_json(res).await;
        assert_eq!(
            body[ENTERPRISE_SCHEMA]["employeeNumber"],
            json!("E-99"),
            "{urn}"
        );
        assert_eq!(body[ENTERPRISE_SCHEMA]["department"], json!("Dev"), "{urn}");
    }

    // Une URN de schéma INCONNUE reste un champ inconnu → 400 invalidValue.
    let res = request(
        "POST",
        "/scim/v2/Users",
        Some(json!({
            "userName": "urn-inconnue",
            "urn:ietf:params:scim:schemas:extension:unknown:9.9:User": { "x": 1 },
        })),
    )
    .await;
    assert_eq!(res.status(), axum::http::StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn post_user_sans_username_est_un_400_invalid_value() {
    let res = request(
        "POST",
        "/scim/v2/Users",
        Some(json!({"displayName": "Pas De Nom"})),
    )
    .await;
    assert_eq!(res.status(), axum::http::StatusCode::BAD_REQUEST);
    assert_scim_content_type(&res);
    let body = body_json(res).await;
    assert_eq!(body["status"], json!("400"));
    assert_eq!(body["scimType"], json!("invalidValue"));
}

#[tokio::test]
async fn post_user_en_doublon_est_un_409_uniqueness_insensible_a_la_casse() {
    // userName unique insensible à la casse (invariant SPEC.md) : "ALICE"
    // entre en collision avec la fixture "alice".
    let res = request("POST", "/scim/v2/Users", Some(json!({"userName": "ALICE"}))).await;
    assert_eq!(res.status(), axum::http::StatusCode::CONFLICT);
    assert_scim_content_type(&res);
    let body = body_json(res).await;
    assert_eq!(body["status"], json!("409"));
    assert_eq!(body["scimType"], json!("uniqueness"));
}

// --- POST /Groups --------------------------------------------------------

#[tokio::test]
async fn post_group_repond_201_avec_location_et_ses_membres() {
    let app = router(fixture(), TOKEN);
    let res = oneshot(
        app.clone(),
        "POST",
        "/scim/v2/Groups",
        Some(json!({
            "displayName": "Designers",
            "externalId": "des-idp",
            "members": [{ "value": ALICE_ID, "display": "ignoré à l'écriture" }],
        })),
    )
    .await;
    assert_eq!(res.status(), axum::http::StatusCode::CREATED);
    let location = res
        .headers()
        .get(axum::http::header::LOCATION)
        .expect("header Location requis")
        .to_str()
        .unwrap()
        .to_string();
    let body = body_json(res).await;
    let id = body["id"].as_str().unwrap();
    assert!(location.ends_with(&format!("/scim/v2/Groups/{id}")));
    assert_eq!(body["displayName"], json!("Designers"));
    assert_eq!(body["members"].as_array().unwrap().len(), 1);
    assert_eq!(body["members"][0]["value"], json!(ALICE_ID));

    // L'appartenance se voit côté User.groups (lecture seule).
    let res = oneshot(app, "GET", &format!("/scim/v2/Users/{ALICE_ID}"), None).await;
    let alice = body_json(res).await;
    let groups: Vec<&str> = alice["groups"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|g| g["display"] == json!("Designers"))
        .map(|g| g["value"].as_str().unwrap())
        .collect();
    assert_eq!(groups, vec![id]);
}

#[tokio::test]
async fn post_group_avec_membre_inconnu_est_un_400() {
    let res = request(
        "POST",
        "/scim/v2/Groups",
        Some(json!({"displayName": "Fantômes", "members": [{"value": INCONNU_ID}]})),
    )
    .await;
    assert_eq!(res.status(), axum::http::StatusCode::BAD_REQUEST);
    let body = body_json(res).await;
    assert_eq!(body["scimType"], json!("invalidValue"));
}

#[tokio::test]
async fn post_group_sans_displayname_est_un_400() {
    let res = request("POST", "/scim/v2/Groups", Some(json!({"externalId": "x"}))).await;
    assert_eq!(res.status(), axum::http::StatusCode::BAD_REQUEST);
    assert_scim_content_type(&res);
    let body = body_json(res).await;
    assert_eq!(body["status"], json!("400"));
}

#[tokio::test]
async fn post_group_en_doublon_est_un_409_uniqueness() {
    // Group.displayName unique, insensible à la casse (RDN LDAP).
    let res = request(
        "POST",
        "/scim/v2/Groups",
        Some(json!({"displayName": "ENGINEERS"})),
    )
    .await;
    assert_eq!(res.status(), axum::http::StatusCode::CONFLICT);
    let body = body_json(res).await;
    assert_eq!(body["status"], json!("409"));
    assert_eq!(body["scimType"], json!("uniqueness"));
}

// --- PUT (RFC 7644 §3.5.1) ----------------------------------------------

#[tokio::test]
async fn put_user_remplace_efface_lomis_mais_conserve_active() {
    // Carol est active=false dans la fixture : un PUT qui omet `active`
    // doit le CONSERVER (sémantique Core), alors que emails/name/
    // externalId omis sont effacés.
    let app = router(fixture(), TOKEN);
    let res = oneshot(
        app.clone(),
        "PUT",
        &format!("/scim/v2/Users/{CAROL_ID}"),
        Some(json!({"userName": "carol"})),
    )
    .await;
    assert_eq!(res.status(), axum::http::StatusCode::OK);
    assert_scim_content_type(&res);
    let carol = body_json(res).await;
    assert_eq!(carol["userName"], json!("carol"));
    assert_eq!(carol["active"], json!(false), "active omis = conservé");
    // Effacés : carol n'avait ni emails ni name, on vérifie sur alice.
    let res = oneshot(
        app.clone(),
        "PUT",
        &format!("/scim/v2/Users/{ALICE_ID}"),
        Some(json!({"userName": "alice", "active": true})),
    )
    .await;
    assert_eq!(res.status(), axum::http::StatusCode::OK);
    let alice = body_json(res).await;
    assert!(
        alice.get("emails").is_none(),
        "emails omis = effacé (RFC 7643 §2.5)"
    );
    assert!(alice.get("name").is_none(), "name omis = effacé");
    assert!(
        alice.get("externalId").is_none(),
        "externalId omis = effacé"
    );
    assert!(
        alice.get(ENTERPRISE_SCHEMA).is_none(),
        "extension omise = effacée"
    );
    // PUT répond la représentation complète, avec meta et groups recalculés.
    assert_eq!(alice["meta"]["resourceType"], json!("User"));
    assert_eq!(alice["groups"][0]["display"], json!("Engineers"));
}

#[tokio::test]
async fn put_user_conserve_le_password_omis_au_niveau_du_fake() {
    // Le password est write-only : sa conservation par PUT n'est PAS
    // observable par HTTP (il ne sort jamais). On la vérifie donc au
    // seam Directory lui-même, via le helper de test du fake.
    use ldap_scim_core::memory::InMemoryDirectory;
    use ldap_scim_core::{Directory, UserInput};

    let dir = InMemoryDirectory::new();
    let created = dir
        .create_user(UserInput {
            user_name: "dave".to_string(),
            password: Some("s3cret!".to_string()),
            ..UserInput::default()
        })
        .await
        .unwrap();

    // PUT sans password : le mot de passe existant est conservé.
    dir.replace_user(
        created.id,
        UserInput {
            user_name: "dave".to_string(),
            ..UserInput::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(
        dir.password_of(created.id).as_deref(),
        Some("s3cret!"),
        "PUT omis = password conservé (sémantique Core)"
    );

    // PUT avec password : remplacé.
    dir.replace_user(
        created.id,
        UserInput {
            user_name: "dave".to_string(),
            password: Some("n3w!".to_string()),
            ..UserInput::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(dir.password_of(created.id).as_deref(), Some("n3w!"));

    // Et le modèle de sortie ne l'expose pas (champ absent de `User`).
    let user = dir.get_user(created.id).await.unwrap().unwrap();
    assert_eq!(user.user_name, "dave");
}

#[tokio::test]
async fn put_user_inconnu_est_un_404() {
    let res = request(
        "PUT",
        &format!("/scim/v2/Users/{INCONNU_ID}"),
        Some(json!({"userName": "personne"})),
    )
    .await;
    assert_eq!(res.status(), axum::http::StatusCode::NOT_FOUND);
    let body = body_json(res).await;
    assert_eq!(body["status"], json!("404"));
}

#[tokio::test]
async fn put_user_sans_username_est_un_400_invalid_value() {
    let res = request(
        "PUT",
        &format!("/scim/v2/Users/{ALICE_ID}"),
        Some(json!({"displayName": "Sans Nom"})),
    )
    .await;
    assert_eq!(res.status(), axum::http::StatusCode::BAD_REQUEST);
    let body = body_json(res).await;
    assert_eq!(body["scimType"], json!("invalidValue"));
}

#[tokio::test]
async fn put_user_avec_id_non_uuid_est_un_400() {
    let res = request(
        "PUT",
        "/scim/v2/Users/pas-un-uuid",
        Some(json!({"userName": "x"})),
    )
    .await;
    assert_eq!(res.status(), axum::http::StatusCode::BAD_REQUEST);
    let body = body_json(res).await;
    assert_eq!(body["scimType"], json!("invalidValue"));
}

#[tokio::test]
async fn put_user_vers_un_username_deja_pris_est_un_409_uniqueness() {
    let res = request(
        "PUT",
        &format!("/scim/v2/Users/{ALICE_ID}"),
        Some(json!({"userName": "bob"})),
    )
    .await;
    assert_eq!(res.status(), axum::http::StatusCode::CONFLICT);
    let body = body_json(res).await;
    assert_eq!(body["scimType"], json!("uniqueness"));
}

#[tokio::test]
async fn put_group_remplace_les_membres_et_le_nom() {
    let app = router(fixture(), TOKEN);
    // Remplacement complet : members omis → vide.
    let res = oneshot(
        app.clone(),
        "PUT",
        &format!("/scim/v2/Groups/{ENGINEERS_ID}"),
        Some(json!({"displayName": "Engineering"})),
    )
    .await;
    assert_eq!(res.status(), axum::http::StatusCode::OK);
    let body = body_json(res).await;
    assert_eq!(body["displayName"], json!("Engineering"));
    assert!(body.get("members").is_none(), "members omis = effacés");
    assert!(body.get("externalId").is_none(), "externalId omis = effacé");

    // Remplacement avec members : la liste exacte remplace l'existante,
    // dédoublonnée.
    let res = oneshot(
        app.clone(),
        "PUT",
        &format!("/scim/v2/Groups/{ENGINEERS_ID}"),
        Some(json!({
            "displayName": "Engineering",
            "members": [
                {"value": ALICE_ID},
                {"value": CAROL_ID},
                {"value": CAROL_ID},
            ],
        })),
    )
    .await;
    assert_eq!(res.status(), axum::http::StatusCode::OK);
    let body = body_json(res).await;
    let members = body["members"].as_array().unwrap();
    assert_eq!(members.len(), 2, "doublons dédoublonnés: {body}");
    let values: Vec<&str> = members
        .iter()
        .map(|m| m["value"].as_str().unwrap())
        .collect();
    assert!(values.contains(&ALICE_ID));
    assert!(values.contains(&CAROL_ID));

    // L'ancienne membre n'apparaît plus dans User.groups d'alice... si :
    // alice est toujours membre. Carol apparaît désormais.
    let res = oneshot(app, "GET", &format!("/scim/v2/Users/{CAROL_ID}"), None).await;
    let carol = body_json(res).await;
    assert_eq!(
        carol["groups"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|g| g["value"] == json!(ENGINEERS_ID))
            .count(),
        1
    );
}

#[tokio::test]
async fn put_group_inconnu_est_un_404_et_doublon_de_nom_un_409() {
    let res = request(
        "PUT",
        &format!("/scim/v2/Groups/{INCONNU_ID}"),
        Some(json!({"displayName": "Personnes"})),
    )
    .await;
    assert_eq!(res.status(), axum::http::StatusCode::NOT_FOUND);

    // Renommer Engineers en « Sales » viole l'unicité du displayName.
    let res = request(
        "PUT",
        &format!("/scim/v2/Groups/{ENGINEERS_ID}"),
        Some(json!({"displayName": "sales"})),
    )
    .await;
    assert_eq!(res.status(), axum::http::StatusCode::CONFLICT);
    let body = body_json(res).await;
    assert_eq!(body["scimType"], json!("uniqueness"));
}

// --- DELETE (RFC 7644 §3.6) ---------------------------------------------

#[tokio::test]
async fn delete_user_repond_204_corps_vide_puis_404_et_retire_les_appartenances() {
    let app = router(fixture(), TOKEN);
    let res = oneshot(
        app.clone(),
        "DELETE",
        &format!("/scim/v2/Users/{ALICE_ID}"),
        None,
    )
    .await;
    assert_eq!(res.status(), axum::http::StatusCode::NO_CONTENT);
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    assert!(bytes.is_empty(), "204 = corps vide, reçu: {bytes:?}");

    // Supprimé : GET → 404, second DELETE → 404.
    let res = oneshot(
        app.clone(),
        "GET",
        &format!("/scim/v2/Users/{ALICE_ID}"),
        None,
    )
    .await;
    assert_eq!(res.status(), axum::http::StatusCode::NOT_FOUND);
    let res = oneshot(
        app.clone(),
        "DELETE",
        &format!("/scim/v2/Users/{ALICE_ID}"),
        None,
    )
    .await;
    assert_eq!(res.status(), axum::http::StatusCode::NOT_FOUND);
    let body = body_json(res).await;
    assert_eq!(body["status"], json!("404"));

    // Les appartenances partent avec l'utilisateur (cascade Core).
    let res = oneshot(app, "GET", &format!("/scim/v2/Groups/{ENGINEERS_ID}"), None).await;
    assert_eq!(res.status(), axum::http::StatusCode::OK);
    let engineers = body_json(res).await;
    assert!(
        engineers.get("members").is_none(),
        "alice doit avoir été retirée des membres: {engineers}"
    );
}

#[tokio::test]
async fn delete_group_repond_204_puis_404_et_user_groups_devient_vide() {
    let app = router(fixture(), TOKEN);
    let res = oneshot(
        app.clone(),
        "DELETE",
        &format!("/scim/v2/Groups/{SALES_ID}"),
        None,
    )
    .await;
    assert_eq!(res.status(), axum::http::StatusCode::NO_CONTENT);

    let res = oneshot(
        app.clone(),
        "GET",
        &format!("/scim/v2/Groups/{SALES_ID}"),
        None,
    )
    .await;
    assert_eq!(res.status(), axum::http::StatusCode::NOT_FOUND);
    let res = oneshot(
        app.clone(),
        "DELETE",
        &format!("/scim/v2/Groups/{SALES_ID}"),
        None,
    )
    .await;
    assert_eq!(res.status(), axum::http::StatusCode::NOT_FOUND);

    // User.groups (lecture seule, dérivée) ne référence plus Sales.
    let res = oneshot(app, "GET", &format!("/scim/v2/Users/{CAROL_ID}"), None).await;
    let carol = body_json(res).await;
    assert!(carol.get("groups").is_none(), "groups recalculés: {carol}");
}

#[tokio::test]
async fn delete_avec_id_non_uuid_est_un_400() {
    let res = request("DELETE", "/scim/v2/Users/pas-un-uuid", None).await;
    assert_eq!(res.status(), axum::http::StatusCode::BAD_REQUEST);
    let body = body_json(res).await;
    assert_eq!(body["scimType"], json!("invalidValue"));
}

// --- PATCH (RFC 7644 §3.5.2) ---------------------------------------------

/// Corps PATCH typique : "Operations" (ou "operations" après normalisation
/// des clés, RFC 7643 §2.1).
fn patch_body(ops: serde_json::Value) -> serde_json::Value {
    json!({
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
        "Operations": ops,
    })
}

#[tokio::test]
async fn patch_user_replace_sans_path_fusionne_les_attributs_fournis() {
    let app = router(fixture(), TOKEN);
    let res = oneshot(
        app.clone(),
        "PATCH",
        &format!("/scim/v2/Users/{ALICE_ID}"),
        Some(patch_body(json!([
            { "op": "Replace", "value": { "displayName": "Alice M.", "active": false } },
        ]))),
    )
    .await;
    assert_eq!(res.status(), axum::http::StatusCode::OK);
    assert_scim_content_type(&res);
    let alice = body_json(res).await;
    assert_eq!(alice["displayName"], json!("Alice M."));
    assert_eq!(alice["active"], json!(false));
    // Fusion : les attributs non fournis restent intacts.
    assert_eq!(alice["userName"], json!("alice"));
    assert_eq!(alice["emails"][0]["value"], json!("alice@example.org"));
    assert_eq!(alice["name"]["formatted"], json!("Alice Martin"));
    assert_eq!(alice["meta"]["resourceType"], json!("User"));
}

#[tokio::test]
async fn patch_user_op_add_majuscule_ajoute_un_email() {
    // Entra ID envoie "Add" : le nom d'opération est insensible à la casse
    // (critère SPEC M2). "operations" en minuscules est accepté aussi
    // (normalisation des clés entrantes).
    let app = router(fixture(), TOKEN);
    let res = oneshot(
        app.clone(),
        "PATCH",
        &format!("/scim/v2/Users/{ALICE_ID}"),
        Some(json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "operations": [
                { "op": "Add", "path": "emails",
                  "value": [{ "value": "alice@home.org", "type": "home" }] },
            ],
        })),
    )
    .await;
    assert_eq!(res.status(), axum::http::StatusCode::OK);
    let alice = body_json(res).await;
    let emails = alice["emails"].as_array().unwrap();
    assert_eq!(emails.len(), 2, "add emails = ajout au tableau: {alice}");
    assert!(emails.iter().any(|e| e["value"] == json!("alice@home.org")));
    assert!(
        emails
            .iter()
            .any(|e| e["value"] == json!("alice@example.org"))
    );
}

#[tokio::test]
async fn patch_user_remplace_le_mail_professionnel_via_filtre_de_valeur() {
    // emails[type eq "work"].value : la valeur ne remplace QUE le sous-
    // attribut de l'élément matchant le filtre (RFC 7644 §3.5.2).
    let app = router(fixture(), TOKEN);
    let res = oneshot(
        app.clone(),
        "PATCH",
        &format!("/scim/v2/Users/{ALICE_ID}"),
        Some(patch_body(json!([
            { "op": "replace", "path": "emails[type eq \"work\"].value",
              "value": "alice.martin@example.org" },
        ]))),
    )
    .await;
    assert_eq!(res.status(), axum::http::StatusCode::OK);
    let alice = body_json(res).await;
    assert_eq!(
        alice["emails"][0]["value"],
        json!("alice.martin@example.org"),
        "{alice}"
    );
    assert_eq!(alice["emails"][0]["type"], json!("work"));
    assert_eq!(alice["emails"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn patch_user_avec_path_invalide_est_un_400_invalid_path() {
    let res = request(
        "PATCH",
        &format!("/scim/v2/Users/{ALICE_ID}"),
        Some(patch_body(json!([
            { "op": "replace", "path": "emails[type eq", "value": "x" },
        ]))),
    )
    .await;
    assert_eq!(res.status(), axum::http::StatusCode::BAD_REQUEST);
    assert_scim_content_type(&res);
    let body = body_json(res).await;
    assert_eq!(body["status"], json!("400"));
    assert_eq!(body["scimType"], json!("invalidPath"));
}

#[tokio::test]
async fn patch_user_avec_attribut_inconnu_dans_le_path_est_un_400() {
    // Le path parse, mais l'attribut n'existe pas : le Core refuse
    // (invalidValue côté vue).
    let res = request(
        "PATCH",
        &format!("/scim/v2/Users/{ALICE_ID}"),
        Some(patch_body(json!([
            { "op": "replace", "path": "pseudo", "value": "x" },
        ]))),
    )
    .await;
    assert_eq!(res.status(), axum::http::StatusCode::BAD_REQUEST);
    let body = body_json(res).await;
    assert_eq!(body["status"], json!("400"));
}

#[tokio::test]
async fn patch_user_op_inconnu_ou_manquant_est_un_400() {
    for op in [Some(json!("merge")), Some(json!("")), None] {
        let mut operation = json!({ "path": "displayName", "value": "X" });
        match &op {
            Some(v) => operation["op"] = v.clone(),
            None => {
                operation.as_object_mut().unwrap().remove("op");
            }
        }
        let res = request(
            "PATCH",
            &format!("/scim/v2/Users/{ALICE_ID}"),
            Some(patch_body(json!([operation]))),
        )
        .await;
        assert_eq!(
            res.status(),
            axum::http::StatusCode::BAD_REQUEST,
            "op={op:?}"
        );
        let body = body_json(res).await;
        assert_eq!(body["status"], json!("400"));
        assert_eq!(body["scimType"], json!("invalidValue"));
    }
}

#[tokio::test]
async fn patch_user_sans_value_pour_add_ou_replace_est_un_400() {
    for op in ["add", "replace"] {
        let res = request(
            "PATCH",
            &format!("/scim/v2/Users/{ALICE_ID}"),
            Some(patch_body(json!([{ "op": op, "path": "displayName" }]))),
        )
        .await;
        assert_eq!(res.status(), axum::http::StatusCode::BAD_REQUEST, "op={op}");
        let body = body_json(res).await;
        assert_eq!(body["status"], json!("400"));
    }
}

#[tokio::test]
async fn patch_user_inconnu_est_un_404() {
    let res = request(
        "PATCH",
        &format!("/scim/v2/Users/{INCONNU_ID}"),
        Some(patch_body(
            json!([{ "op": "replace", "value": {"displayName": "X"} }]),
        )),
    )
    .await;
    assert_eq!(res.status(), axum::http::StatusCode::NOT_FOUND);
    let body = body_json(res).await;
    assert_eq!(body["status"], json!("404"));
}

#[tokio::test]
async fn patch_user_partiellement_invalide_n_applique_rien() {
    // Deux opérations : la première est valide, la seconde échoue. Le Core
    // est transactionnel — l'état observé ensuite doit être INCHANGÉ.
    let app = router(fixture(), TOKEN);
    let res = oneshot(
        app.clone(),
        "PATCH",
        &format!("/scim/v2/Users/{ALICE_ID}"),
        Some(patch_body(json!([
            { "op": "replace", "value": { "displayName": "Ne Doit Pas Rester" } },
            { "op": "add", "path": "emails",
              "value": [{ "valeur_inconnue": "x" }] },
        ]))),
    )
    .await;
    assert_eq!(res.status(), axum::http::StatusCode::BAD_REQUEST);

    let res = oneshot(app, "GET", &format!("/scim/v2/Users/{ALICE_ID}"), None).await;
    let alice = body_json(res).await;
    assert_eq!(
        alice["displayName"],
        json!("Alice Martin"),
        "rien ne doit être appliqué: {alice}"
    );
    assert_eq!(alice["emails"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn patch_user_remove_efface_un_sous_attribut() {
    let app = router(fixture(), TOKEN);
    let res = oneshot(
        app.clone(),
        "PATCH",
        &format!("/scim/v2/Users/{ALICE_ID}"),
        Some(patch_body(json!([
            { "op": "Remove", "path": "name.familyName" },
        ]))),
    )
    .await;
    assert_eq!(res.status(), axum::http::StatusCode::OK);
    let alice = body_json(res).await;
    assert!(
        alice["name"].get("familyName").is_none(),
        "sous-attribut retiré: {alice}"
    );
    assert_eq!(
        alice["name"]["givenName"],
        json!("Alice"),
        "les autres restent"
    );
}

#[tokio::test]
async fn patch_user_ne_permet_pas_de_modifer_groups_ni_id() {
    for path in ["groups", "id"] {
        let res = request(
            "PATCH",
            &format!("/scim/v2/Users/{ALICE_ID}"),
            Some(patch_body(json!([
                { "op": "replace", "path": path, "value": "x" },
            ]))),
        )
        .await;
        assert_eq!(
            res.status(),
            axum::http::StatusCode::BAD_REQUEST,
            "path={path}"
        );
    }
}

#[tokio::test]
async fn patch_group_ajoute_puis_retire_des_membres() {
    let app = router(fixture(), TOKEN);
    // Add "members" : union dédoublonnée.
    let res = oneshot(
        app.clone(),
        "PATCH",
        &format!("/scim/v2/Groups/{ENGINEERS_ID}"),
        Some(patch_body(json!([
            { "op": "Add", "path": "members", "value": [{ "value": CAROL_ID }] },
        ]))),
    )
    .await;
    assert_eq!(res.status(), axum::http::StatusCode::OK);
    let body = body_json(res).await;
    assert_eq!(body["members"].as_array().unwrap().len(), 2, "{body}");

    // Remove members[value eq "..."] : retrait ciblé du membre.
    let res = oneshot(
        app.clone(),
        "PATCH",
        &format!("/scim/v2/Groups/{ENGINEERS_ID}"),
        Some(patch_body(json!([
            { "op": "remove", "path": format!("members[value eq \"{ALICE_ID}\"]") },
        ]))),
    )
    .await;
    assert_eq!(res.status(), axum::http::StatusCode::OK);
    let body = body_json(res).await;
    let members = body["members"].as_array().unwrap();
    assert_eq!(members.len(), 1, "{body}");
    assert_eq!(members[0]["value"], json!(CAROL_ID));

    // displayName est requis (RDN LDAP) : remove interdit.
    let res = oneshot(
        app,
        "PATCH",
        &format!("/scim/v2/Groups/{ENGINEERS_ID}"),
        Some(patch_body(json!([
            { "op": "remove", "path": "displayName" },
        ]))),
    )
    .await;
    assert_eq!(res.status(), axum::http::StatusCode::BAD_REQUEST);
}

// --- Filtrage des listes (RFC 7644 §3.4.2.2) -----------------------------

#[tokio::test]
async fn filter_username_eq_renvoie_les_correspondances_insensibles_a_la_casse() {
    let res = get(&filter_query("userName eq \"ALICE\"")).await;
    assert_eq!(res.status(), axum::http::StatusCode::OK);
    let body = body_json(res).await;
    assert_eq!(body["totalResults"], json!(1));
    let resources = body["Resources"].as_array().unwrap();
    assert_eq!(resources.len(), 1);
    assert_eq!(resources[0]["userName"], json!("alice"));

    // Le nom de paramètre est insensible à la casse, comme startIndex.
    let res = get(&format!(
        "/scim/v2/Users?FILTER={}",
        urlencode("userName eq \"alice\"")
    ))
    .await;
    assert_eq!(res.status(), axum::http::StatusCode::OK);
    assert_eq!(body_json(res).await["totalResults"], json!(1));
}

#[tokio::test]
async fn filter_invalide_ou_attribut_inconnu_est_un_400_invalid_filter() {
    for filter in [
        "userName eq",
        "emails.type eq",
        "foo eq \"x\"",
        "userName pr",
    ] {
        let res = get(&filter_query(filter)).await;
        assert_eq!(
            res.status(),
            axum::http::StatusCode::BAD_REQUEST,
            "filter={filter:?}"
        );
        assert_scim_content_type(&res);
        let body = body_json(res).await;
        assert_eq!(body["status"], json!("400"));
        assert_eq!(body["scimType"], json!("invalidFilter"));
    }
}

#[tokio::test]
async fn filter_valeur_emails_exige_le_meme_element() {
    // Dana : un email « work » qui ne commence PAS par « dana » et un
    // email « home » qui commence par « dana ».
    let app = router(fixture(), TOKEN);
    let res = oneshot(
        app.clone(),
        "POST",
        "/scim/v2/Users",
        Some(json!({
            "userName": "dana",
            "emails": [
                { "value": "d.work@x.org", "type": "work" },
                { "value": "dana@home.org", "type": "home" },
            ],
        })),
    )
    .await;
    assert_eq!(res.status(), axum::http::StatusCode::CREATED);

    // emails[type eq "work" and value sw "d."] : les DEUX conditions sur
    // le MÊME élément → dana (work commence par « d. »).
    let res = oneshot(
        app.clone(),
        "GET",
        &format!(
            "/scim/v2/Users?filter={}",
            urlencode("(emails[type eq \"work\" and value sw \"d.\"])")
        ),
        None,
    )
    .await;
    assert_eq!(res.status(), axum::http::StatusCode::OK);
    let body = body_json(res).await;
    assert_eq!(body["totalResults"], json!(1), "même élément: {body}");
    assert_eq!(body["Resources"][0]["userName"], json!("dana"));

    // emails[type eq "work" and value sw "dana"] : le work de dana ne
    // commence pas par « dana », celui d'alice non plus → personne.
    let res = oneshot(
        app.clone(),
        "GET",
        &format!(
            "/scim/v2/Users?filter={}",
            urlencode("emails[type eq \"work\" and value sw \"dana\"]")
        ),
        None,
    )
    .await;
    let body = body_json(res).await;
    assert_eq!(
        body["totalResults"],
        json!(0),
        "aucun élément ne matche tout: {body}"
    );

    // emails.type eq "work" and emails.value sw "dana" : DEUX conditions
    // indépendantes → deux emails différents conviennent → dana matche.
    let res = oneshot(
        app,
        "GET",
        &format!(
            "/scim/v2/Users?filter={}",
            urlencode("emails.type eq \"work\" and emails.value sw \"dana\"")
        ),
        None,
    )
    .await;
    let body = body_json(res).await;
    assert_eq!(
        body["totalResults"],
        json!(1),
        "deux éléments distincts: {body}"
    );
    assert_eq!(body["Resources"][0]["userName"], json!("dana"));
}

#[tokio::test]
async fn filter_priorite_and_sur_or_et_parentheses() {
    // Sans parenthèses : and prioritaire → (sw "b") or (sw "c" and
    // active eq false) → bob + carol.
    let res = get(&filter_query(
        "userName sw \"b\" or userName sw \"c\" and active eq false",
    ))
    .await;
    let body = body_json(res).await;
    assert_eq!(body["totalResults"], json!(2), "{body}");

    // Parenthèses : (b or c) and active eq false → carol seule.
    let res = get(&filter_query(
        "(userName sw \"b\" or userName sw \"c\") and active eq false",
    ))
    .await;
    let body = body_json(res).await;
    assert_eq!(body["totalResults"], json!(1), "{body}");
    assert_eq!(body["Resources"][0]["userName"], json!("carol"));
}

#[tokio::test]
async fn filter_sur_active_et_displayname_de_group() {
    let res = get(&filter_query("active eq false")).await;
    let body = body_json(res).await;
    assert_eq!(body["totalResults"], json!(1));
    assert_eq!(body["Resources"][0]["userName"], json!("carol"));

    let res = get(&format!(
        "/scim/v2/Groups?filter={}",
        urlencode("displayName sw \"eng\"")
    ))
    .await;
    assert_eq!(res.status(), axum::http::StatusCode::OK);
    let body = body_json(res).await;
    assert_eq!(body["totalResults"], json!(1));
    assert_eq!(body["Resources"][0]["displayName"], json!("Engineers"));
}

#[tokio::test]
async fn filter_se_combine_avec_la_pagination() {
    let app = router(fixture(), TOKEN);
    // Deux utilisateurs commençant par « a » : alice (fixture) + ann.
    let res = oneshot(
        app.clone(),
        "POST",
        "/scim/v2/Users",
        Some(json!({"userName": "ann"})),
    )
    .await;
    assert_eq!(res.status(), axum::http::StatusCode::CREATED);

    let res = oneshot(
        app,
        "GET",
        &format!(
            "/scim/v2/Users?filter={}&count=1&startIndex=2",
            urlencode("userName sw \"a\"")
        ),
        None,
    )
    .await;
    assert_eq!(res.status(), axum::http::StatusCode::OK);
    let body = body_json(res).await;
    assert_eq!(body["totalResults"], json!(2), "total NON paginé: {body}");
    assert_eq!(body["startIndex"], json!(2));
    assert_eq!(body["itemsPerPage"], json!(1));
    assert_eq!(body["Resources"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn spc_annonce_patch_et_filter_comme_supportes() {
    // SPEC M2 : /ServiceProviderConfig n'annonce QUE les capacités
    // implémentées — PATCH et le filtrage le sont désormais.
    let res = get("/scim/v2/ServiceProviderConfig").await;
    assert_eq!(res.status(), axum::http::StatusCode::OK);
    let spc = body_json(res).await;
    assert_eq!(spc["patch"]["supported"], json!(true));
    assert_eq!(spc["filter"]["supported"], json!(true));
    assert_eq!(spc["filter"]["maxResults"], json!(200));
    // Toujours non implémentés.
    assert_eq!(spc["bulk"]["supported"], json!(false));
    assert_eq!(spc["sort"]["supported"], json!(false));
    assert_eq!(spc["etag"]["supported"], json!(false));
    assert_eq!(spc["changePassword"]["supported"], json!(false));
}

// --- Scénario complet M2 (SPEC « Terminé quand ») ------------------------

#[tokio::test]
async fn scenario_creer_filtrer_patcher_supprimer_via_http() {
    let app = router(fixture(), TOKEN);

    // 1. Créer.
    let res = oneshot(
        app.clone(),
        "POST",
        "/scim/v2/Users",
        Some(json!({"userName": "zoe", "active": true, "emails": [{"value": "zoe@x.org", "type": "work"}]})),
    )
    .await;
    assert_eq!(res.status(), axum::http::StatusCode::CREATED);
    let zoe = body_json(res).await;
    let id = zoe["id"].as_str().unwrap().to_string();
    assert_eq!(zoe["emails"][0]["type"], json!("work"));

    // 2. Filtrer (le nouveau userName doit apparaître).
    let res = oneshot(
        app.clone(),
        "GET",
        &format!("/scim/v2/Users?filter={}", urlencode("userName eq \"ZOE\"")),
        None,
    )
    .await;
    let body = body_json(res).await;
    assert_eq!(body["totalResults"], json!(1));
    assert_eq!(body["Resources"][0]["id"], json!(id));

    // 3. Patcher (Replace sans path, casse Entra).
    let res = oneshot(
        app.clone(),
        "PATCH",
        &format!("/scim/v2/Users/{id}"),
        Some(patch_body(json!([
            {"op": "Replace", "value": {"active": false, "displayName": "Zoe Z."}},
        ]))),
    )
    .await;
    assert_eq!(res.status(), axum::http::StatusCode::OK);
    let zoe = body_json(res).await;
    assert_eq!(zoe["active"], json!(false));
    assert_eq!(zoe["displayName"], json!("Zoe Z."));
    assert_eq!(
        zoe["emails"][0]["value"],
        json!("zoe@x.org"),
        "fusion, pas remplacement"
    );

    // 4. Supprimer, puis constater.
    let res = oneshot(app.clone(), "DELETE", &format!("/scim/v2/Users/{id}"), None).await;
    assert_eq!(res.status(), axum::http::StatusCode::NO_CONTENT);
    let res = oneshot(app, "GET", &format!("/scim/v2/Users/{id}"), None).await;
    assert_eq!(res.status(), axum::http::StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn filter_les_valeurs_sont_des_litteraux_pas_du_sql() {
    // Tentative d'injection via la valeur du filtre : elle est un
    // LITTÉRAL lié (paramètre lié côté Core), jamais du SQL/du code.
    // Ici : la requête réussit et ne renvoie simplement rien.
    let res = get(&filter_query("userName eq \"x' ; DROP TABLE users; --\"")).await;
    assert_eq!(res.status(), axum::http::StatusCode::OK);
    let body = body_json(res).await;
    assert_eq!(body["totalResults"], json!(0));

    // Les jokers LIKE (%/_) sont littéraux : « a%e » ne matche pas
    // « alice » (qui contiendrait a...e comme motif, pas comme chaîne).
    let res = get(&filter_query("userName eq \"a%e\"")).await;
    assert_eq!(res.status(), axum::http::StatusCode::OK);
    let body = body_json(res).await;
    assert_eq!(body["totalResults"], json!(0));
}

/// Membres d'un groupe tels que la vue les rend, triés.
async fn member_ids(app: &axum::Router, gid: &str) -> Vec<String> {
    let res = oneshot(app.clone(), "GET", &format!("/scim/v2/Groups/{gid}"), None).await;
    assert_eq!(res.status(), axum::http::StatusCode::OK);
    let body = body_json(res).await;
    let mut ids: Vec<String> = body["members"]
        .as_array()
        .map(|ms| {
            ms.iter()
                .map(|m| m["value"].as_str().unwrap().to_string())
                .collect()
        })
        .unwrap_or_default();
    ids.sort();
    ids
}

/// Groupe à deux membres (alice, bob) sur un annuaire partagé par l'app.
async fn group_of_two(app: &axum::Router) -> String {
    let res = oneshot(
        app.clone(),
        "POST",
        "/scim/v2/Groups",
        Some(json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
            "displayName": "Duo",
            "members": [{ "value": ALICE_ID }, { "value": BOB_ID }]
        })),
    )
    .await;
    assert_eq!(res.status(), axum::http::StatusCode::CREATED);
    body_json(res).await["id"].as_str().unwrap().to_string()
}

/// Entra ID, sans le drapeau `aadOptscim062020`, retire un membre avec
/// `Remove path=members value=[{"value": id}]`. Le `value` désigne les
/// membres à retirer : les autres restent (avant, le groupe était vidé).
#[tokio::test]
async fn patch_group_remove_members_avec_value_ne_retire_que_les_valeurs_listees() {
    let app = router(fixture(), TOKEN);
    let gid = group_of_two(&app).await;

    let res = oneshot(
        app.clone(),
        "PATCH",
        &format!("/scim/v2/Groups/{gid}"),
        Some(patch_body(json!([
            { "op": "Remove", "path": "members", "value": [{ "$ref": null, "value": ALICE_ID }] },
        ]))),
    )
    .await;
    assert_eq!(res.status(), axum::http::StatusCode::OK);
    assert_eq!(member_ids(&app, &gid).await, vec![BOB_ID.to_string()]);

    // Rejouer le même retrait ne change rien et ne vide pas le groupe.
    let res = oneshot(
        app.clone(),
        "PATCH",
        &format!("/scim/v2/Groups/{gid}"),
        Some(patch_body(json!([
            { "op": "Remove", "path": "members", "value": [{ "value": ALICE_ID }] },
        ]))),
    )
    .await;
    assert_eq!(res.status(), axum::http::StatusCode::OK);
    assert_eq!(member_ids(&app, &gid).await, vec![BOB_ID.to_string()]);
}

/// Un `remove` dont le `value` liste des éléments illisibles est refusé,
/// et ne retire rien : on ne revient jamais à « vider l'attribut ».
#[tokio::test]
async fn patch_group_remove_members_avec_value_illisible_est_un_400_sans_effet() {
    let app = router(fixture(), TOKEN);
    let gid = group_of_two(&app).await;

    for value in [
        json!(["pas-un-objet"]),
        json!([{ "display": "x" }]),
        json!([]),
    ] {
        let res = oneshot(
            app.clone(),
            "PATCH",
            &format!("/scim/v2/Groups/{gid}"),
            Some(patch_body(json!([
                { "op": "remove", "path": "members", "value": value },
            ]))),
        )
        .await;
        assert_eq!(res.status(), axum::http::StatusCode::BAD_REQUEST, "{value}");
        let body = body_json(res).await;
        assert_eq!(body["scimType"], json!("invalidValue"), "{value}");
    }
    let mut both = vec![ALICE_ID.to_string(), BOB_ID.to_string()];
    both.sort();
    assert_eq!(member_ids(&app, &gid).await, both);
}
