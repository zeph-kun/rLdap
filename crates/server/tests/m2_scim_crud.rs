//! Tests d'intégration M2 : CRUD, filtrage et PATCH via HTTP réel
//! (vue SCIM + Core PostgreSQL), sur une base de test dédiée.
//!
//! Critères « Terminé quand » de M2 :
//! - scénario créer, filtrer, patcher, supprimer via HTTP ;
//! - `emails[type eq "work" and value co "x"]` exige les deux conditions
//!   sur le MÊME email, alors que `emails.type eq "work" and emails.value
//!   co "x"` accepte deux emails différents ;
//! - priorité and/or, filtre invalide, tentative d'injection SQL, PATCH
//!   partiellement en échec : testés.

use http_body_util::BodyExt;
use ldap_scim_core::directory::PgDirectory;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

const MIGRATIONS: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

/// Token Bearer accepté par le router sous test (M3 : exigé partout).
const TOKEN: &str = "token-de-test-m3";

async fn pool() -> PgPool {
    // Base de test dédiée, isolée du seed de dev.
    let admin = PgPool::connect(concat!(
        "postgresql://ldap_scim:ldap_scim@",
        env!("LDAP_SCIM_TEST_PG"),
        "/ldap_scim"
    ))
    .await
    .expect("PostgreSQL doit être joignable (docker compose up)");
    let _ = sqlx::query("CREATE DATABASE ldap_scim_integ")
        .execute(&admin)
        .await;
    admin.close().await;

    let pool = PgPool::connect(concat!(
        "postgresql://ldap_scim:ldap_scim@",
        env!("LDAP_SCIM_TEST_PG"),
        "/ldap_scim_integ"
    ))
    .await
    .expect("base ldap_scim_integ");
    MIGRATIONS.run(&pool).await.expect("migrations");
    pool
}

async fn app() -> axum::Router {
    let pool = pool().await;
    ldap_scim_scim::router(PgDirectory::new(pool), TOKEN)
}

async fn request(method: &str, uri: &str, body: Option<Value>) -> (u16, Value) {
    let mut builder = axum::http::Request::builder()
        .method(method)
        .uri(uri)
        // M3 : toutes les requêtes portent le header Bearer.
        .header("authorization", format!("Bearer {TOKEN}"));
    let body = match body {
        Some(json) => {
            builder = builder.header("content-type", "application/scim+json");
            axum::body::Body::from(serde_json::to_vec(&json).unwrap())
        }
        None => axum::body::Body::empty(),
    };
    let response = app()
        .await
        .oneshot(builder.body(body).unwrap())
        .await
        .unwrap();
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

#[tokio::test]
async fn scenario_complet_cree_filtre_patche_supprime() {
    let name = unique("scenario");

    // Créer.
    let (status, user) = request(
        "POST",
        "/scim/v2/Users",
        Some(json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
            "userName": name,
            "active": true,
            "emails": [{ "value": format!("{name}@example.org"), "type": "work" }],
            "password": "mot-de-passe-test-123"
        })),
    )
    .await;
    assert_eq!(status, 201, "POST renvoie 201 : {user}");
    let id = user["id"].as_str().unwrap().to_string();
    assert!(
        user.get("password").is_none(),
        "jamais de mot de passe en réponse"
    );
    assert!(user["meta"]["created"].is_string());

    // Filtrer.
    let (status, list) = request(
        "GET",
        &format!(
            "/scim/v2/Users?filter={}",
            urlencode(&format!("userName eq \"{name}\""))
        ),
        None,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(
        list["totalResults"], 1,
        "le filtre retrouve l'utilisateur créé : {list}"
    );

    // Patcher (add d'un email).
    let (status, patched) = request(
        "PATCH",
        &format!("/scim/v2/Users/{id}"),
        Some(json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [
                { "op": "Add", "path": "emails", "value": [
                    { "value": format!("perso@{name}.org"), "type": "home" }
                ]}
            ]
        })),
    )
    .await;
    assert_eq!(status, 200, "PATCH Add (casse Entra) : {patched}");
    assert_eq!(patched["emails"].as_array().unwrap().len(), 2);

    // Vérifier.
    let (status, got) = request("GET", &format!("/scim/v2/Users/{id}"), None).await;
    assert_eq!(status, 200);
    assert_eq!(got["emails"].as_array().unwrap().len(), 2);

    // Supprimer.
    let (status, _) = request("DELETE", &format!("/scim/v2/Users/{id}"), None).await;
    assert_eq!(status, 204);
    let (status, _) = request("GET", &format!("/scim/v2/Users/{id}"), None).await;
    assert_eq!(status, 404);
}

/// Le cœur de la spec M2 : le filtre de valeur porte sur le MÊME élément.
#[tokio::test]
async fn filtre_de_valeur_exige_le_meme_email() {
    cleanup(&["emailsa", "emailsb"]).await;
    // alice : work = "pro", home = "secretxyz"
    // bob   : work = "autre", home = "rien"
    // => emails[type eq "work" and value co "secretxyz"] : 0 (aucun email
    //    n'est à la fois work ET contient secretxyz).
    // => emails.type eq "work" and emails.value co "secretxyz" : 1 (les deux
    //    conditions peuvent matcher deux emails différents d'alice).
    let a = unique("emailsa");
    let b = unique("emailsb");
    request(
        "POST",
        "/scim/v2/Users",
        Some(json!({
            "userName": a,
            "emails": [
                { "value": "pro@example.org", "type": "work" },
                { "value": "secretxyz@example.org", "type": "home" }
            ]
        })),
    )
    .await;
    request(
        "POST",
        "/scim/v2/Users",
        Some(json!({
            "userName": b,
            "emails": [
                { "value": "autre@example.org", "type": "work" },
                { "value": "rien@example.org", "type": "home" }
            ]
        })),
    )
    .await;

    let (_, same) = request(
        "GET",
        &format!(
            "/scim/v2/Users?filter={}",
            urlencode(r#"emails[type eq "work" and value co "secretxyz"]"#)
        ),
        None,
    )
    .await;
    assert_eq!(
        same["totalResults"], 0,
        "les deux conditions doivent porter sur le MÊME email : {same}"
    );

    let (_, separate) = request(
        "GET",
        &format!(
            "/scim/v2/Users?filter={}",
            urlencode(r#"emails.type eq "work" and emails.value co "secretxyz""#)
        ),
        None,
    )
    .await;
    assert_eq!(
        separate["totalResults"], 1,
        "deux emails différents peuvent satisfaire les conditions séparées : {separate}"
    );
}

#[tokio::test]
async fn priorite_and_sur_or() {
    cleanup(&["prec", "other"]).await;
    // u1 : sw "prec" actif ; u2 : sw "prec" inactif ; u3 : sw "other" actif.
    // Filtre : userName sw "prec" and active eq false or userName sw "other"
    // Priorité correcte (and > or) : (prec et inactif) ou other  => u2 + u3.
    // Groupage gauche-droite (faux) : prec et (inactif ou other)  => u2 seul.
    let mut expected = Vec::new();
    for (name, active) in [
        (unique("prec"), true),
        (unique("prec"), false),
        (unique("other"), true),
    ] {
        let (_, user) = request(
            "POST",
            "/scim/v2/Users",
            Some(json!({ "userName": name, "active": active })),
        )
        .await;
        if !active || name.starts_with("other") {
            expected.push(user["id"].as_str().unwrap().to_string());
        }
    }

    let (_, list) = request(
        "GET",
        &format!(
            "/scim/v2/Users?filter={}",
            urlencode(r#"userName sw "prec" and active eq false or userName sw "other""#)
        ),
        None,
    )
    .await;
    let ids: Vec<String> = list["Resources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_str().unwrap().to_string())
        .collect();
    let mut sorted_ids = ids.clone();
    sorted_ids.sort();
    expected.sort();
    assert_eq!(
        sorted_ids, expected,
        "and prioritaire sur or : (prec et inactif) ou other, PAS prec et (inactif ou other)"
    );
}

#[tokio::test]
async fn filtre_invalide_repond_400_invalid_filter() {
    let (status, err) = request(
        "GET",
        &format!("/scim/v2/Users?filter={}", urlencode("userName eq")),
        None,
    )
    .await;
    assert_eq!(status, 400);
    assert_eq!(
        err["schemas"][0],
        "urn:ietf:params:scim:api:messages:2.0:Error"
    );
    assert_eq!(err["scimType"], "invalidFilter");
    assert_eq!(err["status"], "400");

    // Opérateur interdit (M2 : eq/co/sw seulement).
    let (status, err) = request(
        "GET",
        &format!("/scim/v2/Users?filter={}", urlencode("userName pr")),
        None,
    )
    .await;
    assert_eq!(status, 400);
    assert_eq!(err["scimType"], "invalidFilter");
}

#[tokio::test]
async fn tentative_injection_sql_est_neutralisee() {
    cleanup(&[]).await;
    // La valeur est liée en paramètre : aucun utilisateur ne s'appelle ainsi.
    let (status, list) = request(
        "GET",
        &format!(
            "/scim/v2/Users?filter={}",
            urlencode(r#"userName eq "x' OR '1'='1""#)
        ),
        None,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(
        list["totalResults"], 0,
        "l'injection est traitée comme une valeur littérale : {list}"
    );

    let (status, list) = request(
        "GET",
        &format!(
            "/scim/v2/Users?filter={}",
            urlencode(r#"userName co "%' or 1=1--""#)
        ),
        None,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(
        list["totalResults"], 0,
        "pas de joker LIKE injectable : {list}"
    );
}

#[tokio::test]
async fn patch_partiellement_en_echec_n_applique_rien() {
    let name = unique("atomic");
    let (status, user) = request(
        "POST",
        "/scim/v2/Users",
        Some(json!({ "userName": name, "displayName": "Avant" })),
    )
    .await;
    assert_eq!(status, 201);
    let id = user["id"].as_str().unwrap().to_string();

    // Deux opérations : la 1re valide, la 2e vise un attribut inconnu.
    let (status, err) = request(
        "PATCH",
        &format!("/scim/v2/Users/{id}"),
        Some(json!({
            "Operations": [
                { "op": "replace", "path": "displayName", "value": "Apres" },
                { "op": "replace", "path": "attributInconnu", "value": "x" }
            ]
        })),
    )
    .await;
    assert_eq!(status, 400, "PATCH invalide → 400 : {err}");

    // Aucune opération appliquée (atomique).
    let (_, got) = request("GET", &format!("/scim/v2/Users/{id}"), None).await;
    assert_eq!(
        got["displayName"], "Avant",
        "le PATCH doit être atomique : {got}"
    );
}

#[tokio::test]
async fn post_en_doublon_repond_409_uniqueness() {
    let name = unique("dup");
    let body = json!({ "userName": name });
    let (status, _) = request("POST", "/scim/v2/Users", Some(body.clone())).await;
    assert_eq!(status, 201);

    let (status, err) = request(
        "POST",
        "/scim/v2/Users",
        Some(json!({ "userName": name.to_uppercase() })),
    )
    .await;
    assert_eq!(status, 409, "doublon insensible à la casse : {err}");
    assert_eq!(err["scimType"], "uniqueness");
    assert_eq!(err["status"], "409");
}

#[tokio::test]
async fn put_remplace_mais_conserve_active_et_password() {
    let name = unique("put");
    let (status, user) = request(
        "POST",
        "/scim/v2/Users",
        Some(json!({
            "userName": name,
            "active": true,
            "displayName": "Original",
            "emails": [{ "value": "orig@example.org" }],
            "password": "super-secret-123"
        })),
    )
    .await;
    assert_eq!(status, 201);
    let id = user["id"].as_str().unwrap().to_string();

    // PUT sans active ni password ni emails : effacés sauf active/password.
    let (status, replaced) = request(
        "PUT",
        &format!("/scim/v2/Users/{id}"),
        Some(json!({ "userName": name, "displayName": "Remplacé" })),
    )
    .await;
    assert_eq!(status, 200, "{replaced}");
    assert_eq!(replaced["displayName"], "Remplacé");
    assert_eq!(replaced["active"], true, "active est conservé quand omis");
    assert!(replaced.get("emails").is_none(), "emails omis = effacé");

    // Le mot de passe a été conservé : vérifiable plus tard via le bind LDAP.
}

// --- Groupes : appartenance via Group.members uniquement ---

#[tokio::test]
async fn appartenance_se_modifie_via_group_members() {
    let uname = unique("member");
    let (_, user) = request("POST", "/scim/v2/Users", Some(json!({ "userName": uname }))).await;
    let uid = user["id"].as_str().unwrap().to_string();

    let gname = unique("team");
    let (status, group) = request(
        "POST",
        "/scim/v2/Groups",
        Some(json!({
            "displayName": gname,
            "members": [{ "value": uid }]
        })),
    )
    .await;
    assert_eq!(status, 201);
    let gid = group["id"].as_str().unwrap().to_string();
    assert_eq!(group["members"][0]["value"], uid);
    assert_eq!(
        group["members"][0]["display"], uname,
        "display recalculé par le serveur"
    );

    // User.groups est en lecture seule : reflète l'appartenance.
    let (_, got_user) = request("GET", &format!("/scim/v2/Users/{uid}"), None).await;
    assert_eq!(got_user["groups"][0]["value"], gid);
    assert_eq!(got_user["groups"][0]["display"], gname);

    // PATCH du groupe : retrait du membre via members[value eq "..."].
    let (status, patched) = request(
        "PATCH",
        &format!("/scim/v2/Groups/{gid}"),
        Some(json!({
            "Operations": [
                { "op": "remove", "path": format!("members[value eq \"{uid}\"]") }
            ]
        })),
    )
    .await;
    assert_eq!(status, 200, "{patched}");
    assert!(patched.get("members").is_none() || patched["members"].as_array().unwrap().is_empty());

    // Tentative d'écriture de User.groups → refusée.
    let (status, err) = request(
        "PATCH",
        &format!("/scim/v2/Users/{uid}"),
        Some(json!({
            "Operations": [
                { "op": "add", "path": "groups", "value": [{ "value": gid }] }
            ]
        })),
    )
    .await;
    assert_eq!(status, 400, "User.groups est en lecture seule : {err}");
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

/// Invariant SPEC : `externalId` est stocké tel quel, sensible à la casse.
#[tokio::test]
async fn external_id_est_stocke_tel_quel_sensible_a_la_casse() {
    let (status, u1) = request(
        "POST",
        "/scim/v2/Users",
        Some(json!({ "userName": unique("extid"), "externalId": "MixedCase-42" })),
    )
    .await;
    assert_eq!(status, 201);
    assert_eq!(
        u1["externalId"], "MixedCase-42",
        "stocké tel quel, non transformé"
    );

    // Pas d'unicité (même insensible à la casse) sur externalId : un second
    // utilisateur avec la même valeur en casse différente est accepté.
    let (status, u2) = request(
        "POST",
        "/scim/v2/Users",
        Some(json!({ "userName": unique("extid2"), "externalId": "mixedcase-42" })),
    )
    .await;
    assert_eq!(status, 201, "externalId n'est pas unique : {u2}");
}
