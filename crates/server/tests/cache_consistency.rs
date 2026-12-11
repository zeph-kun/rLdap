//! Tests de cohérence de l'index RAM partagé (`CachedDirectory`).
//!
//! Le binaire sert les deux vues depuis UNE instance partagée du
//! `CachedDirectory` : ce fichier prouve ce câblage — une écriture via la
//! vue SCIM est visible immédiatement par la vue LDAP, sans rechargement,
//! parce que les deux clones partagent le même état en RAM. PostgreSQL
//! reste la source de vérité (write-through).
//!
//! Même harnais que m5_consistency (`common`, la fonction d'assemblage de
//! `serve::run`) ; ici les tests visent les propriétés du cache partagé.

mod common;

use common::Harness;
use ldap3::{Ldap, Scope};
use serde_json::{Value, json};
use std::net::SocketAddr;
use uuid::Uuid;

const TOKEN: &str = "token-de-test-cache";
/// Base dédiée de ce fichier de test (voir `ldap_scim_testkit`).
const DATABASE: &str = "ldap_scim_cachewired";
const RO_DN: &str = "cn=readonly,dc=example,dc=org";
const RO_PW: &str = "ro-secret-cachewired";

// ------------------------------------------------------------- harnais

/// Les deux vues sur UN MÊME `CachedDirectory` (clones partageant l'état),
/// montées par la fonction d'assemblage de `serve::run`.
async fn harness() -> Harness {
    common::harness(DATABASE, TOKEN, RO_PW).await
}

async fn request(app: &axum::Router, method: &str, uri: &str, body: Option<Value>) -> (u16, Value) {
    common::scim(app, TOKEN, method, uri, body).await
}

/// Connexion cliente liée au compte readonly.
async fn ro_bound(addr: SocketAddr) -> Ldap {
    common::ro_bound(addr, RO_DN, RO_PW).await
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
    let h = harness().await;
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
    let h = harness().await;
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
    let h = harness().await;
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
    let h = harness().await;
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
