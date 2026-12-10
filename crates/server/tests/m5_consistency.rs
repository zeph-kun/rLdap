//! Tests d'intégration M5 : cohérence des deux vues sur la même donnée.
//!
//! Une seule source de vérité (Core + PostgreSQL, base dédiée
//! `ldap_scim_m5`), deux vues : SCIM (HTTP, router + `tower` oneshot) et
//! LDAP (TCP réel, `ldap_scim_ldap::serve` sur port éphémère + client
//! `ldap3`). Chaque test ÉCRIT via la vue SCIM puis LIT via la vue LDAP —
//! c'est le contrat du milestone : la première recherche LDAP après une
//! réponse SCIM doit refléter l'écriture.
//!
//! Critères « Terminé quand » de M5 :
//! 1. création d'un utilisateur → trouvé en LDAP (uid, entryUUID, cn) ;
//! 2. modification (PATCH displayName) → cn reflété ;
//! 3. suppression → plus trouvé (filtre uid=) ;
//! 4. groupe + membre ajouté/retiré → `member` et `memberOf` suivent ;
//! 5. désactivation → bind refusé + `pwdAccountLockedTime` ; réactivation
//!    → bind réussi, plus de `pwdAccountLockedTime` ;
//! 6. renommage userName (D4) → ancien DN inexistant, nouveau DN avec le
//!    MÊME entryUUID ;
//! 7. `uidNumber`/`gidNumber`/`homeDirectory` stables après un
//!    « redémarrage » (nouvelle instance + nouveau serveur, même base).
//!
//! Harnais : un seul `CachedDirectory` partagé entre les deux vues (la
//! forme de `cmd/serve.rs`), noms uniques par
//! test (préfixe + UUID) et nettoyage du préfixe du test en début de test.

use http_body_util::BodyExt;
use ldap_scim_core::cache::CachedDirectory;
use ldap_scim_core::directory::PgDirectory;
use ldap_scim_ldap::{LdapConfig, serve};
use ldap3::{Ldap, LdapConnAsync, Scope, SearchEntry};
use serde_json::{Value, json};
use sqlx::PgPool;
use std::net::SocketAddr;
use std::sync::Arc;
use tower::ServiceExt;
use uuid::Uuid;

const MIGRATIONS: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

/// Token Bearer accepté par le router SCIM sous test.
const TOKEN: &str = "token-de-test-m5";

const ADMIN_URL: &str = concat!(
    "postgresql://ldap_scim:ldap_scim@",
    env!("LDAP_SCIM_TEST_PG"),
    "/ldap_scim"
);
const TEST_URL: &str = concat!(
    "postgresql://ldap_scim:ldap_scim@",
    env!("LDAP_SCIM_TEST_PG"),
    "/ldap_scim_m5"
);

const PEOPLE: &str = "ou=people,dc=example,dc=org";
const GROUPS: &str = "ou=groups,dc=example,dc=org";
const RO_DN: &str = "cn=readonly,dc=example,dc=org";
const RO_PW: &str = "ro-secret-m5";

/// Un utilisateur SCIM actif utilise ce mot de passe dans tous les tests :
/// il permet de prouver le bind LDAP avec le DN de l'utilisateur.
const USER_PW: &str = "mot-de-passe-m5-123";

// ------------------------------------------------------------- harnais

/// Les deux vues sur le même pool : SCIM (HTTP oneshot) + LDAP (TCP).
struct Harness {
    app: axum::Router,
    addr: SocketAddr,
}

/// Installe la base dédiée si nécessaire, nettoie les résidus du préfixe,
/// puis monte les deux vues sur un seul pool.
async fn harness(prefix: &str) -> Harness {
    let pool = pool(prefix).await;

    // Comme `cmd/serve.rs` : UN `CachedDirectory`, dont les deux vues
    // partagent l'état. Une écriture SCIM est visible côté LDAP par
    // l'index RAM, sans passer par PostgreSQL.
    let directory = CachedDirectory::load(PgDirectory::new(pool.clone()))
        .await
        .expect("cache chargé depuis la base de test");
    let app = ldap_scim_scim::router(directory.clone(), TOKEN);

    // Vue LDAP : serveur réel sur port éphémère, même annuaire.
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
    .expect("serveur LDAP démarré sur port éphémère");

    Harness { app, addr }
}

/// Base dédiée `ldap_scim_m5` : créée si absente (l'erreur « already
/// exists » est ignorée), migrée, puis nettoyée du préfixe du test.
async fn pool(prefix: &str) -> PgPool {
    let admin = PgPool::connect(ADMIN_URL)
        .await
        .expect("PostgreSQL doit être joignable (docker compose up)");
    let _ = sqlx::query("CREATE DATABASE ldap_scim_m5")
        .execute(&admin)
        .await;
    admin.close().await;

    let pool = PgPool::connect(TEST_URL).await.expect("base ldap_scim_m5");
    MIGRATIONS.run(&pool).await.expect("migrations");

    // Nettoyage des résidus d'une exécution interrompue de CE test
    // (les membres/appartenances partent en cascade).
    let like = format!("{prefix}-%");
    sqlx::query("DELETE FROM groups WHERE display_name LIKE $1")
        .bind(&like)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM users WHERE user_name LIKE $1")
        .bind(&like)
        .execute(&pool)
        .await
        .unwrap();

    pool
}

/// Requête SCIM via le router (vue HTTP), avec Bearer et scim+json.
async fn scim(h: &Harness, method: &str, uri: &str, body: Option<Value>) -> (u16, Value) {
    let mut builder = axum::http::Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {TOKEN}"));
    let body = match body {
        Some(json) => {
            builder = builder.header("content-type", "application/scim+json");
            axum::body::Body::from(serde_json::to_vec(&json).unwrap())
        }
        None => axum::body::Body::empty(),
    };
    let response = h
        .app
        .clone()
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

/// Connexion cliente LDAP fraîche (NON liée).
async fn ldap_conn(addr: SocketAddr) -> Ldap {
    let (conn, ldap) = LdapConnAsync::new(&format!("ldap://{addr}"))
        .await
        .expect("connexion TCP au serveur LDAP");
    ldap3::drive!(conn);
    ldap
}

/// Connexion liée au compte de service readonly (D2 : recherche anonyme
/// interdite, un bind réussi est requis avant toute recherche).
async fn ro_bound(addr: SocketAddr) -> Ldap {
    let mut ldap = ldap_conn(addr).await;
    ldap.simple_bind(RO_DN, RO_PW)
        .await
        .expect("bind")
        .success()
        .expect("bind readonly");
    ldap
}

/// Recherche utilitaire : entrées parsées + code de résultat LDAP.
async fn search(
    ldap: &mut Ldap,
    base: &str,
    scope: Scope,
    filter: &str,
    attrs: &[&str],
) -> (Vec<SearchEntry>, ldap3::LdapResult) {
    let sr = ldap
        .search(base, scope, filter, attrs.to_vec())
        .await
        .expect("recherche LDAP sans erreur I/O");
    (sr.0.into_iter().map(SearchEntry::construct).collect(), sr.1)
}

/// Simple bind de l'utilisateur `uid=<name>,ou=people,...` : renvoie le code
/// de résultat LDAP (0 = réussi, 49 = invalidCredentials, ...).
async fn user_bind(addr: SocketAddr, name: &str, password: &str) -> u32 {
    let mut ldap = ldap_conn(addr).await;
    let res = ldap
        .simple_bind(&user_dn(name), password)
        .await
        .expect("bind sans erreur I/O");
    let rc = res.rc;
    ldap.unbind().await.expect("unbind");
    rc
}

fn user_dn(name: &str) -> String {
    format!("uid={name},{PEOPLE}")
}

fn group_dn(display: &str) -> String {
    format!("cn={display},{GROUPS}")
}

/// Nom unique par test : les tests tournent en parallèle.
fn unique(prefix: &str) -> String {
    format!("m5-{prefix}-{}", Uuid::new_v4().simple())
}

/// Valeurs d'un attribut, panique avec contexte si absent.
fn attr<'a>(e: &'a SearchEntry, name: &str) -> &'a Vec<String> {
    e.attrs
        .get(name)
        .unwrap_or_else(|| panic!("attribut {name} absent de {}", e.dn))
}

// ============================================ 1. création → visible en LDAP

#[tokio::test]
async fn creation_scim_visible_dans_ldap() {
    let prefix = "m5c";
    let h = harness(prefix).await;
    let name = unique("c1");

    // Écriture via la vue SCIM.
    let (status, user) = scim(
        &h,
        "POST",
        "/scim/v2/Users",
        Some(json!({
            "userName": name,
            "displayName": "Création Test",
            "active": true,
            "password": USER_PW
        })),
    )
    .await;
    assert_eq!(status, 201, "POST renvoie 201 : {user}");
    let id = user["id"].as_str().unwrap().to_string();

    // Lecture via la vue LDAP : recherche sub sur ou=people.
    let mut ldap = ro_bound(h.addr).await;
    let (entries, res) = search(
        &mut ldap,
        PEOPLE,
        Scope::Subtree,
        &format!("(uid={name})"),
        &["*", "+"],
    )
    .await;
    assert_eq!(res.rc, 0, "recherche réussie : {res:?}");
    assert_eq!(entries.len(), 1, "exactement une entrée pour uid={name}");
    let e = &entries[0];
    assert_eq!(e.dn, user_dn(&name), "DN = uid=userName,ou=people,...");
    assert_eq!(attr(e, "uid"), &vec![name.clone()], "uid = userName");
    assert_eq!(
        attr(e, "cn"),
        &vec!["Création Test".to_string()],
        "cn = displayName (mapping SPEC.md)"
    );
    assert_eq!(
        attr(e, "entryUUID"),
        &vec![id.clone()],
        "entryUUID = id SCIM (identité stable)"
    );

    // Le mot de passe provisionné via SCIM authentifie au bind LDAP.
    let rc = user_bind(h.addr, &name, USER_PW).await;
    assert_eq!(rc, 0, "bind du DN utilisateur avec le mot de passe SCIM");
}

// ============================================ 2. modification → cn reflété

#[tokio::test]
async fn patch_displayname_refleete_cn_en_ldap() {
    let prefix = "m5p";
    let h = harness(prefix).await;
    let name = unique("p1");

    // Création sans displayName : cn = userName (mapping, repli).
    let (status, user) = scim(
        &h,
        "POST",
        "/scim/v2/Users",
        Some(json!({ "userName": name, "password": USER_PW })),
    )
    .await;
    assert_eq!(status, 201, "{user}");
    let id = user["id"].as_str().unwrap().to_string();

    let mut ldap = ro_bound(h.addr).await;
    let (entries, _) = search(
        &mut ldap,
        PEOPLE,
        Scope::Subtree,
        &format!("(uid={name})"),
        &["cn"],
    )
    .await;
    assert_eq!(entries.len(), 1);
    assert_eq!(
        attr(&entries[0], "cn"),
        &vec![name.clone()],
        "sans displayName, cn = userName"
    );

    // Modification via la vue SCIM.
    let (status, patched) = scim(
        &h,
        "PATCH",
        &format!("/scim/v2/Users/{id}"),
        Some(json!({
            "Operations": [
                { "op": "replace", "path": "displayName", "value": "Nom Modifié" }
            ]
        })),
    )
    .await;
    assert_eq!(status, 200, "PATCH displayName : {patched}");
    assert_eq!(patched["displayName"], "Nom Modifié");

    // La première recherche LDAP après reflète le changement.
    let (entries, _) = search(
        &mut ldap,
        PEOPLE,
        Scope::Subtree,
        &format!("(uid={name})"),
        &["cn", "displayName"],
    )
    .await;
    assert_eq!(entries.len(), 1);
    let e = &entries[0];
    assert_eq!(
        attr(e, "cn"),
        &vec!["Nom Modifié".to_string()],
        "cn suit displayName (mapping SPEC.md)"
    );
    assert_eq!(attr(e, "displayName"), &vec!["Nom Modifié".to_string()]);
}

// ============================================ 3. suppression → plus trouvé

#[tokio::test]
async fn suppression_scim_plus_visible_dans_ldap() {
    let prefix = "m5s";
    let h = harness(prefix).await;
    let name = unique("s1");

    let (status, user) = scim(
        &h,
        "POST",
        "/scim/v2/Users",
        Some(json!({ "userName": name, "password": USER_PW })),
    )
    .await;
    assert_eq!(status, 201, "{user}");
    let id = user["id"].as_str().unwrap().to_string();

    // Visible avant suppression.
    let mut ldap = ro_bound(h.addr).await;
    let (entries, _) = search(
        &mut ldap,
        PEOPLE,
        Scope::Subtree,
        &format!("(uid={name})"),
        &["uid"],
    )
    .await;
    assert_eq!(entries.len(), 1, "visible avant suppression");

    // Suppression via la vue SCIM.
    let (status, body) = scim(&h, "DELETE", &format!("/scim/v2/Users/{id}"), None).await;
    assert_eq!(status, 204, "DELETE renvoie 204 : {body}");

    // La recherche LDAP (filtre uid=) ne le trouve plus.
    let (entries, res) = search(
        &mut ldap,
        PEOPLE,
        Scope::Subtree,
        &format!("(uid={name})"),
        &["uid"],
    )
    .await;
    assert_eq!(
        res.rc, 0,
        "la recherche réussit, elle ne renvoie juste rien"
    );
    assert!(entries.is_empty(), "plus aucune entrée pour uid={name}");

    // Et le DN n'existe plus en scope base (NoSuchObject).
    let (_, res) = search(
        &mut ldap,
        &user_dn(&name),
        Scope::Base,
        "(objectClass=*)",
        &["uid"],
    )
    .await;
    assert_eq!(res.rc, 32, "DN supprimé => NoSuchObject : {res:?}");
}

// ============================== 4. membres : member côté groupe, memberOf côté utilisateur

#[tokio::test]
async fn membres_group_suivis_par_member_et_memberof() {
    let prefix = "m5m";
    let h = harness(prefix).await;
    let uname = unique("mu");
    let gname = unique("gr");

    // Utilisateur + groupe vide, via SCIM.
    let (status, user) = scim(
        &h,
        "POST",
        "/scim/v2/Users",
        Some(json!({ "userName": uname, "password": USER_PW })),
    )
    .await;
    assert_eq!(status, 201, "{user}");
    let uid = user["id"].as_str().unwrap().to_string();

    let (status, group) = scim(
        &h,
        "POST",
        "/scim/v2/Groups",
        Some(json!({ "displayName": gname })),
    )
    .await;
    assert_eq!(status, 201, "{group}");
    let gid = group["id"].as_str().unwrap().to_string();

    // Ajout du membre via Group.members (seule écriture d'appartenance).
    let (status, patched) = scim(
        &h,
        "PATCH",
        &format!("/scim/v2/Groups/{gid}"),
        Some(json!({
            "Operations": [
                { "op": "add", "path": "members", "value": [{ "value": uid }] }
            ]
        })),
    )
    .await;
    assert_eq!(status, 200, "PATCH add members : {patched}");
    assert_eq!(patched["members"][0]["value"], uid);

    // Vue LDAP : member côté groupe, memberOf côté utilisateur.
    let mut ldap = ro_bound(h.addr).await;
    let (groups, _) = search(
        &mut ldap,
        GROUPS,
        Scope::Subtree,
        &format!("(cn={gname})"),
        &["member", "entryUUID"],
    )
    .await;
    assert_eq!(groups.len(), 1);
    assert_eq!(
        attr(&groups[0], "member"),
        &vec![user_dn(&uname)],
        "member = DN complet de l'utilisateur"
    );

    let (users, _) = search(
        &mut ldap,
        PEOPLE,
        Scope::Subtree,
        &format!("(uid={uname})"),
        &["memberOf"],
    )
    .await;
    assert_eq!(users.len(), 1);
    assert_eq!(
        attr(&users[0], "memberOf"),
        &vec![group_dn(&gname)],
        "memberOf = DN du groupe (affiliation dérivée)"
    );

    // Retrait du membre via Group.members.
    let (status, patched) = scim(
        &h,
        "PATCH",
        &format!("/scim/v2/Groups/{gid}"),
        Some(json!({
            "Operations": [
                { "op": "remove", "path": format!("members[value eq \"{uid}\"]") }
            ]
        })),
    )
    .await;
    assert_eq!(status, 200, "PATCH remove member : {patched}");
    assert!(patched.get("members").is_none() || patched["members"].as_array().unwrap().is_empty());

    // La vue LDAP reflète le retrait des DEUX côtés.
    let (groups, _) = search(
        &mut ldap,
        GROUPS,
        Scope::Subtree,
        &format!("(cn={gname})"),
        &["member"],
    )
    .await;
    assert_eq!(groups.len(), 1);
    assert!(
        !groups[0].attrs.contains_key("member"),
        "groupe vide => member omis (D3)"
    );

    let (users, _) = search(
        &mut ldap,
        PEOPLE,
        Scope::Subtree,
        &format!("(uid={uname})"),
        &["memberOf"],
    )
    .await;
    assert_eq!(users.len(), 1);
    assert!(
        !users[0].attrs.contains_key("memberOf"),
        "memberOf suit le retrait de member"
    );
}

// ==================== 5. désactivation → bind refusé + pwdAccountLockedTime

#[tokio::test]
async fn desactivation_refuse_bind_puis_reactivation_reautorise() {
    let prefix = "m5d";
    let h = harness(prefix).await;
    let name = unique("d1");

    let (status, user) = scim(
        &h,
        "POST",
        "/scim/v2/Users",
        Some(json!({
            "userName": name,
            "active": true,
            "password": USER_PW
        })),
    )
    .await;
    assert_eq!(status, 201, "{user}");
    let id = user["id"].as_str().unwrap().to_string();

    // Bind réussi tant que le compte est actif.
    assert_eq!(user_bind(h.addr, &name, USER_PW).await, 0, "bind actif");

    // Désactivation via la vue SCIM.
    let (status, patched) = scim(
        &h,
        "PATCH",
        &format!("/scim/v2/Users/{id}"),
        Some(json!({
            "Operations": [
                { "op": "replace", "path": "active", "value": false }
            ]
        })),
    )
    .await;
    assert_eq!(status, 200, "PATCH active=false : {patched}");
    assert_eq!(patched["active"], false);

    // Bind refusé même avec le bon mot de passe (invalidCredentials).
    assert_eq!(
        user_bind(h.addr, &name, USER_PW).await,
        49,
        "compte désactivé => invalidCredentials"
    );

    // pwdAccountLockedTime visible via la sélection « + » (opérationnel).
    let mut ldap = ro_bound(h.addr).await;
    let (entries, _) = search(
        &mut ldap,
        PEOPLE,
        Scope::Subtree,
        &format!("(uid={name})"),
        &["+"],
    )
    .await;
    assert_eq!(entries.len(), 1);
    assert_eq!(
        attr(&entries[0], "pwdAccountLockedTime"),
        &vec!["000001010000Z".to_string()],
        "marqueur opérationnel de désactivation"
    );

    // Réactivation via la vue SCIM.
    let (status, patched) = scim(
        &h,
        "PATCH",
        &format!("/scim/v2/Users/{id}"),
        Some(json!({
            "Operations": [
                { "op": "replace", "path": "active", "value": true }
            ]
        })),
    )
    .await;
    assert_eq!(status, 200, "PATCH active=true : {patched}");
    assert_eq!(patched["active"], true);

    // Bind de nouveau réussi, plus de pwdAccountLockedTime.
    assert_eq!(user_bind(h.addr, &name, USER_PW).await, 0, "bind réactivé");

    let (entries, _) = search(
        &mut ldap,
        PEOPLE,
        Scope::Subtree,
        &format!("(uid={name})"),
        &["+", "*"],
    )
    .await;
    assert_eq!(entries.len(), 1);
    assert!(
        !entries[0].attrs.contains_key("pwdAccountLockedTime"),
        "réactivé => plus de pwdAccountLockedTime"
    );
}

// ==================== 6. renommage userName (D4) : DN change, entryUUID non

#[tokio::test]
async fn renommage_username_change_dn_mais_pas_entryuuid() {
    let prefix = "m5r";
    let h = harness(prefix).await;
    let old = unique("r1");
    let new = unique("r2");

    let (status, user) = scim(
        &h,
        "POST",
        "/scim/v2/Users",
        Some(json!({ "userName": old, "password": USER_PW })),
    )
    .await;
    assert_eq!(status, 201, "{user}");
    let id = user["id"].as_str().unwrap().to_string();

    // Renommage via la vue SCIM (décision D4 : DN calculé depuis userName).
    let (status, patched) = scim(
        &h,
        "PATCH",
        &format!("/scim/v2/Users/{id}"),
        Some(json!({
            "Operations": [
                { "op": "replace", "path": "userName", "value": new }
            ]
        })),
    )
    .await;
    assert_eq!(status, 200, "PATCH userName : {patched}");
    assert_eq!(patched["userName"], new, "côté SCIM, userName a changé");
    assert_eq!(patched["id"], id, "côté SCIM, id inchangé");

    // Vue LDAP : l'ANCIEN DN n'existe plus.
    let mut ldap = ro_bound(h.addr).await;
    let (_, res) = search(
        &mut ldap,
        &user_dn(&old),
        Scope::Base,
        "(objectClass=*)",
        &["uid"],
    )
    .await;
    assert_eq!(res.rc, 32, "ancien DN => NoSuchObject : {res:?}");

    // Le NOUVEAU DN existe, avec le MÊME entryUUID (identité stable, D4).
    let (entries, _) = search(
        &mut ldap,
        PEOPLE,
        Scope::Subtree,
        &format!("(uid={new})"),
        &["uid", "entryUUID"],
    )
    .await;
    assert_eq!(entries.len(), 1, "le nouveau uid est trouvé");
    let e = &entries[0];
    assert_eq!(e.dn, user_dn(&new), "DN = uid=nouveau,ou=people,...");
    assert_eq!(
        attr(e, "entryUUID"),
        &vec![id.clone()],
        "entryUUID identique après renommage"
    );

    // Le bind suit le DN : l'ancien DN est refusé, le nouveau réussit.
    assert_eq!(
        user_bind(h.addr, &old, USER_PW).await,
        49,
        "bind sur l'ancien DN => invalidCredentials (entrée inexistante)"
    );
    assert_eq!(
        user_bind(h.addr, &new, USER_PW).await,
        0,
        "bind sur le nouveau DN"
    );
}

// ==================== 7. stabilité POSIX après un « redémarrage »

#[tokio::test]
async fn posix_stable_apres_redemarrage_simule() {
    let prefix = "m5x";
    let h = harness(prefix).await;
    let name = unique("x1");

    let (status, user) = scim(
        &h,
        "POST",
        "/scim/v2/Users",
        Some(json!({
            "userName": name,
            "password": USER_PW,
            "displayName": "Stable Posix"
        })),
    )
    .await;
    assert_eq!(status, 201, "{user}");

    // Lecture des attributs POSIX via la vue LDAP.
    let mut ldap = ro_bound(h.addr).await;
    let (entries, _) = search(
        &mut ldap,
        PEOPLE,
        Scope::Subtree,
        &format!("(uid={name})"),
        &["uidNumber", "gidNumber", "homeDirectory"],
    )
    .await;
    assert_eq!(entries.len(), 1);
    let before = (
        attr(&entries[0], "uidNumber").clone(),
        attr(&entries[0], "gidNumber").clone(),
        attr(&entries[0], "homeDirectory").clone(),
    );
    assert!(
        before.0[0].parse::<i64>().unwrap() > 0 && before.1[0].parse::<i64>().unwrap() > 0,
        "uidNumber/gidNumber attribués : {before:?}"
    );

    // « Redémarrage » : NOUVEAU cache chargé depuis la base + NOUVEAU
    // serveur LDAP (nouveau port), sur la MÊME base.
    let pool = PgPool::connect(TEST_URL)
        .await
        .expect("reconnexion à ldap_scim_m5 après redémarrage");
    let addr2 = serve(
        Arc::new(
            CachedDirectory::load(PgDirectory::new(pool))
                .await
                .expect("cache rechargé après redémarrage"),
        ),
        LdapConfig {
            bind: "127.0.0.1:0".parse().unwrap(),
            readonly_dn: RO_DN.into(),
            readonly_password: RO_PW.into(),
            ..Default::default()
        },
    )
    .await
    .expect("second serveur LDAP après redémarrage");

    // Relecture via la nouvelle instance : identiques.
    let mut ldap2 = ro_bound(addr2).await;
    let (entries, _) = search(
        &mut ldap2,
        PEOPLE,
        Scope::Subtree,
        &format!("(uid={name})"),
        &["uidNumber", "gidNumber", "homeDirectory"],
    )
    .await;
    assert_eq!(entries.len(), 1);
    let after = (
        attr(&entries[0], "uidNumber").clone(),
        attr(&entries[0], "gidNumber").clone(),
        attr(&entries[0], "homeDirectory").clone(),
    );
    assert_eq!(
        before, after,
        "uidNumber/gidNumber/homeDirectory persistés, stables après redémarrage"
    );
}
