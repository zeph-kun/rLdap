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
//! Harnais : les deux vues sont montées par la fonction d'assemblage de
//! `cmd/serve.rs` (`Views::assemble`, un seul `CachedDirectory` partagé),
//! avec des noms uniques par test (préfixe + UUID).

mod common;

use common::{Harness, ldap_conn, search};
use ldap3::{Ldap, Scope, SearchEntry};
use serde_json::{Value, json};
use std::net::SocketAddr;
use uuid::Uuid;

/// Token Bearer accepté par le router SCIM sous test.
const TOKEN: &str = "token-de-test-m5";

/// Base dédiée de ce fichier de test (voir `ldap_scim_testkit`).
const DATABASE: &str = "ldap_scim_m5";

const PEOPLE: &str = "ou=people,dc=example,dc=org";
const GROUPS: &str = "ou=groups,dc=example,dc=org";
const RO_DN: &str = "cn=readonly,dc=example,dc=org";
const RO_PW: &str = "ro-secret-m5";

/// Un utilisateur SCIM actif utilise ce mot de passe dans tous les tests :
/// il permet de prouver le bind LDAP avec le DN de l'utilisateur.
const USER_PW: &str = "mot-de-passe-m5-123";

// ------------------------------------------------------------- harnais

/// Les deux vues sur la même base : la fonction d'assemblage de
/// `serve::run` (`common::harness`), SCIM en oneshot, LDAP sur port éphémère.
async fn harness() -> Harness {
    common::harness(DATABASE, TOKEN, RO_PW).await
}

/// Requête SCIM via le router (vue HTTP), avec Bearer et scim+json.
async fn scim(h: &Harness, method: &str, uri: &str, body: Option<Value>) -> (u16, Value) {
    common::scim(&h.app, TOKEN, method, uri, body).await
}

/// Connexion liée au compte de service readonly (D2).
async fn ro_bound(addr: SocketAddr) -> Ldap {
    common::ro_bound(addr, RO_DN, RO_PW).await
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
    let h = harness().await;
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
    let h = harness().await;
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
    let h = harness().await;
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
    let h = harness().await;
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
    let h = harness().await;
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
    let h = harness().await;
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
    let h = harness().await;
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
    let restarted = harness().await;

    // Relecture via la nouvelle instance : identiques.
    let mut ldap2 = ro_bound(restarted.addr).await;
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
