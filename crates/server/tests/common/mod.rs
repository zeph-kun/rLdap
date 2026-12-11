//! Harnais commun des tests qui montent les DEUX vues sur la même donnée.
//!
//! Les vues sont assemblées par [`Views::assemble`], la fonction même de
//! `serve::run` : un seul `CachedDirectory` pour SCIM et LDAP, audit,
//! métriques et synchro multi-instances branchés comme en production. Seuls
//! les listeners diffèrent : le router SCIM se sollicite en `oneshot`
//! (pas de port), la vue LDAP écoute sur un port éphémère.
//!
//! Chaque binaire de test n'utilise qu'une partie de ces fonctions.
#![allow(dead_code)]

use http_body_util::BodyExt;
use ldap_scim_ldap::serve;
use ldap_scim_server::config::Config;
use ldap_scim_server::views::Views;
use ldap_scim_testkit::database;
use ldap3::{Ldap, LdapConnAsync, LdapResult, Scope, SearchEntry};
use serde_json::Value;
use std::net::SocketAddr;
use std::sync::Arc;
use tower::ServiceExt;

/// Les deux vues d'un test, sur la base dédiée du fichier.
pub struct Harness {
    /// Vue SCIM : à solliciter par [`scim`].
    pub app: axum::Router,
    /// Vue LDAP : adresse du port éphémère.
    pub addr: SocketAddr,
    /// Garde l'annuaire, l'audit et l'écoute NOTIFY en vie tant que le
    /// test tourne.
    pub views: Views,
}

/// Assemble les deux vues sur la base `database`. `token` est le Bearer de
/// la vue SCIM, `readonly_password` celui du compte de service LDAP
/// (`cn=readonly,dc=example,dc=org`).
pub async fn harness(database_name: &str, token: &str, readonly_password: &str) -> Harness {
    let pool = database(database_name).await;
    let config = Config {
        scim_bearer_token: token.into(),
        ldap_bind: "127.0.0.1:0".into(),
        ldap_readonly_password: readonly_password.into(),
        ..Config::default()
    };
    let views = Views::assemble(&pool, &config)
        .await
        .expect("vues assemblées sur la base de test");
    let addr = serve(Arc::new(views.directory.clone()), views.ldap.clone())
        .await
        .expect("serveur LDAP démarré sur port éphémère");
    Harness {
        app: views.scim.clone(),
        addr,
        views,
    }
}

/// Requête SCIM via le router (vue HTTP), avec Bearer et scim+json. Le
/// corps de la réponse est du JSON (`Null` s'il est vide).
pub async fn scim(
    app: &axum::Router,
    token: &str,
    method: &str,
    uri: &str,
    body: Option<Value>,
) -> (u16, Value) {
    let mut builder = axum::http::Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {token}"));
    let body = match body {
        Some(json) => {
            builder = builder.header("content-type", "application/scim+json");
            axum::body::Body::from(serde_json::to_vec(&json).unwrap())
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
pub async fn ldap_conn(addr: SocketAddr) -> Ldap {
    let (conn, ldap) = LdapConnAsync::new(&format!("ldap://{addr}"))
        .await
        .expect("connexion TCP au serveur LDAP");
    ldap3::drive!(conn);
    ldap
}

/// Connexion liée au compte de service readonly (D2 : recherche anonyme
/// interdite, un bind réussi est requis avant toute recherche).
pub async fn ro_bound(addr: SocketAddr, readonly_dn: &str, readonly_password: &str) -> Ldap {
    let mut ldap = ldap_conn(addr).await;
    ldap.simple_bind(readonly_dn, readonly_password)
        .await
        .expect("bind")
        .success()
        .expect("bind readonly");
    ldap
}

/// Recherche utilitaire : entrées parsées + code de résultat LDAP.
pub async fn search(
    ldap: &mut Ldap,
    base: &str,
    scope: Scope,
    filter: &str,
    attrs: &[&str],
) -> (Vec<SearchEntry>, LdapResult) {
    let sr = ldap
        .search(base, scope, filter, attrs.to_vec())
        .await
        .expect("recherche LDAP sans erreur I/O");
    (sr.0.into_iter().map(SearchEntry::construct).collect(), sr.1)
}
