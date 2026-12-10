//! Tests A4 (exploitation prod) : arrêt propre des listeners LDAP.
//!
//! Ports éphémères (`127.0.0.1:0`) pour ne pas entrer en collision avec
//! les autres agents ; aucune base de données requise — le bind readonly
//! ne consulte pas le Core, l'annuaire de test est en mémoire et la
//! recherche est servie par l'adapter scripté.

use ldap_scim_core::memory::InMemoryDirectory;
use ldap_scim_ldap::{LdapConfig, ScriptedSource, TlsConfig, serve_scripted};
use ldap3::{LdapConnAsync, LdapConnSettings};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

const RO_DN: &str = "cn=readonly,dc=example,dc=org";
const RO_PW: &str = "ro-pw-a4";

fn config() -> LdapConfig {
    LdapConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        readonly_password: RO_PW.into(),
        ..LdapConfig::default()
    }
}

/// Connecte-t-on encore à l'adresse ? `false` dès que le port est
/// refermé (avec tolérance : le kernel peut garder le socket un instant).
async fn refused(addr: SocketAddr) -> bool {
    for _ in 0..100 {
        if tokio::net::TcpStream::connect(addr).await.is_err() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

/// Certificat auto-signé de test (comme ldaps.rs) : chemins PEM temporaires.
fn self_signed() -> (PathBuf, PathBuf) {
    let key = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
        .expect("certificat auto-signé");
    let dir = std::env::temp_dir().join(format!("ldap_scim_a4-{}", Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).expect("répertoire temporaire");
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    std::fs::write(&cert_path, key.cert.pem()).expect("cert.pem");
    std::fs::write(&key_path, key.key_pair.serialize_pem()).expect("key.pem");
    (cert_path, key_path)
}

#[tokio::test]
async fn shutdown_referme_le_listener_plain() {
    let server = serve_scripted(
        Arc::new(InMemoryDirectory::new()),
        ScriptedSource::new(),
        config(),
    )
    .await
    .expect("serveur LDAP (PLAIN) sur port éphémère");
    let addr = server.addr();

    // Le serveur vit : un bind readonly passe.
    let (conn, mut ldap) = LdapConnAsync::new(&format!("ldap://{addr}"))
        .await
        .expect("connexion PLAIN");
    ldap3::drive!(conn);
    ldap.simple_bind(RO_DN, RO_PW)
        .await
        .expect("bind")
        .success()
        .expect("bind readonly avant arrêt");

    // Arrêt propre : le handle rend la main, le port est relâché.
    server.shutdown().await;
    assert!(
        refused(addr).await,
        "plus aucune connexion acceptée après shutdown()"
    );
}

#[tokio::test]
async fn shutdown_referme_le_listener_ldaps() {
    let (cert, key) = self_signed();
    let cfg = LdapConfig {
        tls: Some(TlsConfig {
            cert_path: cert.display().to_string(),
            key_path: key.display().to_string(),
        }),
        ..config()
    };
    let server = serve_scripted(
        Arc::new(InMemoryDirectory::new()),
        ScriptedSource::new(),
        cfg,
    )
    .await
    .expect("serveur LDAP (LDAPS) sur port éphémère");
    let addr = server.addr();

    // Le serveur vit : un bind readonly passe en LDAPS.
    let settings = LdapConnSettings::new().set_no_tls_verify(true);
    let (conn, mut ldap) = LdapConnAsync::with_settings(settings, &format!("ldaps://{addr}"))
        .await
        .expect("connexion LDAPS");
    ldap3::drive!(conn);
    ldap.simple_bind(RO_DN, RO_PW)
        .await
        .expect("bind")
        .success()
        .expect("bind readonly LDAPS avant arrêt");

    server.shutdown().await;
    assert!(
        refused(addr).await,
        "plus aucune connexion LDAPS acceptée après shutdown()"
    );
}
