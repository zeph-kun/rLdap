//! Tests d'intégration M6 : LDAPS natif (décision D5) et hook métriques
//! de la vue LDAP.
//!
//! Base dédiée `ldap_scim_ldaps` (même harnais que `ldap_view.rs`). Le
//! certificat de test est auto-signé, généré par `rcgen` (dev-dependency)
//! dans un répertoire temporaire ; le client `ldap3` l'accepte via
//! `danger_accept_invalid_certs` (uniquement en test).

use ldap_scim_core::audit_sink::{AuditSink, AuditSinkConfig};
use ldap_scim_core::cache::CachedDirectory;
use ldap_scim_core::directory::PgDirectory;
use ldap_scim_core::kdf::Kdf;
use ldap_scim_ldap::{LdapConfig, LdapMetrics, TlsConfig, serve, serve_tls};
use ldap3::{Ldap, LdapConnAsync, LdapConnSettings, Scope};
use sqlx::PgPool;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use uuid::Uuid;

const DEV_URL: &str = concat!(
    "postgresql://ldap_scim:ldap_scim@",
    env!("LDAP_SCIM_TEST_PG"),
    "/ldap_scim"
);
const TEST_URL: &str = concat!(
    "postgresql://ldap_scim:ldap_scim@",
    env!("LDAP_SCIM_TEST_PG"),
    "/ldap_scim_ldaps"
);
const RO_DN: &str = "cn=readonly,dc=example,dc=org";
const RO_PW: &str = "ro-secret-pw";

static INIT: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();

/// Installation une seule fois : création de la base dédiée si absente,
/// migrations, alignement des séquences POSIX (comme ldap_view.rs).
async fn setup() {
    INIT.get_or_init(|| async {
        let admin = PgPool::connect(DEV_URL).await.expect(
            "PostgreSQL doit être joignable sur LDAP_SCIM_TEST_PG (défaut localhost:55432)",
        );
        let _ = sqlx::query("CREATE DATABASE ldap_scim_ldaps")
            .execute(&admin)
            .await;
        admin.close().await;

        let pool = PgPool::connect(TEST_URL)
            .await
            .expect("connexion à ldap_scim_ldaps");
        sqlx::migrate!("../../migrations")
            .run(&pool)
            .await
            .expect("migrations sur ldap_scim_ldaps");
        for sql in [
            "SELECT setval('uid_number_seq', (SELECT COALESCE(MAX(uid_number), 1) FROM users))",
            "SELECT setval('gid_number_seq', (SELECT COALESCE(MAX(gid_number), 1) FROM groups))",
        ] {
            let _: (i64,) = sqlx::query_as(sql).fetch_one(&pool).await.unwrap();
        }
        pool.close().await;
    })
    .await;
}

async fn pool() -> PgPool {
    setup().await;
    PgPool::connect(TEST_URL)
        .await
        .expect("connexion à ldap_scim_ldaps")
}

/// L'annuaire que reçoit la vue en production : `CachedDirectory`, dont
/// l'index RAM porte les recherches LDAP.
async fn cached(pool: PgPool) -> Arc<CachedDirectory> {
    Arc::new(
        CachedDirectory::load(PgDirectory::new(pool))
            .await
            .expect("cache chargé depuis la base de test"),
    )
}

// ---------------------------------------------------------------- helpers

fn config() -> LdapConfig {
    LdapConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        readonly_password: RO_PW.into(),
        ..Default::default()
    }
}

/// Génère un certificat auto-signé (rcgen, dev/test uniquement) et renvoie
/// les chemins PEM (certificat, clé privée).
fn self_signed() -> (PathBuf, PathBuf) {
    let key = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
        .expect("certificat auto-signé");
    let dir = std::env::temp_dir().join(format!("ldap_scim_ldaps-{}", Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).expect("répertoire temporaire");
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    std::fs::write(&cert_path, key.cert.pem()).expect("écriture cert.pem");
    std::fs::write(&key_path, key.key_pair.serialize_pem()).expect("écriture key.pem");
    (cert_path, key_path)
}

/// Connexion cliente PLAIN fraîche (port éphémère du serveur de test).
async fn ldap_conn(addr: SocketAddr) -> Ldap {
    let (conn, ldap) = LdapConnAsync::new(&format!("ldap://{addr}"))
        .await
        .expect("connexion TCP au serveur LDAP");
    ldap3::drive!(conn);
    ldap
}

/// Connexion cliente LDAPS : certificat auto-signé accepté explicitement
/// (test uniquement ; en production, le certificat doit être signé par
/// une AC reconnue par les clients). NB : ldap3 0.11 expose ce réglage
/// sous le nom `set_no_tls_verify` (l'ancien `danger_accept_invalid_certs`
/// n'existe plus).
async fn ldaps_conn(addr: SocketAddr) -> Ldap {
    let settings = LdapConnSettings::new().set_no_tls_verify(true);
    let (conn, ldap) = LdapConnAsync::with_settings(settings, &format!("ldaps://{addr}"))
        .await
        .expect("connexion TLS (LDAPS) au serveur LDAP");
    ldap3::drive!(conn);
    ldap
}

// ------------------------------------------------------------------ LDAPS

#[tokio::test]
async fn serve_tls_sans_certificat_refuse_de_demarrer() {
    let dir = cached(pool().await).await;
    // Pas de config.tls : le serveur PLAIN ne peut pas démarrer en TLS
    // sans certificat (choix documenté M6 : refus explicite, pas de
    // repli silencieux en PLAIN).
    let err = serve_tls(dir, config()).await;
    assert!(
        err.is_err(),
        "serve_tls sans config.tls doit refuser de démarrer"
    );
}

#[tokio::test]
async fn bind_readonly_reussit_sur_ldaps_puis_recherche() {
    let pool = pool().await;
    // Écrivain d'audit gardé en main pour le vider avant de compter, comme
    // le fait le binaire à l'arrêt.
    let audit = AuditSink::new(pool.clone(), AuditSinkConfig::default());
    let dir = Arc::new(
        CachedDirectory::load(PgDirectory::with_parts(
            pool.clone(),
            Kdf::default(),
            audit.clone(),
        ))
        .await
        .expect("cache chargé depuis la base de test"),
    );
    let (cert, key) = self_signed();
    // DN readonly unique par exécution : la base de test persiste entre
    // les runs, le comptage d'audit ne doit voir que CE run.
    let ro_dn = format!("cn=readonly-{},dc=example,dc=org", Uuid::new_v4().simple());
    let cfg = LdapConfig {
        readonly_dn: ro_dn.clone(),
        tls: Some(TlsConfig {
            cert_path: cert.display().to_string(),
            key_path: key.display().to_string(),
        }),
        ..config()
    };
    let addr = serve_tls(dir.clone(), cfg)
        .await
        .expect("serveur LDAPS démarré sur port éphémère");

    let mut ldap = ldaps_conn(addr).await;
    ldap.simple_bind(&ro_dn, RO_PW)
        .await
        .expect("bind")
        .success()
        .expect("bind readonly sur LDAPS");

    // La recherche fonctionne aussi sur TLS (scope base sur la racine).
    let (entries, _res) = ldap
        .search("dc=example,dc=org", Scope::Base, "objectclass=*", vec!["*"])
        .await
        .expect("recherche sur LDAPS")
        .success()
        .expect("recherche réussie");
    assert!(!entries.is_empty(), "l'entrée racine est renvoyée");

    // Le bind readonly est audité par le Core (M6), resource_id NULL —
    // par l'écrivain asynchrone (A2) : flush, puis lecture.
    audit.flush().await;
    let (n,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM audit_log WHERE actor = $1 AND action = 'bind_success'",
    )
    .bind(&ro_dn)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(n, 1, "le bind readonly sur LDAPS laisse une trace d'audit");
}

#[tokio::test]
async fn bind_ldap_simple_sur_le_port_ldaps_echoue() {
    let dir = cached(pool().await).await;
    let (cert, key) = self_signed();
    let cfg = LdapConfig {
        tls: Some(TlsConfig {
            cert_path: cert.display().to_string(),
            key_path: key.display().to_string(),
        }),
        ..config()
    };
    let addr = serve_tls(dir, cfg).await.expect("serveur LDAPS démarré");

    // Un client PLAIN (ldap://) sur le port LDAPS : la connexion TCP
    // s'établit, mais le serveur attend un handshake TLS — le bind PLAIN
    // ne peut pas aboutir (l'abandon du handshake ferme la session).
    let (conn, mut ldap) = LdapConnAsync::new(&format!("ldap://{addr}"))
        .await
        .expect("la connexion TCP s'établit (le refus vient ensuite)");
    ldap3::drive!(conn);
    let res = ldap.simple_bind(RO_DN, RO_PW).await;
    assert!(res.is_err(), "le port LDAPS ne parle pas PLAIN");
}

// --------------------------------------------------------------- métriques

#[tokio::test]
async fn le_hook_metriques_compte_connexions_et_binds() {
    let dir = cached(pool().await).await;
    let metrics = Arc::new(LdapMetrics::new());
    let cfg = LdapConfig {
        metrics: Some(Arc::clone(&metrics)),
        ..config()
    };
    let addr = serve(dir, cfg)
        .await
        .expect("serveur LDAP (PLAIN) démarré sur port éphémère");

    // Une connexion, un bind readonly réussi.
    let mut ok = ldap_conn(addr).await;
    ok.simple_bind(RO_DN, RO_PW)
        .await
        .unwrap()
        .success()
        .unwrap();
    assert_eq!(metrics.connections(), 1, "une connexion TCP acceptée");
    assert_eq!(metrics.binds_success(), 1, "un bind réussi");
    assert_eq!(metrics.binds_failure(), 0);

    // Une seconde connexion, un bind readonly échoué (mauvais mot de passe).
    let mut ko = ldap_conn(addr).await;
    let res = ko.simple_bind(RO_DN, "faux-mot-de-passe").await.unwrap();
    assert!(res.success().is_err(), "le bind doit échouer");
    assert_eq!(metrics.connections(), 2);
    assert_eq!(
        metrics.binds_success(),
        1,
        "le compteur de succès est intact"
    );
    assert_eq!(metrics.binds_failure(), 1, "un bind échoué");

    // Bind utilisateur inconnu : échec compté, rien divulgué au client.
    let mut ghost = ldap_conn(addr).await;
    let res = ghost
        .simple_bind("uid=personne,ou=people,dc=example,dc=org", "x")
        .await
        .unwrap();
    assert!(res.success().is_err());
    assert_eq!(metrics.binds_failure(), 2);
}
