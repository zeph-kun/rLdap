//! Bind et audit de bind (A2) contre PostgreSQL.
//!
//! - exactement un calcul KDF par bind, quel que soit le cas ;
//! - un hash hérité est re-haché au premier bind réussi, et la ligne
//!   avance (`version`, `changes_since`) ;
//! - l'écrivain d'audit ne perd rien : en volume, puis pendant une panne
//!   PostgreSQL (base fermée aux connexions).
//!
//! Bases dédiées `ldap_scim_bind` et `ldap_scim_outage`.

use std::time::Duration;

use chrono::Utc;
use ldap_scim_core::audit_sink::{AuditRecord, AuditSink, AuditSinkConfig};
use ldap_scim_core::directory::{Directory, PgDirectory};
use ldap_scim_core::kdf::{Kdf, KdfParams};
use ldap_scim_core::model::UserInput;
use ldap_scim_core::pg::ChangesSince;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

/// Mot de passe et empreinte `slappasswd` (mêmes vecteurs que `kdf.rs`).
const PW: &str = "Mïgration-42!";
const SSHA: &str = "{SSHA}1mcrTIeiooqjJJnSYqjw68wxNeOFnhYw";

const DEV_URL: &str = concat!(
    "postgresql://ldap_scim:ldap_scim@",
    env!("LDAP_SCIM_TEST_PG"),
    "/ldap_scim"
);

fn url(database: &str) -> String {
    let base = DEV_URL.trim_end_matches("ldap_scim");
    format!("{base}{database}")
}

/// Crée la base si besoin (l'erreur « already exists » est ignorée),
/// applique les migrations et renvoie un pool.
async fn database(name: &str) -> PgPool {
    static SETUP: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _guard = SETUP.lock().await;
    let admin = PgPool::connect(DEV_URL)
        .await
        .expect("PostgreSQL joignable");
    let _ = sqlx::query(&format!("CREATE DATABASE {name}"))
        .execute(&admin)
        .await;
    // Une exécution interrompue a pu laisser la base fermée.
    sqlx::query(&format!("ALTER DATABASE {name} ALLOW_CONNECTIONS true"))
        .execute(&admin)
        .await
        .unwrap();
    admin.close().await;
    let pool = PgPoolOptions::new()
        .acquire_timeout(Duration::from_millis(500))
        .connect(&url(name))
        .await
        .expect("connexion à la base de test");
    sqlx::migrate!("../../migrations")
        .run(&pool)
        .await
        .expect("migrations");
    pool
}

async fn directory() -> (PgDirectory, PgPool) {
    let pool = database("ldap_scim_bind").await;
    for sql in [
        "SELECT setval('uid_number_seq', (SELECT COALESCE(MAX(uid_number), 1) FROM users))",
        "SELECT setval('gid_number_seq', (SELECT COALESCE(MAX(gid_number), 1) FROM groups))",
    ] {
        let _: (i64,) = sqlx::query_as(sql).fetch_one(&pool).await.unwrap();
    }
    let kdf = Kdf::new(KdfParams {
        m_kib: 64,
        t: 1,
        p: 1,
        max_parallel: 2,
    })
    .unwrap();
    let sink = AuditSink::new(pool.clone(), AuditSinkConfig::default());
    (PgDirectory::with_parts(pool.clone(), kdf, sink), pool)
}

async fn create(dir: &PgDirectory, password: Option<&str>, active: bool) -> (Uuid, String) {
    let name = format!("bind-{}", Uuid::new_v4().simple());
    let user = dir
        .create_user(UserInput {
            user_name: name.clone(),
            password: password.map(str::to_owned),
            active: Some(active),
            ..Default::default()
        })
        .await
        .unwrap();
    (user.id, name)
}

async fn stored(pool: &PgPool, id: Uuid) -> (String, i64) {
    sqlx::query_as("SELECT password_hash, version FROM users WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn un_seul_calcul_kdf_par_bind_quel_que_soit_le_cas() {
    let (dir, _pool) = directory().await;
    let (_, inactive) = create(&dir, Some(PW), false).await;
    let (_, no_hash) = create(&dir, None, true).await;
    let (_, known) = create(&dir, Some(PW), true).await;
    let unknown = format!("absent-{}", Uuid::new_v4().simple());

    for (label, name, password) in [
        ("inconnu", &unknown, PW),
        ("inactif", &inactive, PW),
        ("sans hash", &no_hash, PW),
        ("mauvais mot de passe", &known, "faux"),
    ] {
        let before = dir.kdf().stats();
        let user = dir.verify_bind(name, password).await.unwrap();
        let after = dir.kdf().stats();
        assert!(user.is_none(), "{label}");
        assert_eq!(after.verifications - before.verifications, 1, "{label}");
        assert_eq!(after.hashes, before.hashes, "{label} : aucun hachage");
    }
    dir.audit_sink().shutdown().await;
}

#[tokio::test]
async fn un_ssha_est_re_hache_au_premier_bind_reussi() {
    let (dir, pool) = directory().await;
    let (id, name) = create(&dir, None, true).await;
    let (inactive_id, inactive) = create(&dir, None, false).await;
    sqlx::query("UPDATE users SET password_hash = $1 WHERE id = ANY($2)")
        .bind(SSHA)
        .bind(vec![id, inactive_id])
        .execute(&pool)
        .await
        .unwrap();
    let (_, version) = stored(&pool, id).await;
    let watermark = dir.snapshot().await.unwrap().watermark;

    // Ni un échec ni un compte inactif ne réécrivent le hash.
    assert!(dir.verify_bind(&name, "faux").await.unwrap().is_none());
    assert!(dir.verify_bind(&inactive, PW).await.unwrap().is_none());
    assert_eq!(stored(&pool, id).await, (SSHA.to_owned(), version));
    assert_eq!(stored(&pool, inactive_id).await.0, SSHA);

    assert!(dir.verify_bind(&name, PW).await.unwrap().is_some());
    let (hash, rehashed_version) = stored(&pool, id).await;
    assert!(hash.starts_with("$argon2id$"), "{hash}");
    assert_eq!(rehashed_version, version + 1);
    let ChangesSince::Changes(changes) = dir.changes_since(watermark).await.unwrap() else {
        panic!("filigrane périmé");
    };
    assert!(
        changes
            .users
            .iter()
            .any(|u| u.user.id == id && u.password_hash.as_deref() == Some(hash.as_str())),
        "le re-hachage doit être vu par le resync incrémental"
    );

    // Le bind suivant vérifie l'argon2id et ne réécrit plus rien.
    let hashes = dir.kdf().stats().hashes;
    assert!(dir.verify_bind(&name, PW).await.unwrap().is_some());
    assert_eq!(dir.kdf().stats().hashes, hashes);
    assert_eq!(stored(&pool, id).await, (hash, version + 1));
    dir.audit_sink().shutdown().await;
}

fn record(actor: &str) -> AuditRecord {
    AuditRecord {
        occurred_at: Utc::now(),
        source: "ldap",
        actor: actor.to_owned(),
        action: "bind_failure",
        resource_type: None,
        resource_id: None,
        detail: None,
    }
}

async fn count(pool: &PgPool, actor: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE actor = $1")
        .bind(actor)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn dix_mille_audits_concurrents_sont_tous_ecrits_au_flush() {
    let pool = database("ldap_scim_bind").await;
    let sink = AuditSink::new(pool.clone(), AuditSinkConfig::default());
    let actor = format!("volume-{}", Uuid::new_v4().simple());
    let producers: Vec<_> = (0..100)
        .map(|_| {
            let (sink, actor) = (sink.clone(), actor.clone());
            tokio::spawn(async move {
                for _ in 0..100 {
                    sink.record(record(&actor)).await.unwrap();
                }
            })
        })
        .collect();
    for producer in producers {
        producer.await.unwrap();
    }
    sink.flush().await;
    assert_eq!(count(&pool, &actor).await, 10_000);
    let stats = sink.stats();
    assert_eq!(
        (stats.written, stats.pending(), stats.rejected),
        (10_000, 0, 0)
    );
    sink.shutdown().await;
}

#[tokio::test]
async fn une_panne_postgresql_ne_perd_aucune_ligne() {
    let pool = database("ldap_scim_outage").await;
    let sink = AuditSink::new(
        pool.clone(),
        AuditSinkConfig {
            capacity: 16,
            batch_max: 10,
            flush_interval: Duration::from_millis(10),
            retry_min: Duration::from_millis(20),
            retry_max: Duration::from_millis(100),
        },
    );
    let actor = format!("panne-{}", Uuid::new_v4().simple());

    // Panne : la base refuse les connexions et les existantes sont tuées.
    let admin = PgPool::connect(DEV_URL).await.unwrap();
    sqlx::query("ALTER DATABASE ldap_scim_outage ALLOW_CONNECTIONS false")
        .execute(&admin)
        .await
        .unwrap();
    sqlx::query(
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity \
         WHERE datname = 'ldap_scim_outage'",
    )
    .execute(&admin)
    .await
    .unwrap();

    let producer = {
        let (sink, actor) = (sink.clone(), actor.clone());
        tokio::spawn(async move {
            for _ in 0..200 {
                sink.record(record(&actor)).await.unwrap();
            }
        })
    };
    tokio::time::sleep(Duration::from_secs(2)).await;
    let during = sink.stats();
    let blocked = !producer.is_finished();

    sqlx::query("ALTER DATABASE ldap_scim_outage ALLOW_CONNECTIONS true")
        .execute(&admin)
        .await
        .unwrap();
    assert!(during.failures > 0, "des essais ont échoué : {during:?}");
    assert_eq!(during.written, 0, "{during:?}");
    assert!(blocked, "file pleine : l'appelant doit attendre");

    producer.await.unwrap();
    sink.flush().await;
    assert_eq!(count(&pool, &actor).await, 200);
    assert_eq!(sink.stats().rejected, 0);
    sink.shutdown().await;
}
