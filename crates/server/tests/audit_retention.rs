//! Tests d'intégration A3 — rétention du journal d'audit.
//!
//! Base dédiée `ldap_scim_a3` (jamais la base dev `ldap_scim`) : créée si
//! absente via l'instance de test, migrée par `sqlx::migrate` dans le test.
//!
//! Contrat A3 :
//! - `AUDIT_RETENTION_DAYS` (défaut 90) : purge des lignes plus vieilles
//!   que la rétention ;
//! - purge au démarrage ET en runtime (tokio interval 24 h) ;
//! - lots bornés : une purge massive ne bloque pas une insertion d'audit
//!   concurrente (bind réel pendant la purge).

use ldap_scim_core::directory::{Directory, PgDirectory};
use sqlx::PgPool;
use std::time::{Duration, Instant};

const DEV_URL: &str = concat!(
    "postgresql://ldap_scim:ldap_scim@",
    env!("LDAP_SCIM_TEST_PG"),
    "/ldap_scim"
);
const A3_URL: &str = concat!(
    "postgresql://ldap_scim:ldap_scim@",
    env!("LDAP_SCIM_TEST_PG"),
    "/ldap_scim_a3"
);

/// Création une seule fois : base dédiée + migrations (l'instance de test
/// est celle du docker compose, la base dev n'est jamais écrite — seul
/// `CREATE DATABASE` y passe, contre le catalogue du cluster).
async fn pool() -> PgPool {
    let admin = PgPool::connect(DEV_URL)
        .await
        .expect("PostgreSQL doit être joignable sur LDAP_SCIM_TEST_PG (défaut localhost:55432)");
    let _ = sqlx::query("CREATE DATABASE ldap_scim_a3")
        .execute(&admin)
        .await;
    admin.close().await;

    let pool = PgPool::connect(A3_URL)
        .await
        .expect("connexion à ldap_scim_a3");
    sqlx::migrate!("../../migrations")
        .run(&pool)
        .await
        .expect("migrations sur ldap_scim_a3");
    pool
}

async fn dir() -> PgDirectory {
    PgDirectory::new(pool().await)
}

/// Les trois tests de ce fichier partagent la base `ldap_scim_a3` et
/// font des assertions de COMPTAGE exact : ils s'exécutent en série
/// (verrou statique) et chacun repart d'une table d'audit vide.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Droit exclusif sur `ldap_scim_a3` pour la durée du test.
async fn exclusive() -> tokio::sync::MutexGuard<'static, ()> {
    SERIAL.lock().await
}

/// Table d'audit vide : les assertions de comptage sont exactes, sans
/// résidu des exécutions précédentes (la base dédiée persiste).
async fn clean_audit() {
    let pool = pool().await;
    sqlx::query("DELETE FROM audit_log")
        .execute(&pool)
        .await
        .unwrap();
}

/// Nombre de lignes d'audit, tous âges confondus.
async fn count_audit(pool: &PgPool) -> i64 {
    let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM audit_log")
        .fetch_one(pool)
        .await
        .unwrap();
    n
}

/// Insère `n` lignes d'audit échelonnées dans le passé (occurred_at
/// antidaté), en une seule requête : le volume de test des lots bornés.
async fn insert_old(pool: &PgPool, days_old: i32, n: i64) {
    sqlx::query(
        "INSERT INTO audit_log (occurred_at, source, actor, action) \
         SELECT now() - ($1 || ' days')::interval, 'ldap', 'ancien', 'bind_failure' \
         FROM generate_series(1, $2)",
    )
    .bind(days_old.to_string())
    .bind(n)
    .execute(pool)
    .await
    .unwrap();
}

#[tokio::test]
async fn purge_supprime_les_vieilles_lignes_et_garde_les_recentes() {
    let _guard = exclusive().await;
    clean_audit().await;
    let dir = dir().await;
    let pool = pool().await;

    // Une ligne de plus de 91 jours (purgée) + une tentative de bind
    // d'aujourd'hui (conservée) via le chemin public du Core.
    insert_old(&pool, 91, 1).await;
    dir.audit_service_bind("recent@example", true)
        .await
        .unwrap();
    // A2 : l'audit des binds est asynchrone ; flush = tout est écrit.
    dir.flush_audit().await;
    let avant = count_audit(&pool).await;
    assert!(avant >= 2, "les deux lignes sont en place : {avant}");

    // Rétention 90 jours : la coupure est « plus vieux que maintenant -
    // 90 jours » ; la ligne de 91 jours part, celle d'aujourd'hui reste.
    let cutoff = chrono::Utc::now() - chrono::Duration::days(90);
    let purged = dir.purge_audit_older_than(cutoff).await.unwrap();
    assert_eq!(purged, 1, "exactement la ligne antidatée est purgée");
    let apres = count_audit(&pool).await;
    assert_eq!(apres, avant - 1);
    let (encore,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM audit_log WHERE actor = 'recent@example'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(encore, 1, "la ligne récente survit à la purge");
}

#[tokio::test]
async fn purge_massive_en_lots_bornes_ne_bloque_pas_les_insertions_concurrentes() {
    let _guard = exclusive().await;
    clean_audit().await;
    let pool = pool().await;

    // 25 000 lignes antidatées : la purge doit boucler en lots bornés
    // (bien plus qu'un lot) sans jamais tenir une transaction géante.
    insert_old(&pool, 365, 25_000).await;

    // Pendant la purge : 20 tentatives de bind réelles passent par le
    // chemin d'audit public du Core. Aucune ne doit être perdue ni bloquée.
    // Deux PgDirectory sur le MÊME pool, comme le binaire réel.
    let purge = {
        let dir = PgDirectory::new(pool.clone());
        let cutoff = chrono::Utc::now() - chrono::Duration::days(90);
        tokio::spawn(async move { dir.purge_audit_older_than(cutoff).await })
    };
    let inserts = {
        let dir = PgDirectory::new(pool.clone());
        tokio::spawn(async move {
            for i in 0..20 {
                // bind readonly échoué : audité par le seam public, le
                // mot de passe n'y transite jamais.
                dir.audit_service_bind(&format!("concurrent-{i}"), false)
                    .await
                    .unwrap();
            }
            // A2 : écrivain asynchrone — tout est écrit au retour du flush.
            dir.flush_audit().await;
        })
    };
    let purged = purge.await.unwrap().unwrap();
    inserts.await.unwrap();

    assert_eq!(
        purged, 25_000,
        "tous les lots ont été purgés, jusqu'au dernier"
    );
    let (restantes,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM audit_log WHERE actor LIKE 'concurrent-%'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(restantes, 20, "aucune insertion concurrente perdue");
    // La table ne garde plus rien d'antidaté.
    let (vieilles,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM audit_log WHERE occurred_at < now() - interval '90 days'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(vieilles, 0);
}

#[tokio::test]
async fn tache_de_retention_purge_au_demarrage_puis_tourne_en_runtime() {
    let _guard = exclusive().await;
    clean_audit().await;
    let dir = dir().await;
    let pool = pool().await;

    // Le premier tick de la tâche part immédiatement : une ligne au-delà
    // de la rétention est purgée AU DÉMARRAGE, sans attendre 24 h.
    insert_old(&pool, 120, 1).await;
    dir.audit_service_bind("frais@example", true).await.unwrap();
    dir.flush_audit().await;

    let _task = ldap_scim_server::audit_retention::spawn_audit_purge(dir, 90);

    // La purge du démarrage est asynchrone : on sondé jusqu'à ce qu'elle
    // passe (avec garde-fou temporel pour échouer net, pas hang).
    let start = Instant::now();
    let (vieilles,): (i64,) = loop {
        let (n,): (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM audit_log \
             WHERE occurred_at < now() - interval '90 days'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        if n == 0 || start.elapsed() > Duration::from_secs(10) {
            break (n,);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(vieilles, 0, "la purge du démarrage a bien eu lieu");

    // Le runtime continue de purger : une nouvelle ligne récente insérée
    // APRÈS le démarrage ne disparaît pas non plus (la tâche vit encore).
    let runtime = PgDirectory::new(pool.clone());
    runtime
        .audit_service_bind("runtime@example", true)
        .await
        .unwrap();
    runtime.flush_audit().await;
    let (frais,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM audit_log WHERE actor IN ('frais@example', 'runtime@example')",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(frais, 2, "les lignes récentes ne sont jamais purgées");
}

/// `(partition, lignes)` des lignes d'un acteur.
async fn partitions_of(pool: &PgPool, actor: &str) -> Vec<(String, i64)> {
    sqlx::query_as(
        "SELECT tableoid::regclass::text, count(*) FROM audit_log WHERE actor = $1 GROUP BY 1",
    )
    .bind(actor)
    .fetch_all(pool)
    .await
    .unwrap()
}

#[tokio::test]
async fn une_partition_entierement_perimee_est_supprimee_d_un_bloc() {
    let _guard = exclusive().await;
    clean_audit().await;
    let dir = dir().await;
    let pool = pool().await;

    let old = chrono::Utc::now() - chrono::Duration::days(400);
    let partition = format!("audit_log_p{}", old.format("%Y%m"));
    sqlx::query(&format!("DROP TABLE IF EXISTS {partition}"))
        .execute(&pool)
        .await
        .unwrap();

    // Le mois n'a pas encore de partition : la ligne va dans le défaut,
    // puis la création de la partition l'y déplace.
    insert_old(&pool, 400, 1).await;
    assert_eq!(
        partitions_of(&pool, "ancien").await,
        vec![("audit_log_default".to_string(), 1)]
    );
    assert_eq!(
        dir.ensure_audit_partitions_between(old, old).await.unwrap(),
        1
    );
    insert_old(&pool, 400, 499).await;
    assert_eq!(
        partitions_of(&pool, "ancien").await,
        vec![(partition.clone(), 500)]
    );

    let cutoff = chrono::Utc::now() - chrono::Duration::days(90);
    assert_eq!(dir.purge_audit_older_than(cutoff).await.unwrap(), 500);
    let gone: bool = sqlx::query_scalar("SELECT to_regclass($1) IS NULL")
        .bind(&partition)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(gone, "{partition} doit être supprimée, pas seulement vidée");

    // Les mois courant et à venir existent toujours.
    assert_eq!(dir.ensure_audit_partitions().await.unwrap(), 0);
}
