//! Cache sans verrou pendant les écritures, bind depuis la RAM, resync
//! incrémental (P1, R1, R2) contre PostgreSQL.
//!
//! - une écriture bloquée dans PostgreSQL ne retarde ni les lectures ni
//!   les binds ;
//! - le bind ne fait qu'un calcul KDF par tentative, quel que soit le cas,
//!   et survit à une base fermée ;
//! - un hash hérité est re-haché en tâche de fond, l'index suit ;
//! - le resync incrémental rattrape les écritures d'une autre instance,
//!   et un filigrane expiré bascule sur un snapshot complet ;
//! - des écritures concurrentes de deux instances convergent sans resync
//!   périodique (garde de version).
//!
//! Base dédiée `ldap_scim_cache_ram`.

use std::time::{Duration, Instant};

use ldap_scim_core::audit_sink::{AuditSink, AuditSinkConfig};
use ldap_scim_core::cache::CachedDirectory;
use ldap_scim_core::directory::{Directory, PageReq, PgDirectory};
use ldap_scim_core::kdf::{Kdf, KdfParams};
use ldap_scim_core::model::{GroupInput, MemberRef, UserInput};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

const PW: &str = "Mïgration-42!";
/// Empreinte `slappasswd` de [`PW`] (mêmes vecteurs que `kdf.rs`).
const SSHA: &str = "{SSHA}1mcrTIeiooqjJJnSYqjw68wxNeOFnhYw";

const DEV_URL: &str = concat!(
    "postgresql://ldap_scim:ldap_scim@",
    env!("LDAP_SCIM_TEST_PG"),
    "/ldap_scim"
);
const TEST_URL: &str = concat!(
    "postgresql://ldap_scim:ldap_scim@",
    env!("LDAP_SCIM_TEST_PG"),
    "/ldap_scim_cache_ram"
);

static INIT: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();

async fn pool() -> PgPool {
    INIT.get_or_init(|| async {
        let admin = PgPool::connect(DEV_URL)
            .await
            .expect("PostgreSQL joignable sur LDAP_SCIM_TEST_PG");
        let _ = sqlx::query("CREATE DATABASE ldap_scim_cache_ram")
            .execute(&admin)
            .await;
        admin.close().await;
        let pool = PgPool::connect(TEST_URL).await.unwrap();
        sqlx::migrate!("../../migrations")
            .run(&pool)
            .await
            .expect("migrations");
        for sql in [
            "SELECT setval('uid_number_seq', (SELECT COALESCE(MAX(uid_number), 1) FROM users))",
            "SELECT setval('gid_number_seq', (SELECT COALESCE(MAX(gid_number), 1) FROM groups))",
        ] {
            let _: (i64,) = sqlx::query_as(sql).fetch_one(&pool).await.unwrap();
        }
        pool.close().await;
    })
    .await;
    PgPoolOptions::new()
        .acquire_timeout(Duration::from_secs(2))
        .connect(TEST_URL)
        .await
        .unwrap()
}

/// KDF rapide et instrumenté (les paramètres de production coûtent
/// ~14 ms par calcul).
fn fast_kdf() -> Kdf {
    Kdf::new(KdfParams {
        m_kib: 64,
        t: 1,
        p: 1,
        max_parallel: 2,
    })
    .unwrap()
}

fn pg(pool: &PgPool) -> PgDirectory {
    let sink = AuditSink::new(pool.clone(), AuditSinkConfig::default());
    PgDirectory::with_parts(pool.clone(), fast_kdf(), sink)
}

async fn cached(pool: &PgPool) -> CachedDirectory {
    CachedDirectory::load(pg(pool)).await.unwrap()
}

fn unique(prefix: &str) -> String {
    format!("{prefix}-{}", Uuid::new_v4().simple())
}

fn user_input(name: &str, password: Option<&str>, active: bool) -> UserInput {
    UserInput {
        user_name: name.into(),
        password: password.map(str::to_owned),
        active: Some(active),
        ..Default::default()
    }
}

fn member(id: Uuid) -> MemberRef {
    MemberRef {
        value: id,
        display: None,
        ref_: None,
    }
}

/// Sonde toutes les 5 ms jusqu'à `Some`, ou `None` au bout du délai.
async fn until<T, F, Fut>(mut probe: F, deadline: Duration) -> Option<T>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Option<T>>,
{
    let end = Instant::now() + deadline;
    loop {
        if let Some(value) = probe().await {
            return Some(value);
        }
        if Instant::now() >= end {
            return None;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Durée d'une lecture, bornée : une lecture bloquée échoue le test au
/// lieu de le suspendre.
async fn timed<T>(what: &str, read: impl std::future::Future<Output = T>) -> (T, Duration) {
    let start = Instant::now();
    let value = tokio::time::timeout(Duration::from_secs(2), read)
        .await
        .unwrap_or_else(|_| panic!("{what} : bloquée derrière l'écriture"));
    (value, start.elapsed())
}

// ------------------------------------- 1. une écriture ne gèle aucune lecture

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn une_ecriture_bloquee_dans_postgresql_ne_bloque_ni_lectures_ni_binds() {
    let pool = pool().await;
    let cache = cached(&pool).await;
    let target = cache
        .create_user(user_input(&unique("ram-target"), None, true))
        .await
        .unwrap();
    let reader_name = unique("ram-reader");
    let reader = cache
        .create_user(user_input(&reader_name, Some(PW), true))
        .await
        .unwrap();

    // Une autre transaction verrouille la ligne : le PUT reste bloqué dans
    // PostgreSQL (même effet qu'une base qui ne répond plus).
    let mut lock = pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM users WHERE id = $1 FOR UPDATE")
        .bind(target.id)
        .execute(&mut *lock)
        .await
        .unwrap();
    let writer = {
        let cache = cache.clone();
        let mut input = user_input(&target.user_name, None, true);
        input.display_name = Some("après".into());
        tokio::spawn(async move { cache.replace_user(target.id, input).await })
    };
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!writer.is_finished(), "l'écriture doit être en attente");

    let mut worst = Duration::ZERO;
    for _ in 0..20 {
        let (got, t1) = timed("get_user", cache.get_user(target.id)).await;
        assert!(got.unwrap().unwrap().display_name.is_none());
        let (page, t2) = timed("list_users", cache.list_users(PageReq::new(1, 50))).await;
        assert!(!page.unwrap().items.is_empty());
        let (by_name, t3) = timed(
            "get_user_by_user_name",
            cache.get_user_by_user_name(&target.user_name),
        )
        .await;
        assert!(by_name.unwrap().is_some());
        let (bound, t4) = timed("verify_bind", cache.verify_bind(&reader_name, PW)).await;
        assert_eq!(bound.unwrap().map(|u| u.id), Some(reader.id));
        worst = worst.max(t1).max(t2).max(t3).max(t4);
    }
    assert!(
        worst < Duration::from_millis(50),
        "lecture la plus lente pendant l'écriture : {worst:?}"
    );

    lock.commit().await.unwrap();
    let written = writer.await.unwrap().unwrap();
    let seen = cache.get_user(target.id).await.unwrap().unwrap();
    assert_eq!(seen.display_name.as_deref(), Some("après"));
    assert_eq!(
        seen.meta.version, written.meta.version,
        "lecture de ses écritures"
    );
}

// --------------------------------------------- 2. bind servi depuis la RAM

/// Cache dont le test garde le KDF (clone partagé : mêmes compteurs).
async fn cached_with_kdf(pool: &PgPool) -> (CachedDirectory, Kdf) {
    let kdf = fast_kdf();
    let sink = AuditSink::new(pool.clone(), AuditSinkConfig::default());
    let pg = PgDirectory::with_parts(pool.clone(), kdf.clone(), sink);
    (CachedDirectory::load(pg).await.unwrap(), kdf)
}

#[tokio::test]
async fn le_bind_ram_fait_un_calcul_kdf_par_tentative_et_survit_a_une_base_fermee() {
    let pool = pool().await;
    let (cache, kdf) = cached_with_kdf(&pool).await;
    let (inactive, no_hash, known) = (unique("ram-off"), unique("ram-nohash"), unique("ram-ok"));
    cache
        .create_user(user_input(&inactive, Some(PW), false))
        .await
        .unwrap();
    cache
        .create_user(user_input(&no_hash, None, true))
        .await
        .unwrap();
    let alice = cache
        .create_user(user_input(&known, Some(PW), true))
        .await
        .unwrap();
    let unknown = unique("ram-absent");

    for (label, name, password, ok) in [
        ("inconnu", unknown.as_str(), PW, false),
        ("inactif", inactive.as_str(), PW, false),
        ("sans hash", no_hash.as_str(), PW, false),
        ("mauvais mot de passe", known.as_str(), "faux", false),
        ("vide", known.as_str(), "", false),
        ("casse différente", &known.to_uppercase(), PW, true),
    ] {
        let before = kdf.stats();
        let user = cache.verify_bind(name, password).await.unwrap();
        let after = kdf.stats();
        assert_eq!(user.is_some(), ok, "{label}");
        // Mot de passe vide : refusé sans KDF (RFC 4513 §5.1.2).
        let expected = u64::from(!password.is_empty());
        assert_eq!(
            after.verifications - before.verifications,
            expected,
            "{label}"
        );
        assert_eq!(after.hashes, before.hashes, "{label} : aucun hachage");
    }

    // Base fermée pour ce cache : le bind et les lectures continuent.
    pool.close().await;
    let user = cache.verify_bind(&known, PW).await.unwrap();
    assert_eq!(user.map(|u| u.id), Some(alice.id));
    assert!(cache.verify_bind(&known, "faux").await.unwrap().is_none());
    assert!(cache.get_user(alice.id).await.unwrap().is_some());
}

#[tokio::test]
async fn un_ssha_est_re_hache_en_tache_de_fond_et_l_index_suit() {
    let pool = pool().await;
    let (cache, kdf) = cached_with_kdf(&pool).await;
    let name = unique("ram-ssha");
    let user = cache
        .create_user(user_input(&name, None, true))
        .await
        .unwrap();
    // Import d'un hash hérité, comme une migration : la ligne avance.
    sqlx::query(
        "UPDATE users SET password_hash = $1, version = version + 1, \
         change_xid = pg_current_xact_id() WHERE id = $2",
    )
    .bind(SSHA)
    .bind(user.id)
    .execute(&pool)
    .await
    .unwrap();
    cache.resync().await.unwrap();

    assert!(cache.verify_bind(&name, PW).await.unwrap().is_some());
    let version = until(
        || async {
            let (hash, version): (String, i64) =
                sqlx::query_as("SELECT password_hash, version FROM users WHERE id = $1")
                    .bind(user.id)
                    .fetch_one(&pool)
                    .await
                    .unwrap();
            hash.starts_with("$argon2id$").then_some(version)
        },
        Duration::from_secs(5),
    )
    .await
    .expect("le hash hérité est re-haché en argon2id");
    until(
        || async {
            let seen = cache.get_user(user.id).await.unwrap()?;
            (seen.meta.version == version).then_some(())
        },
        Duration::from_secs(5),
    )
    .await
    .expect("l'index RAM suit le re-hachage");

    // Le bind suivant vérifie l'argon2id, sans re-hacher.
    let hashes = kdf.stats().hashes;
    assert!(cache.verify_bind(&name, PW).await.unwrap().is_some());
    assert_eq!(kdf.stats().hashes, hashes);
}

// --------------------------------------------- 3. resync incrémental

#[tokio::test]
async fn le_resync_incremental_rattrape_les_ecritures_d_une_autre_instance() {
    let pool = pool().await;
    let a = cached(&pool).await;
    let doomed = a
        .create_user(user_input(&unique("ram-doomed"), None, true))
        .await
        .unwrap();
    // B est chargé maintenant, sans watch : seul resync() le met à jour.
    let b = cached(&pool).await;

    let alice = a
        .create_user(user_input(&unique("ram-alice"), Some(PW), true))
        .await
        .unwrap();
    let team = a
        .create_group(GroupInput {
            display_name: unique("ram-team"),
            members: vec![member(alice.id), member(doomed.id)],
            ..Default::default()
        })
        .await
        .unwrap();
    let renamed = unique("ram-alice2");
    let mut input = user_input(&renamed, None, true);
    input.display_name = Some("Alice".into());
    a.replace_user(alice.id, input).await.unwrap();
    a.delete_user(doomed.id).await.unwrap();
    // Écriture SQL directe qui suit le contrat de `change_xid`.
    sqlx::query(
        "UPDATE groups SET external_id = 'hr-42', version = version + 1, \
         change_xid = pg_current_xact_id() WHERE id = $1",
    )
    .bind(team.id)
    .execute(&pool)
    .await
    .unwrap();

    assert!(b.get_user(alice.id).await.unwrap().is_none());
    assert_eq!(b.stats().resyncs_incremental + b.stats().resyncs_full, 0);
    b.resync().await.unwrap();
    let after = b.stats();
    // Le test voisin purge les pierres tombales de toute la base : le
    // filigrane de B a pu expirer, auquel cas le resync est complet.
    assert_eq!(after.resyncs_incremental + after.resyncs_full, 1);
    assert_eq!(after.resync_failures, 0);
    // La base est partagée avec les autres tests : pas de compte exact.
    assert!(after.users > 0 && after.groups > 0);
    assert!(after.last_sync_age < Duration::from_secs(5));

    let truth = pg(&pool);
    assert_eq!(
        b.get_user(alice.id).await.unwrap(),
        truth.get_user(alice.id).await.unwrap()
    );
    assert_eq!(
        b.get_group(team.id).await.unwrap(),
        truth.get_group(team.id).await.unwrap()
    );
    assert!(b.get_user(doomed.id).await.unwrap().is_none());
    assert!(b.get_user_by_user_name(&renamed).await.unwrap().is_some());
    assert!(
        b.verify_bind(&renamed, PW).await.unwrap().is_some(),
        "le hash arrive par le resync"
    );
}

#[tokio::test]
async fn un_filigrane_expire_bascule_sur_un_snapshot_complet() {
    let pool = pool().await;
    let a = cached(&pool).await;
    let doomed = a
        .create_user(user_input(&unique("ram-expired"), None, true))
        .await
        .unwrap();
    let b = cached(&pool).await;
    assert!(b.get_user(doomed.id).await.unwrap().is_some());

    a.delete_user(doomed.id).await.unwrap();
    // Purge de toutes les pierres tombales : le filigrane de B ne peut plus
    // prouver qu'il n'a rien manqué.
    pg(&pool)
        .purge_tombstones_older_than(Duration::ZERO)
        .await
        .unwrap();
    b.resync().await.unwrap();
    assert!(b.get_user(doomed.id).await.unwrap().is_none());
    // Un snapshot complet, pas un resync incrémental.
    let stats = b.stats();
    assert_eq!((stats.resyncs_full, stats.resyncs_incremental), (1, 0));
}

// --------------------------------------- 4. convergence par la version seule

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn des_ecritures_concurrentes_de_deux_instances_convergent_sans_resync() {
    let pool = pool().await;
    let a = cached(&pool).await;
    let b = cached(&pool).await;
    // Resync périodique d'une heure : seuls les NOTIFY et la garde de
    // version font converger.
    let wa = a
        .watch_with(pool.clone(), Duration::from_secs(3600))
        .await
        .unwrap();
    let wb = b
        .watch_with(pool.clone(), Duration::from_secs(3600))
        .await
        .unwrap();
    let name = unique("ram-race");
    let user = a.create_user(user_input(&name, None, true)).await.unwrap();

    let writers: Vec<_> = (0..24)
        .map(|i| {
            let instance = if i % 2 == 0 { a.clone() } else { b.clone() };
            let mut input = user_input(&name, None, true);
            input.display_name = Some(format!("w{i}"));
            tokio::spawn(async move { instance.replace_user(user.id, input).await })
        })
        .collect();
    for writer in writers {
        writer.await.unwrap().unwrap();
    }

    let truth = pg(&pool).get_user(user.id).await.unwrap().unwrap();
    assert_eq!(truth.meta.version, 25);
    // Chaque instance reçoit les NOTIFY de l'autre : au moins ses 12
    // événements (les siens aussi lui reviennent).
    for instance in [&a, &b] {
        until(
            || async { (instance.stats().events_applied >= 12).then_some(()) },
            Duration::from_secs(2),
        )
        .await
        .expect("les événements sont comptés");
        let stats = instance.stats();
        assert_eq!(stats.events_failed, 0);
        assert!(stats.event_apply > Duration::ZERO);
    }
    for (label, instance) in [("A", &a), ("B", &b)] {
        until(
            || async {
                let seen = instance.get_user(user.id).await.unwrap()?;
                (seen == truth).then_some(())
            },
            Duration::from_secs(2),
        )
        .await
        .unwrap_or_else(|| panic!("{label} converge vers la dernière version"));
    }
    wa.stop().await;
    wb.stop().await;
}
