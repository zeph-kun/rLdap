//! Tests d'intégration du resync du cache (`pg/sync.rs`) : snapshot,
//! changements depuis un filigrane, pierres tombales et leur purge.
//!
//! Base dédiée `ldap_scim_sync`. La purge avance un horizon commun à toute
//! la base : les tests se sérialisent sur [`SERIAL`] pour qu'elle
//! n'expire pas le filigrane d'un voisin.
//!
//! La mesure à grande échelle est ignorée par défaut :
//! `cargo test --release -p ldap_scim_core --test pg_sync -- --ignored --nocapture`
//! (`LDAP_SCIM_BENCH_USERS` change le nombre d'utilisateurs, 100 000 par
//! défaut).

use std::collections::HashSet;
use std::time::{Duration, Instant};

use ldap_scim_core::directory::{Directory, PgDirectory};
use ldap_scim_core::model::{GroupInput, MemberRef, PatchOp, UserInput};
use ldap_scim_core::pg::{Changes, ChangesSince, ResourceKind, Watermark};
use serde_json::json;
use sqlx::PgPool;
use tokio::sync::{Mutex, MutexGuard};
use uuid::Uuid;

const DEV_URL: &str = concat!(
    "postgresql://ldap_scim:ldap_scim@",
    env!("LDAP_SCIM_TEST_PG"),
    "/ldap_scim"
);
const SERVER_URL: &str = concat!(
    "postgresql://ldap_scim:ldap_scim@",
    env!("LDAP_SCIM_TEST_PG"),
    "/"
);

static SERIAL: Mutex<()> = Mutex::const_new(());

const ALICE: Uuid = Uuid::from_u128(0x11111111_1111_1111_1111_111111111111);
const BOB: Uuid = Uuid::from_u128(0x22222222_2222_2222_2222_222222222222);
const CAROL: Uuid = Uuid::from_u128(0x33333333_3333_3333_3333_333333333333);
const ENGINEERING: Uuid = Uuid::from_u128(0xaaaa1111_1111_1111_1111_111111111111);

/// Base `name` créée si absente et migrée.
async fn database(name: &str) -> PgPool {
    let admin = PgPool::connect(DEV_URL)
        .await
        .expect("PostgreSQL doit être joignable sur LDAP_SCIM_TEST_PG");
    // « already exists » est ignoré volontairement.
    let _ = sqlx::query(&format!("CREATE DATABASE {name}"))
        .execute(&admin)
        .await;
    admin.close().await;
    let pool = PgPool::connect(&format!("{SERVER_URL}{name}"))
        .await
        .expect("connexion à la base de test");
    sqlx::migrate!("../../migrations")
        .run(&pool)
        .await
        .expect("migrations sur la base de test");
    pool
}

/// Verrou de sérialisation, pool et annuaire sur `ldap_scim_sync`.
async fn harness() -> (MutexGuard<'static, ()>, PgPool, PgDirectory) {
    let guard = SERIAL.lock().await;
    let pool = database("ldap_scim_sync").await;
    for sql in [
        "SELECT setval('uid_number_seq', (SELECT COALESCE(MAX(uid_number), 1) FROM users))",
        "SELECT setval('gid_number_seq', (SELECT COALESCE(MAX(gid_number), 1) FROM groups))",
    ] {
        let _: (i64,) = sqlx::query_as(sql).fetch_one(&pool).await.unwrap();
    }
    let dir = PgDirectory::new(pool.clone());
    (guard, pool, dir)
}

fn unique(prefix: &str) -> String {
    format!("{prefix}-{}", Uuid::new_v4().simple())
}

fn user_input(name: &str) -> UserInput {
    UserInput {
        user_name: name.into(),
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

fn rename(display: &str) -> Vec<PatchOp> {
    vec![PatchOp::Replace {
        path: None,
        value: json!({ "displayName": display }),
    }]
}

async fn changes(dir: &PgDirectory, since: Watermark) -> Changes {
    match dir.changes_since(since).await.unwrap() {
        ChangesSince::Changes(c) => c,
        ChangesSince::Expired => panic!("filigrane {since} expiré"),
    }
}

fn user_ids(c: &Changes) -> HashSet<Uuid> {
    c.users.iter().map(|u| u.user.id).collect()
}

#[tokio::test]
async fn snapshot_du_jeu_seede() {
    let (_serial, pool, dir) = harness().await;
    let alice_hash = "$argon2id$v=19$m=19456,t=2,p=1$c2VsZGV0ZXN0$aGFjaGlz";
    sqlx::query("UPDATE users SET password_hash = $1 WHERE id = $2")
        .bind(alice_hash)
        .bind(ALICE)
        .execute(&pool)
        .await
        .unwrap();

    let snap = dir.snapshot().await.unwrap();

    let (users, groups): (i64, i64) =
        sqlx::query_as("SELECT (SELECT count(*) FROM users), (SELECT count(*) FROM groups)")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(snap.users.len() as i64, users);
    assert_eq!(snap.groups.len() as i64, groups);

    for id in [ALICE, BOB, CAROL] {
        let record = snap.users.iter().find(|u| u.user.id == id).unwrap();
        // Identique à la lecture unitaire (`get_user`, `user_record`), `groups` en moins.
        let mut expected = dir.get_user(id).await.unwrap().unwrap();
        expected.groups.clear();
        assert_eq!(record.user, expected);
        assert_eq!(
            record.posix,
            dir.user_record(id).await.unwrap().unwrap().posix
        );
        assert!(record.posix.is_some());
    }
    let alice = snap.users.iter().find(|u| u.user.id == ALICE).unwrap();
    assert_eq!(alice.password_hash.as_deref(), Some(alice_hash));
    let bob = snap.users.iter().find(|u| u.user.id == BOB).unwrap();
    assert_eq!(bob.password_hash, None);

    let eng = snap
        .groups
        .iter()
        .find(|g| g.group.id == ENGINEERING)
        .unwrap();
    assert_eq!(eng.group.display_name, "engineering");
    assert!(
        eng.group.members.is_empty(),
        "les membres sont dans member_ids"
    );
    assert_eq!(
        eng.member_ids.iter().copied().collect::<HashSet<_>>(),
        HashSet::from([ALICE, BOB])
    );
    assert_eq!(eng.gid_number, Some(10_000));
    assert!(eng.group.meta.version >= 1);

    // Rien n'a bougé depuis : les lignes du seed ne sont pas relues.
    let quiet = changes(&dir, snap.watermark).await;
    assert!(!user_ids(&quiet).contains(&BOB));
    assert!(quiet.groups.iter().all(|g| g.group.id != ENGINEERING));
    assert!(quiet.watermark >= snap.watermark);
}

/// Critère « Terminé quand » : tx1 commence et écrit (petit xid) sans
/// commiter, tx2 écrit une autre ligne et commite. Le filigrane rendu ne
/// dépasse pas le xid de tx1, et la ligne de tx1 arrive à l'appel suivant.
#[tokio::test]
async fn changes_since_ne_perd_pas_une_transaction_en_vol() {
    let (_serial, pool, dir) = harness().await;
    let slow = dir.create_user(user_input(&unique("slow"))).await.unwrap();
    let fast = dir.create_user(user_input(&unique("fast"))).await.unwrap();
    let start = dir.snapshot().await.unwrap().watermark;

    let mut tx1 = pool.begin().await.unwrap();
    let xid1: String = sqlx::query_scalar(
        "UPDATE users SET display_name = 'tx1', version = version + 1, \
             change_xid = pg_current_xact_id() \
         WHERE id = $1 RETURNING change_xid::text",
    )
    .bind(slow.id)
    .fetch_one(&mut *tx1)
    .await
    .unwrap();
    let xid1: u64 = xid1.parse().unwrap();

    // tx2 : écriture de production, xid plus grand, commitée avant tx1.
    dir.patch_user(fast.id, rename("tx2")).await.unwrap();

    let first = changes(&dir, start).await;
    assert!(user_ids(&first).contains(&fast.id));
    assert!(
        !user_ids(&first).contains(&slow.id),
        "tx1 pas encore commitée"
    );
    assert!(
        first.watermark.0 <= xid1,
        "filigrane {} au-delà de la transaction en vol {xid1}",
        first.watermark
    );

    tx1.commit().await.unwrap();

    let second = changes(&dir, first.watermark).await;
    let record = second
        .users
        .iter()
        .find(|u| u.user.id == slow.id)
        .expect("la ligne de tx1 ne doit pas être perdue");
    assert_eq!(record.user.display_name.as_deref(), Some("tx1"));
    assert_eq!(record.user.meta.version, 2);
    assert!(second.watermark.0 > xid1);
}

#[tokio::test]
async fn les_suppressions_laissent_des_pierres_tombales() {
    let (_serial, _pool, dir) = harness().await;
    let gone = dir.create_user(user_input(&unique("gone"))).await.unwrap();
    let stays = dir.create_user(user_input(&unique("stays"))).await.unwrap();
    let kept = dir
        .create_group(GroupInput {
            display_name: unique("kept"),
            members: vec![member(gone.id), member(stays.id)],
            ..Default::default()
        })
        .await
        .unwrap();
    let doomed = dir
        .create_group(GroupInput {
            display_name: unique("doomed"),
            ..Default::default()
        })
        .await
        .unwrap();
    let start = dir.snapshot().await.unwrap().watermark;

    dir.delete_user(gone.id).await.unwrap();
    dir.delete_group(doomed.id).await.unwrap();

    let c = changes(&dir, start).await;
    let dead: HashSet<(ResourceKind, Uuid)> = c.tombstones.iter().map(|t| (t.kind, t.id)).collect();
    assert!(dead.contains(&(ResourceKind::User, gone.id)));
    assert!(dead.contains(&(ResourceKind::Group, doomed.id)));
    assert!(!user_ids(&c).contains(&gone.id));
    // Le groupe qui a perdu un membre est relu, avec sa nouvelle version.
    let kept = c.groups.iter().find(|g| g.group.id == kept.id).unwrap();
    assert_eq!(kept.member_ids, vec![stays.id]);
    assert_eq!(kept.group.meta.version, 2);
}

#[tokio::test]
async fn la_purge_expire_les_filigranes_qu_elle_depasse() {
    let (_serial, pool, dir) = harness().await;
    let old = dir.create_user(user_input(&unique("old"))).await.unwrap();
    let recent = dir
        .create_user(user_input(&unique("recent")))
        .await
        .unwrap();
    let before = dir.snapshot().await.unwrap().watermark;
    dir.delete_user(old.id).await.unwrap();
    dir.delete_user(recent.id).await.unwrap();
    // Seule la première pierre tombale dépasse le délai de conservation.
    sqlx::query(
        "UPDATE directory_tombstones SET deleted_at = now() - interval '8 days' WHERE id = $1",
    )
    .bind(old.id)
    .execute(&pool)
    .await
    .unwrap();

    let purged = dir
        .purge_tombstones_older_than(PgDirectory::DEFAULT_TOMBSTONE_RETENTION)
        .await
        .unwrap();
    assert!(purged >= 1);
    let left: Vec<Uuid> =
        sqlx::query_scalar("SELECT id FROM directory_tombstones WHERE id = ANY($1)")
            .bind(vec![old.id, recent.id])
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(left, vec![recent.id]);

    assert!(matches!(
        dir.changes_since(before).await.unwrap(),
        ChangesSince::Expired
    ));
    // Un snapshot repart d'un filigrane valide.
    let after = dir.snapshot().await.unwrap().watermark;
    changes(&dir, after).await;
    // Rien de plus à purger : l'horizon ne bouge pas.
    assert_eq!(
        dir.purge_tombstones_older_than(PgDirectory::DEFAULT_TOMBSTONE_RETENTION)
            .await
            .unwrap(),
        0
    );
    changes(&dir, after).await;
}

/// Mémoire résidente du processus, en Mio (Linux ; 0 ailleurs).
fn rss_mib() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("VmRSS:"))
                .and_then(|v| v.split_whitespace().next()?.parse::<u64>().ok())
        })
        .unwrap_or(0)
        / 1024
}

/// Critère « Terminé quand » : `snapshot()` mesuré sur des utilisateurs
/// générés en SQL (durée, mémoire), et un `changes_since` à la même
/// échelle. Base recréée à chaque lancement.
#[tokio::test]
#[ignore = "mesure : génère 100 000 utilisateurs"]
async fn mesure_snapshot_a_grande_echelle() {
    let n: i32 = std::env::var("LDAP_SCIM_BENCH_USERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(100_000);
    let admin = PgPool::connect(DEV_URL).await.unwrap();
    sqlx::query("DROP DATABASE IF EXISTS ldap_scim_sync_bench WITH (FORCE)")
        .execute(&admin)
        .await
        .unwrap();
    admin.close().await;
    let pool = database("ldap_scim_sync_bench").await;

    // Des lignes réalistes (hash argon2id, e-mail, POSIX), 100 groupes de
    // taille égale et un groupe qui contient tout le monde.
    for sql in [
        "INSERT INTO users (id, user_name, formatted_name, family_name, given_name, \
             display_name, emails, password_hash, employee_number, department, \
             uid_number, gid_number, home_directory) \
         SELECT gen_random_uuid(), 'bench' || i, 'Prenom Nom' || i, 'Nom' || i, 'Prenom', \
             'Prenom Nom' || i, \
             jsonb_build_array(jsonb_build_object('value', 'bench' || i || '@example.org', \
                 'type', 'work', 'primary', true)), \
             '$argon2id$v=19$m=19456,t=2,p=1$' || repeat('a', 22) || '$' || repeat('b', 43), \
             'E' || i, 'Engineering', 100000 + i, 100000 + i, '/home/bench' || i \
         FROM generate_series(1, $1) i",
        "INSERT INTO groups (id, display_name, gid_number) \
         SELECT gen_random_uuid(), 'bench-group-' || i, 50000 + i \
         FROM generate_series(0, 100) i WHERE $1 > 0",
        "INSERT INTO memberships (group_id, user_id) \
         SELECT g.id, u.id FROM users u \
         JOIN groups g ON g.gid_number = 50000 + 1 + u.uid_number % 100 \
         WHERE u.uid_number > 100000 AND $1 > 0 \
         UNION ALL \
         SELECT g.id, u.id FROM users u JOIN groups g ON g.gid_number = 50000 \
         WHERE u.uid_number > 100000",
    ] {
        sqlx::query(sql).bind(n).execute(&pool).await.unwrap();
    }
    sqlx::query("ANALYZE").execute(&pool).await.unwrap();
    let dir = PgDirectory::new(pool.clone());

    let rss_before = rss_mib();
    let started = Instant::now();
    let snap = dir.snapshot().await.unwrap();
    let elapsed = started.elapsed();
    let rss_after = rss_mib();
    let memberships: usize = snap.groups.iter().map(|g| g.member_ids.len()).sum();
    assert_eq!(snap.users.len(), n as usize + 3);
    assert_eq!(memberships, 2 * n as usize + 3);

    let some: Vec<Uuid> = snap.users.iter().take(10).map(|u| u.user.id).collect();
    for id in &some {
        dir.patch_user(*id, rename("changed")).await.unwrap();
    }
    let started = Instant::now();
    let c = changes(&dir, snap.watermark).await;
    let incremental = started.elapsed();
    assert_eq!(c.users.len(), 10);

    println!(
        "{n} utilisateurs, {memberships} appartenances : snapshot {elapsed:?}, \
         mémoire +{} Mio (RSS {rss_after} Mio) ; changes_since(10 lignes) {incremental:?}",
        rss_after.saturating_sub(rss_before)
    );
    assert!(
        incremental < Duration::from_millis(500),
        "changes_since doit lire par l'index : {incremental:?}"
    );
}
