//! Tests d'intégration de la synchronisation temps réel multi-instances
//! (A2) : plusieurs `CachedDirectory` sur la même base, synchronisés par
//! LISTEN/NOTIFY PostgreSQL.
//!
//! Le scénario cible est le remplacement d'un IBM SDS multi-serveurs :
//! N instances derrière un load-balancer, chacune avec son index RAM,
//! qui convergent en continu. Le contrat inter-instances est FIGÉ :
//!
//! - canal `ldap_scim_cache`, payload JSON
//!   `{"kind":"user"|"group","id":"<uuid>","op":"upsert"|"delete"}` ;
//! - `PgDirectory` émet `pg_notify` DANS la transaction de l'écriture :
//!   toute écriture commitée est TOUJOURS annoncée ;
//! - `CachedDirectory::watch` écoute et met à jour l'index de manière
//!   CIBLÉE (relire la ligne par id, remplacer dans les index) — jamais
//!   un reload complet par événement.
//!
//! Toutes les assertions passent par le seam `Directory` : aucune
//! introspection des index internes. Base dédiée `ldap_scim_sync`.

use ldap_scim_core::cache::CachedDirectory;
use ldap_scim_core::directory::{Directory, PgDirectory};
use ldap_scim_core::filter::AttrPath;
use ldap_scim_core::model::{GroupInput, MemberRef, PatchOp, UserInput};
use serde_json::json;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use std::time::{Duration, Instant};
use uuid::Uuid;

const DEV_URL: &str = concat!(
    "postgresql://ldap_scim:ldap_scim@",
    env!("LDAP_SCIM_TEST_PG"),
    "/ldap_scim"
);
const TEST_URL: &str = concat!(
    "postgresql://ldap_scim:ldap_scim@",
    env!("LDAP_SCIM_TEST_PG"),
    "/ldap_scim_sync"
);

static INIT: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();
/// Verrou global du fichier : un test tue les connexions LISTEN de la
/// base partagée (pg_terminate_backend) — les autres tests de ce fichier
/// ne doivent pas tourner en parallèle.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn locked() -> tokio::sync::MutexGuard<'static, ()> {
    SERIAL.lock().await
}

/// Installation une seule fois : base dédiée + migrations + séquences
/// POSIX repositionnées (le seed insère des numéros fixes).
async fn setup() {
    INIT.get_or_init(|| async {
        let admin = PgPool::connect(DEV_URL).await.expect(
            "PostgreSQL doit être joignable sur LDAP_SCIM_TEST_PG (défaut localhost:55432)",
        );
        let _ = sqlx::query("CREATE DATABASE ldap_scim_sync")
            .execute(&admin)
            .await;
        admin.close().await;

        let pool = PgPool::connect(TEST_URL)
            .await
            .expect("connexion à ldap_scim_sync");
        sqlx::migrate!("../../migrations")
            .run(&pool)
            .await
            .expect("migrations sur ldap_scim_sync");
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
        .expect("connexion à ldap_scim_sync")
}

// ---------------------------------------------------------------- helpers

fn unique(prefix: &str) -> String {
    format!("{prefix}-{}", Uuid::new_v4().simple())
}

fn user_input(name: &str) -> UserInput {
    UserInput {
        user_name: name.into(),
        ..Default::default()
    }
}

fn group_input(display: &str) -> GroupInput {
    GroupInput {
        display_name: display.into(),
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

fn path(attr: &str) -> AttrPath {
    AttrPath {
        attr: attr.to_ascii_lowercase(),
        sub_attr: None,
        value_filter: None,
    }
}

/// Attend qu'un futur retourne `Some`, en sondant toutes les 3 ms.
/// Renvoie l'instant de la première observation réussie, ou `None` au
/// bout du délai (contrat : propagation < 1 seconde, NOTIFY est push).
async fn until<T, F, Fut>(mut probe: F, deadline: Duration) -> Option<(T, Instant)>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Option<T>>,
{
    let end = Instant::now() + deadline;
    loop {
        if let Some(value) = probe().await {
            return Some((value, Instant::now()));
        }
        if Instant::now() >= end {
            return None;
        }
        tokio::time::sleep(Duration::from_millis(3)).await;
    }
}

const UNE_SECONDE: Duration = Duration::from_millis(1000);

// ---------------------------------------------------- 1. propagation de A

#[tokio::test]
async fn instance_b_voit_les_ecritures_de_a_sans_reload() {
    let _lock = locked().await;
    let pool = pool().await;
    let a = CachedDirectory::load(PgDirectory::new(pool.clone()))
        .await
        .unwrap();
    let b = CachedDirectory::load(PgDirectory::new(pool.clone()))
        .await
        .unwrap();
    let wa = a.watch(pool.clone()).await.unwrap();
    let wb = b.watch(pool.clone()).await.unwrap();

    // Création : B voit l'utilisateur par userName en < 1 s, sans reload.
    let name = unique("sync-u");
    let created = a.create_user(user_input(&name)).await.unwrap();
    let (seen, _) = until(
        || async { b.get_user_by_user_name(&name).await.unwrap() },
        UNE_SECONDE,
    )
    .await
    .expect("B voit la création en moins d'une seconde");
    assert_eq!(seen.id, created.id);
    assert_eq!(seen.user_name, name);

    // Idempotence : A reçoit SON PROPRE notify et reste cohérente
    // (l'application relit la ligne, elle ne rejoue pas un diff).
    let (a_view, _) = until(
        || async {
            let u = a.get_user_by_user_name(&name).await.unwrap()?;
            // Cohérence A == B uniquement une fois les DEUX notify traités.
            Some(u)
        },
        UNE_SECONDE,
    )
    .await
    .expect("A traite son propre notify");
    assert_eq!(a_view, seen, "l'instance écrivaine reste identique à B");

    // Membres de groupe : le GroupRef dérivé apparaît côté B.
    let gname = unique("sync-g");
    let g = a
        .create_group(GroupInput {
            members: vec![member(created.id)],
            ..group_input(&gname)
        })
        .await
        .unwrap();
    let (_, _) = until(
        || async {
            let u = b.get_user(created.id).await.unwrap()?;
            if u.groups.iter().any(|gr| gr.value == g.id) {
                Some(())
            } else {
                None
            }
        },
        UNE_SECONDE,
    )
    .await
    .expect("B voit l'appartenance au groupe");
    let b_group = b.get_group(g.id).await.unwrap().unwrap();
    assert_eq!(
        b_group.members.iter().map(|m| m.value).collect::<Vec<_>>(),
        vec![created.id]
    );

    // Renommage (changement de DN, D4) : l'ancienne clé lower(userName)
    // disparaît, la nouvelle apparaît, et le display du MemberRef suit.
    let renamed = unique("sync-renamed");
    a.patch_user(
        created.id,
        vec![PatchOp::Replace {
            path: Some(path("username")),
            value: json!(renamed),
        }],
    )
    .await
    .unwrap();
    until(
        || async { b.get_user_by_user_name(&renamed).await.unwrap() },
        UNE_SECONDE,
    )
    .await
    .expect("B voit le nouveau userName");
    assert!(
        b.get_user_by_user_name(&name).await.unwrap().is_none(),
        "l'ancien userName ne pointe plus"
    );
    let (_, _) = until(
        || async {
            let grp = b.get_group(g.id).await.unwrap()?;
            if grp
                .members
                .iter()
                .any(|m| m.display.as_deref() == Some(renamed.as_str()))
            {
                Some(())
            } else {
                None
            }
        },
        UNE_SECONDE,
    )
    .await
    .expect("le display du membre suit le renommage côté B");

    // Patch d'attribut : visible côté B.
    a.patch_user(
        created.id,
        vec![PatchOp::Add {
            path: Some(path("emails")),
            value: json!([{ "value": "sync@example.org", "type": "work" }]),
        }],
    )
    .await
    .unwrap();
    let (_, _) = until(
        || async {
            let u = b.get_user(created.id).await.unwrap()?;
            if u.emails.iter().any(|e| e.value == "sync@example.org") {
                Some(())
            } else {
                None
            }
        },
        UNE_SECONDE,
    )
    .await
    .expect("B voit le patch emails");

    // Retrait de membre (patch_group) : l'index inverse de B suit.
    a.patch_group(
        g.id,
        vec![PatchOp::Remove {
            path: Some(path("members")),
        }],
    )
    .await
    .unwrap();
    let (_, _) = until(
        || async {
            let u = b.get_user(created.id).await.unwrap()?;
            if u.groups.is_empty() { Some(()) } else { None }
        },
        UNE_SECONDE,
    )
    .await
    .expect("B voit le retrait de l'appartenance");

    // Suppression : B ne voit plus l'utilisateur, le groupe est vidé.
    a.delete_user(created.id).await.unwrap();
    until(
        || async {
            match b.get_user_by_user_name(&renamed).await.unwrap() {
                Some(_) => None,
                None => Some(()),
            }
        },
        UNE_SECONDE,
    )
    .await
    .expect("B voit la suppression de l'utilisateur");
    let b_group = b.get_group(g.id).await.unwrap().unwrap();
    assert!(b_group.members.is_empty(), "le groupe est vidé côté B");

    // Bidirectionnel : B écrit, A voit.
    let back = unique("sync-b2a");
    let u2 = b.create_user(user_input(&back)).await.unwrap();
    let (seen_by_a, _) = until(
        || async { a.get_user_by_user_name(&back).await.unwrap() },
        UNE_SECONDE,
    )
    .await
    .expect("A voit l'écriture de B");
    assert_eq!(seen_by_a.id, u2.id);

    // Suppression de groupe : visible des deux côtés.
    a.delete_group(g.id).await.unwrap();
    until(
        || async {
            match b.get_group(g.id).await.unwrap() {
                Some(_) => None,
                None => Some(()),
            }
        },
        UNE_SECONDE,
    )
    .await
    .expect("B voit la suppression du groupe");

    wa.stop().await;
    wb.stop().await;
}

// ------------------------------------------------------------ 2. latence

#[tokio::test]
async fn la_propagation_est_push_latence_typique_en_millisecondes() {
    let _lock = locked().await;
    let pool = pool().await;
    let a = CachedDirectory::load(PgDirectory::new(pool.clone()))
        .await
        .unwrap();
    let b = CachedDirectory::load(PgDirectory::new(pool.clone()))
        .await
        .unwrap();
    let wb = b.watch(pool.clone()).await.unwrap();

    // Le temps mesuré démarre APRÈS le retour de l'écriture (commit
    // effectué) et s'arrête à la première lecture qui voit l'entrée :
    // c'est la latence de propagation pure (NOTIFY + apply ciblé).
    let mut samples: Vec<Duration> = Vec::new();
    for i in 0..5 {
        let name = unique(&format!("sync-lat{i}"));
        let created = a.create_user(user_input(&name)).await.unwrap();
        let start = Instant::now();
        let seen = until(
            || async { b.get_user_by_user_name(&name).await.unwrap() },
            UNE_SECONDE,
        )
        .await
        .expect("visible en moins d'une seconde");
        samples.push(start.elapsed());
        assert_eq!(seen.0.id, created.id);
    }

    let max = samples.iter().max().unwrap();
    let avg = samples.iter().sum::<Duration>() / samples.len() as u32;
    println!(
        "latence de propagation sur {} échantillons : moyenne {avg:?}, max {max:?}",
        samples.len()
    );
    assert!(
        *max < UNE_SECONDE,
        "contrat : chaque écriture est visible en < 1 s (max {max:?})"
    );

    wb.stop().await;
}

// --------------------------------------------- 3. rafales et convergence

#[tokio::test]
async fn rafales_decriture_et_renommages_convergent() {
    let _lock = locked().await;
    let pool = pool().await;
    let a = CachedDirectory::load(PgDirectory::new(pool.clone()))
        .await
        .unwrap();
    let b = CachedDirectory::load(PgDirectory::new(pool.clone()))
        .await
        .unwrap();
    let wb = b.watch(pool.clone()).await.unwrap();

    // Rafale sur le MÊME id : create + patch displayName + renommage,
    // commités back-to-back. B doit converger vers l'état FINAL — peu
    // importe l'ordre d'arrivée ou le coalescing des événements (l'apply
    // relit l'état courant de la ligne, pas un diff).
    let name = unique("sync-burst");
    let created = a.create_user(user_input(&name)).await.unwrap();
    a.patch_user(
        created.id,
        vec![PatchOp::Replace {
            path: Some(path("displayname")),
            value: json!("Burst Final"),
        }],
    )
    .await
    .unwrap();
    let final_name = unique("sync-burst-final");
    a.patch_user(
        created.id,
        vec![PatchOp::Replace {
            path: Some(path("username")),
            value: json!(final_name),
        }],
    )
    .await
    .unwrap();

    let (converged, _) = until(
        || async {
            let u = b.get_user_by_user_name(&final_name).await.unwrap()?;
            if u.display_name.as_deref() == Some("Burst Final") {
                Some(u)
            } else {
                None
            }
        },
        UNE_SECONDE,
    )
    .await
    .expect("B converge vers l'état final de la rafale");
    assert_eq!(converged.id, created.id);
    assert!(
        b.get_user_by_user_name(&name).await.unwrap().is_none(),
        "l'ancien userName de la rafale ne pointe plus"
    );

    // Rafale de membres : add puis remove du même utilisateur.
    let other = a
        .create_user(user_input(&unique("sync-burst-u2")))
        .await
        .unwrap();
    let g = a
        .create_group(GroupInput {
            members: vec![member(created.id)],
            ..group_input(&unique("sync-burst-g"))
        })
        .await
        .unwrap();
    a.patch_group(
        g.id,
        vec![PatchOp::Add {
            path: Some(path("members")),
            value: json!([{ "value": other.id.to_string() }]),
        }],
    )
    .await
    .unwrap();
    a.patch_group(
        g.id,
        vec![PatchOp::Remove {
            path: Some(AttrPath {
                attr: "members".into(),
                sub_attr: None,
                value_filter: Some(Box::new(ldap_scim_core::filter::ScimFilter::Eq(
                    path("value"),
                    ldap_scim_core::filter::ScimValue::Str(created.id.to_string()),
                ))),
            }),
        }],
    )
    .await
    .unwrap();
    let (_, _) = until(
        || async {
            let grp = b.get_group(g.id).await.unwrap()?;
            let ids: Vec<Uuid> = grp.members.iter().map(|m| m.value).collect();
            if ids == vec![other.id] {
                Some(())
            } else {
                None
            }
        },
        UNE_SECONDE,
    )
    .await
    .expect("B converge vers la membership finale");

    wb.stop().await;
}

// ---------------------------------------- 4. instance démarrée "en retard"

#[tokio::test]
async fn une_instance_demarree_en_retard_est_resynchronisee_au_branchement() {
    let _lock = locked().await;
    let pool = pool().await;
    let pg = PgDirectory::new(pool.clone());

    // Instance B chargée AVANT les écritures, et qui n'écoute PAS :
    // elle est périmée — comme une instance qui était down.
    let b = CachedDirectory::load(PgDirectory::new(pool.clone()))
        .await
        .unwrap();

    // Toutes les écritures passent par pg pendant que personne n'écoute
    // (les notifications partent dans le vide).
    let name = unique("sync-late");
    let created = pg.create_user(user_input(&name)).await.unwrap();
    let g = pg
        .create_group(GroupInput {
            members: vec![member(created.id)],
            ..group_input(&unique("sync-late-g"))
        })
        .await
        .unwrap();
    let renamed = unique("sync-late-renamed");
    pg.patch_user(
        created.id,
        vec![PatchOp::Replace {
            path: Some(path("username")),
            value: json!(renamed),
        }],
    )
    .await
    .unwrap();

    // Périmée : rien n'est visible, aucune lecture SQL au vol.
    assert!(b.get_user_by_user_name(&renamed).await.unwrap().is_none());
    assert!(b.get_group(g.id).await.unwrap().is_none());

    // Branchement : watch() écoute PUIS resynchronise (LISTEN d'abord,
    // snapshot ensuite : aucun trou). B voit tout, SANS nouvel événement.
    let wb = b.watch(pool.clone()).await.unwrap();
    assert_eq!(
        b.get_user_by_user_name(&renamed).await.unwrap().unwrap().id,
        created.id,
        "resynchronisée par le snapshot du watch"
    );
    let group = b.get_group(g.id).await.unwrap().unwrap();
    assert_eq!(
        group.members.iter().map(|m| m.value).collect::<Vec<_>>(),
        vec![created.id]
    );

    // Et elle vit désormais en temps réel : la prochaine écriture arrive
    // par le canal, pas par un nouveau snapshot.
    let live = unique("sync-late-live");
    let created_live = pg.create_user(user_input(&live)).await.unwrap();
    let (seen, _) = until(
        || async { b.get_user_by_user_name(&live).await.unwrap() },
        UNE_SECONDE,
    )
    .await
    .expect("écoute en temps réel après le branchement");
    assert_eq!(seen.id, created_live.id);

    wb.stop().await;
}

// ------------------------------- 5. resync périodique (filet de sécurité)

#[tokio::test]
async fn resync_periodique_rattrape_une_ecriture_sql_directe_sans_notify() {
    let _lock = locked().await;
    let pool = pool().await;
    let a = CachedDirectory::load(PgDirectory::new(pool.clone()))
        .await
        .unwrap();
    // resync toutes les 50 ms (watch_with, API de test).
    let wa = a
        .watch_with(pool.clone(), Duration::from_millis(50))
        .await
        .unwrap();

    // INSERT direct en SQL : AUCUN pg_notify n'est émis (contourne le
    // contrat à dessein, comme une écriture hors processus).
    let id = Uuid::new_v4();
    let name = unique("sync-raw");
    sqlx::query("INSERT INTO users (id, user_name) VALUES ($1, $2)")
        .bind(id)
        .bind(&name)
        .execute(&pool)
        .await
        .unwrap();

    // Seule la resynchronisation périodique peut rendre l'entrée visible.
    let (seen, _) = until(
        || async { a.get_user_by_user_name(&name).await.unwrap() },
        Duration::from_secs(5),
    )
    .await
    .expect("le resync périodique rattrape l'INSERT direct sans notify");
    assert_eq!(seen.id, id);

    wa.stop().await;
}

// ------------------------- 6. coupure de la connexion LISTEN (reconnect)

#[tokio::test]
async fn coupure_de_la_connexion_listen_est_rattrapee_par_le_resync_au_reconnect() {
    let _lock = locked().await;
    let pool = pool().await;

    // Pool dédié à A, 2 connexions max : 1 pour le listener, 1 tenue par
    // pg_sleep ci-dessous. Le reload de resync de A est ainsi bloqué
    // jusqu'à la fin du pg_sleep — APRÈS le commit de l'écriture de B :
    // le test est déterministe (le reload lit forcément l'état post-
    // écriture, et le NOTIFY de B a été perdu pendant la coupure).
    let pool_a = PgPoolOptions::new()
        .max_connections(2)
        .connect(TEST_URL)
        .await
        .unwrap();
    let a = CachedDirectory::load(PgDirectory::new(pool_a.clone()))
        .await
        .unwrap();
    let b = CachedDirectory::load(PgDirectory::new(pool.clone()))
        .await
        .unwrap();
    // Resync périodique désactivé (1 h) : seule la coupure + le resync au
    // reconnect peut rendre l'entrée visible.
    let wa = a
        .watch_with(pool_a.clone(), Duration::from_secs(3600))
        .await
        .unwrap();
    let wb = b.watch(pool.clone()).await.unwrap();

    // Sature le pool de A (son listener occupe déjà 1 connexion).
    let mut held = pool_a.acquire().await.unwrap();
    let hold = tokio::spawn(async move {
        let _ = sqlx::query("SELECT pg_sleep(4)").execute(&mut *held).await;
    });

    // Coupe les connexions LISTEN de cette base (celle de A et celle de B).
    let terminated = sqlx::query(
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity \
         WHERE datname = current_database() AND query ILIKE '%LISTEN%' \
           AND pid <> pg_backend_pid()",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert!(
        terminated.rows_affected() >= 1,
        "au moins la connexion LISTEN du watcher est terminée"
    );

    // Écriture via B PENDANT la coupure : son NOTIFY est perdu pour A.
    let name = unique("sync-kill");
    let created = b.create_user(user_input(&name)).await.unwrap();

    // A détecte la perte (try_recv => Ok(None)), resynchronise au
    // reconnect : son reload, bloqué sur le pool saturé, ne lit la base
    // qu'après le commit de B et voit donc l'entrée.
    let (seen, _) = until(
        || async { a.get_user_by_user_name(&name).await.unwrap() },
        Duration::from_secs(10),
    )
    .await
    .expect("le resync au reconnect rend visible l'écriture faite pendant la coupure");
    assert_eq!(seen.id, created.id);

    let _ = hold.await;
    wa.stop().await;
    wb.stop().await;
}

// --------- 7. apply_event ne bloque pas les lectures pendant la relecture pg

#[tokio::test]
async fn apply_event_ne_bloque_pas_les_lectures_ram_pendant_la_relecture_pg() {
    let _lock = locked().await;
    let pool = pool().await;

    // B a un pool à 2 connexions : 1 pour son listener, 1 saturée avec
    // pg_sleep => la relecture pg d'un apply est bloquée ~3 s, mais
    // (correctif) SANS tenir le write lock.
    let pool_b = PgPoolOptions::new()
        .max_connections(2)
        .connect(TEST_URL)
        .await
        .unwrap();
    let a = CachedDirectory::load(PgDirectory::new(pool.clone()))
        .await
        .unwrap();
    let b = CachedDirectory::load(PgDirectory::new(pool_b.clone()))
        .await
        .unwrap();
    let wb = b
        .watch_with(pool_b.clone(), Duration::from_secs(3600))
        .await
        .unwrap();

    // Entrée de référence, visible des deux côtés.
    let name = unique("sync-nb");
    let u = a.create_user(user_input(&name)).await.unwrap();
    until(
        || async { b.get_user_by_user_name(&name).await.unwrap() },
        UNE_SECONDE,
    )
    .await
    .expect("B voit l'écriture initiale");

    // Sature le pool de B (le listener garde sa connexion).
    let mut held = pool_b.acquire().await.unwrap();
    let hold = tokio::spawn(async move {
        let _ = sqlx::query("SELECT pg_sleep(3)").execute(&mut *held).await;
    });

    // Déclenche un événement : l'apply côté B bloque sur get_user (pool
    // saturé) — il ne doit PAS tenir le write lock pendant ce temps.
    let name2 = unique("sync-nb2");
    a.create_user(user_input(&name2)).await.unwrap();
    // Laisse le NOTIFY arriver et l'apply démarrer (bloqué sur le pool).
    tokio::time::sleep(Duration::from_millis(150)).await;

    // Lecture RAM pendant que l'apply est bloqué : doit être immédiate.
    let t0 = Instant::now();
    let got = b.get_user(u.id).await.unwrap();
    let elapsed = t0.elapsed();
    assert!(got.is_some(), "la lecture RAM aboutit");
    assert!(
        elapsed < Duration::from_millis(500),
        "lecture RAM non bloquée par la relecture pg de l'apply en cours ({elapsed:?})"
    );

    // Pool libéré : l'apply aboutit et converge.
    until(
        || async { b.get_user_by_user_name(&name2).await.unwrap() },
        Duration::from_secs(10),
    )
    .await
    .expect("l'apply converge une fois le pool libéré");

    let _ = hold.await;
    wb.stop().await;
}
