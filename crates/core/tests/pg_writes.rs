//! Tests d'intégration des écritures PostgreSQL (migration 0005) : version
//! par ligne sous entrelacement forcé, mises à jour perdues entre PUT
//! concurrents, appartenances écrites par delta, acteur ambiant de l'audit.
//!
//! Base dédiée `ldap_scim_writes` (même harnais que `pg_crud.rs`). Les
//! entrelacements sont forcés par une transaction tenue sur une autre
//! connexion ; chaque écrivain observé a son propre pool, nommé par
//! `application_name`, pour attendre qu'il soit EFFECTIVEMENT bloqué
//! (`pg_stat_activity`) sans dépendre d'un délai.

use std::sync::Arc;
use std::time::{Duration, Instant};

use ldap_scim_core::actor::{self, Actor};
use ldap_scim_core::directory::{Directory, PgDirectory};
use ldap_scim_core::error::DirectoryError;
use ldap_scim_core::filter::AttrPath;
use ldap_scim_core::model::{
    EnterpriseUser, GroupInput, ManagerRef, MemberRef, PatchOp, UserInput,
};
use serde_json::json;
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use uuid::Uuid;

const DEV_URL: &str = concat!(
    "postgresql://ldap_scim:ldap_scim@",
    env!("LDAP_SCIM_TEST_PG"),
    "/ldap_scim"
);
const TEST_URL: &str = concat!(
    "postgresql://ldap_scim:ldap_scim@",
    env!("LDAP_SCIM_TEST_PG"),
    "/ldap_scim_writes"
);

static INIT: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();

/// Installation une seule fois : base dédiée créée si absente (l'erreur
/// « already exists » est ignorée volontairement), migrations, séquences
/// POSIX alignées au-delà du seed (comme `pg_crud.rs`).
async fn setup() {
    INIT.get_or_init(|| async {
        let admin = PgPool::connect(DEV_URL).await.expect(
            "PostgreSQL doit être joignable sur LDAP_SCIM_TEST_PG (défaut localhost:55432)",
        );
        let _ = sqlx::query("CREATE DATABASE ldap_scim_writes")
            .execute(&admin)
            .await;
        admin.close().await;

        let pool = PgPool::connect(TEST_URL)
            .await
            .expect("connexion à ldap_scim_writes");
        sqlx::migrate!("../../migrations")
            .run(&pool)
            .await
            .expect("migrations sur ldap_scim_writes");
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

/// Pool dédié au test appelant (chaque `#[tokio::test]` a son runtime).
async fn pool() -> PgPool {
    setup().await;
    PgPool::connect(TEST_URL)
        .await
        .expect("connexion à ldap_scim_writes")
}

/// Annuaire sur un pool à lui, dont les connexions portent
/// `application_name = app` : [`wait_blocked`] le repère ainsi.
async fn named_dir(app: &str) -> PgDirectory {
    setup().await;
    let opts: PgConnectOptions = TEST_URL.parse().expect("URL de test");
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect_with(opts.application_name(app))
        .await
        .expect("connexion nommée à ldap_scim_writes");
    PgDirectory::new(pool)
}

/// Attend qu'une connexion `application_name = app` soit bloquée sur un
/// verrou (l'entrelacement voulu est alors en place).
async fn wait_blocked(pool: &PgPool, app: &str) {
    for _ in 0..1000 {
        let blocked: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
                            WHERE application_name = $1 AND wait_event_type = 'Lock')",
        )
        .bind(app)
        .fetch_one(pool)
        .await
        .unwrap();
        if blocked {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("{app} n'a jamais attendu de verrou");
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

fn path(attr: &str) -> Option<AttrPath> {
    Some(AttrPath {
        attr: attr.to_ascii_lowercase(),
        sub_attr: None,
        value_filter: None,
    })
}

fn replace(attr: &str, value: serde_json::Value) -> PatchOp {
    PatchOp::Replace {
        path: path(attr),
        value,
    }
}

/// `n` utilisateurs insérés en UNE requête SQL (sans attributs POSIX) :
/// les gros groupes ne dépendent pas du coût d'un `create_user`.
async fn bulk_users(pool: &PgPool, prefix: &str, n: i32) -> Vec<Uuid> {
    sqlx::query_scalar(
        "INSERT INTO users (id, user_name) \
         SELECT gen_random_uuid(), $1 || '-' || i FROM generate_series(1, $2) i \
         RETURNING id",
    )
    .bind(prefix)
    .bind(n)
    .fetch_all(pool)
    .await
    .unwrap()
}

/// `(user_id, xmin)` des appartenances d'un groupe : une ligne réécrite
/// (supprimée puis réinsérée) change de `xmin`, une ligne conservée non.
async fn membership_xmins(pool: &PgPool, group_id: Uuid) -> Vec<(Uuid, String)> {
    sqlx::query_as(
        "SELECT user_id, xmin::text FROM memberships WHERE group_id = $1 ORDER BY user_id",
    )
    .bind(group_id)
    .fetch_all(pool)
    .await
    .unwrap()
}

async fn sorted_member_ids(dir: &PgDirectory, group_id: Uuid) -> Vec<Uuid> {
    let mut ids: Vec<Uuid> = dir
        .get_group(group_id)
        .await
        .unwrap()
        .unwrap()
        .members
        .iter()
        .map(|m| m.value)
        .collect();
    ids.sort();
    ids
}

// ------------------------------------------------------------- version

#[tokio::test]
async fn chaque_ecriture_incremente_la_version_serialisee_en_etag_faible() {
    let pool = pool().await;
    let dir = PgDirectory::new(pool);
    let u = dir.create_user(user_input(&unique("ver-u"))).await.unwrap();
    assert_eq!(u.meta.version, 1, "création : version 1");
    let u = dir
        .patch_user(u.id, vec![replace("displayName", json!("A"))])
        .await
        .unwrap();
    assert_eq!(u.meta.version, 2);
    let u = dir
        .replace_user(u.id, user_input(&u.user_name))
        .await
        .unwrap();
    assert_eq!(u.meta.version, 3);

    // RFC 7644 §3.14 : `meta.version` est un ETag faible, relu à l'identique.
    let body = serde_json::to_value(&u).unwrap();
    assert_eq!(body["meta"]["version"], json!("W/\"3\""));
    assert_eq!(u.meta.etag(), "W/\"3\"");
    let back: ldap_scim_core::model::User = serde_json::from_value(body).unwrap();
    assert_eq!(back.meta.version, 3);

    let g = dir
        .create_group(group_input(&unique("ver-g")))
        .await
        .unwrap();
    assert_eq!(g.meta.version, 1);
    // Ajouter un membre change l'appartenance : la version du groupe croît.
    let g = dir
        .patch_group(
            g.id,
            vec![PatchOp::Add {
                path: path("members"),
                value: json!([{ "value": u.id }]),
            }],
        )
        .await
        .unwrap();
    assert_eq!(g.meta.version, 2);
    let g = dir
        .replace_group(g.id, group_input(&g.display_name))
        .await
        .unwrap();
    assert_eq!(g.meta.version, 3);
    assert!(g.members.is_empty());
}

/// Critère « Terminé quand » : entrelacement forcé de deux transactions
/// sur la même ligne, toutes deux du code de production. T_a commence EN
/// PREMIER mais commite EN DERNIER ; sa version est la plus grande, alors
/// que son `updated_at` (= `now()`, début de transaction) est le plus
/// ancien : c'est le cas où une garde sur `last_modified` se trompe.
#[tokio::test]
async fn la_version_du_dernier_commit_est_la_plus_grande_meme_commence_en_premier() {
    let pool = pool().await;
    let dir = PgDirectory::new(pool.clone());
    let u = dir.create_user(user_input(&unique("inv-u"))).await.unwrap();
    let g = dir
        .create_group(GroupInput {
            members: vec![member(u.id)],
            ..group_input(&unique("inv-g"))
        })
        .await
        .unwrap();
    assert_eq!(g.meta.version, 1);

    // L : verrou partagé de clé sur `u`, comme un contrôle de clé
    // étrangère en cours ailleurs.
    let mut l = pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM users WHERE id = $1 FOR KEY SHARE")
        .bind(u.id)
        .execute(&mut *l)
        .await
        .unwrap();

    // T_a : suppression de `u`. Sa transaction commence maintenant, puis
    // attend L sur la ligne de `u`, avant d'avoir touché le groupe.
    let app_a = unique("inv-a");
    let dir_a = named_dir(&app_a).await;
    let user_id = u.id;
    let ta = tokio::spawn(async move { dir_a.delete_user(user_id).await });
    wait_blocked(&pool, &app_a).await;

    // T_b : renommage du groupe, commencé APRÈS T_a et commité AVANT lui.
    let renamed = dir
        .patch_group(g.id, vec![replace("displayName", json!(unique("inv-g2")))])
        .await
        .unwrap();
    assert_eq!(renamed.meta.version, 2);

    // L relâche : T_a reprend, retire `u` du groupe (version + 1) et
    // commite en dernier.
    l.commit().await.unwrap();
    ta.await.unwrap().unwrap();

    let last = dir.get_group(g.id).await.unwrap().unwrap();
    assert_eq!(
        last.meta.version, 3,
        "le dernier commit a la plus grande version"
    );
    assert!(last.members.is_empty(), "la suppression a retiré le membre");
    assert_eq!(last.display_name, renamed.display_name);
    assert!(
        last.meta.last_modified < renamed.meta.last_modified,
        "updated_at = now() date le DÉBUT de T_a : il recule ({} < {})",
        last.meta.last_modified,
        renamed.meta.last_modified
    );
}

/// Vingt PATCH concurrents sur la même ligne : aucun incrément perdu, la
/// version finale compte exactement les écritures.
#[tokio::test]
async fn ecritures_concurrentes_aucun_increment_perdu() {
    let pool = pool().await;
    let dir = Arc::new(PgDirectory::new(pool.clone()));
    let uid = dir
        .create_user(user_input(&unique("conc")))
        .await
        .unwrap()
        .id;
    let tasks: Vec<_> = (0..20)
        .map(|i| {
            let dir = Arc::clone(&dir);
            tokio::spawn(async move {
                dir.patch_user(uid, vec![replace("displayName", json!(format!("n{i}")))])
                    .await
            })
        })
        .collect();
    for t in tasks {
        t.await.unwrap().unwrap();
    }
    let last = dir.get_user(uid).await.unwrap().unwrap();
    assert_eq!(last.meta.version, 21);
}

/// Deux PUT concurrents : le premier pose un mot de passe et désactive le
/// compte, le second omet les deux (sémantique PUT : conservés). L'ancien
/// code lisait hash et `active` SANS verrou avant d'écrire : le second PUT
/// réécrivait les valeurs d'avant le premier (mise à jour perdue).
#[tokio::test]
async fn put_concurrents_ne_perdent_ni_le_mot_de_passe_ni_active() {
    let pool = pool().await;
    let dir = PgDirectory::new(pool.clone());
    let name = unique("put");
    let uid = dir
        .create_user(UserInput {
            password: Some("p0-initial".into()),
            ..user_input(&name)
        })
        .await
        .unwrap()
        .id;
    let hash_of = |pool: PgPool| async move {
        sqlx::query_scalar::<_, Option<String>>("SELECT password_hash FROM users WHERE id = $1")
            .bind(uid)
            .fetch_one(&pool)
            .await
            .unwrap()
    };
    let h0 = hash_of(pool.clone()).await.expect("hash initial");

    // L tient la ligne : les deux PUT s'empilent derrière lui.
    let mut l = pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM users WHERE id = $1 FOR UPDATE")
        .bind(uid)
        .execute(&mut *l)
        .await
        .unwrap();

    let app_a = unique("put-a");
    let dir_a = named_dir(&app_a).await;
    let name_a = name.clone();
    let put_a = tokio::spawn(async move {
        dir_a
            .replace_user(
                uid,
                UserInput {
                    password: Some("p1-nouveau".into()),
                    active: Some(false),
                    display_name: Some("A".into()),
                    ..user_input(&name_a)
                },
            )
            .await
    });
    wait_blocked(&pool, &app_a).await;

    let app_b = unique("put-b");
    let dir_b = named_dir(&app_b).await;
    let name_b = name.clone();
    let put_b = tokio::spawn(async move {
        dir_b
            .replace_user(
                uid,
                UserInput {
                    display_name: Some("B".into()),
                    ..user_input(&name_b)
                },
            )
            .await
    });
    wait_blocked(&pool, &app_b).await;

    l.commit().await.unwrap();
    put_a.await.unwrap().unwrap();
    put_b.await.unwrap().unwrap();

    let last = dir.get_user(uid).await.unwrap().unwrap();
    assert_eq!(
        last.display_name.as_deref(),
        Some("B"),
        "B commite en dernier"
    );
    assert!(!last.active, "active posé par A, conservé par B");
    let h = hash_of(pool.clone()).await.expect("hash conservé");
    assert_ne!(h, h0, "le mot de passe posé par A survit au PUT de B");
    assert_eq!(last.meta.version, 3);
}

// ------------------------------------------------------- appartenances

#[tokio::test]
async fn replace_group_ecrit_le_delta_sans_toucher_les_membres_conserves() {
    let pool = pool().await;
    let dir = PgDirectory::new(pool.clone());
    let ids = bulk_users(&pool, &unique("delta"), 4).await;
    let g = dir
        .create_group(GroupInput {
            members: ids[..3].iter().map(|id| member(*id)).collect(),
            ..group_input(&unique("delta-g"))
        })
        .await
        .unwrap();
    let before = membership_xmins(&pool, g.id).await;
    assert_eq!(before.len(), 3);

    // {0,1,2} → {1,2,3} : un retrait, un ajout, deux membres conservés.
    let g = dir
        .replace_group(
            g.id,
            GroupInput {
                members: ids[1..].iter().map(|id| member(*id)).collect(),
                ..group_input(&g.display_name)
            },
        )
        .await
        .unwrap();
    assert_eq!(g.meta.version, 2);
    let mut expected = ids[1..].to_vec();
    expected.sort();
    assert_eq!(sorted_member_ids(&dir, g.id).await, expected);

    let after = membership_xmins(&pool, g.id).await;
    for kept in &ids[1..3] {
        let xmin_before = before.iter().find(|(u, _)| u == kept).unwrap();
        let xmin_after = after.iter().find(|(u, _)| u == kept).unwrap();
        assert_eq!(
            xmin_before, xmin_after,
            "membre conservé : ligne non réécrite"
        );
    }

    // PATCH : même écriture par delta.
    let before = membership_xmins(&pool, g.id).await;
    dir.patch_group(
        g.id,
        vec![PatchOp::Add {
            path: path("members"),
            value: json!([{ "value": ids[0] }]),
        }],
    )
    .await
    .unwrap();
    let after = membership_xmins(&pool, g.id).await;
    assert_eq!(after.len(), 4);
    for row in &before {
        assert!(after.contains(row), "PATCH add : membres existants intacts");
    }
}

#[tokio::test]
async fn un_membre_inconnu_invalide_l_ecriture_entiere() {
    let pool = pool().await;
    let dir = PgDirectory::new(pool.clone());
    let ids = bulk_users(&pool, &unique("fk"), 2).await;
    let ghost = Uuid::new_v4();

    let display = unique("fk-g");
    let err = dir
        .create_group(GroupInput {
            members: vec![member(ids[0]), member(ghost)],
            ..group_input(&display)
        })
        .await
        .unwrap_err();
    assert!(matches!(err, DirectoryError::Invalid(_)), "{err:?}");
    let exists: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM groups WHERE display_name = $1)")
            .bind(&display)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(!exists, "création annulée entière");

    let g = dir
        .create_group(GroupInput {
            members: vec![member(ids[0])],
            ..group_input(&display)
        })
        .await
        .unwrap();
    let err = dir
        .replace_group(
            g.id,
            GroupInput {
                members: vec![member(ids[1]), member(ghost)],
                ..group_input(&display)
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(err, DirectoryError::Invalid(_)), "{err:?}");
    let err = dir
        .patch_group(
            g.id,
            vec![PatchOp::Add {
                path: path("members"),
                value: json!([{ "value": ghost }]),
            }],
        )
        .await
        .unwrap_err();
    assert!(matches!(err, DirectoryError::Invalid(_)), "{err:?}");
    let unchanged = dir.get_group(g.id).await.unwrap().unwrap();
    assert_eq!(unchanged.meta.version, 1, "aucune écriture commitée");
    assert_eq!(sorted_member_ids(&dir, g.id).await, vec![ids[0]]);
}

/// Supprimer un utilisateur change l'appartenance de ses groupes et le
/// manager des personnes qu'il encadre : leurs versions croissent.
#[tokio::test]
async fn supprimer_un_utilisateur_incremente_ses_groupes_et_ses_subordonnes() {
    let pool = pool().await;
    let dir = PgDirectory::new(pool.clone());
    let boss = dir.create_user(user_input(&unique("boss"))).await.unwrap();
    let report = dir
        .create_user(UserInput {
            enterprise: Some(EnterpriseUser {
                manager: Some(ManagerRef {
                    value: boss.id,
                    display: None,
                }),
                ..Default::default()
            }),
            ..user_input(&unique("report"))
        })
        .await
        .unwrap();
    let with_boss = dir
        .create_group(GroupInput {
            members: vec![member(boss.id), member(report.id)],
            ..group_input(&unique("del-g1"))
        })
        .await
        .unwrap();
    let without_boss = dir
        .create_group(GroupInput {
            members: vec![member(report.id)],
            ..group_input(&unique("del-g2"))
        })
        .await
        .unwrap();

    dir.delete_user(boss.id).await.unwrap();

    let g1 = dir.get_group(with_boss.id).await.unwrap().unwrap();
    assert_eq!(g1.meta.version, 2, "appartenance changée : version + 1");
    assert_eq!(g1.members.len(), 1);
    let g2 = dir.get_group(without_boss.id).await.unwrap().unwrap();
    assert_eq!(g2.meta.version, 1, "groupe non concerné : inchangé");
    let r = dir.get_user(report.id).await.unwrap().unwrap();
    assert_eq!(r.meta.version, 2, "manager retiré : version + 1");
    assert!(r.enterprise.is_none(), "manager effacé");
}

/// Critère « Terminé quand » : PATCH qui ajoute un membre à un groupe de
/// 10 000 membres, et remplacement complet du même groupe, mesurés. Le
/// chiffre (médiane de 5, appel complet relecture comprise) est affiché :
/// `cargo test --release --test pg_writes gros_groupe -- --nocapture`.
///
/// Le seuil de 100 ms vaut pour un build optimisé. En debug, à côté des
/// autres tests, la médiane le frôle : le seuil de 500 ms n'y sert qu'à
/// attraper le retour à une écriture ligne par ligne.
#[tokio::test]
async fn gros_groupe_patch_d_un_membre_sous_100_ms_et_remplacement_mesure() {
    let pool = pool().await;
    let dir = PgDirectory::new(pool.clone());
    let prefix = unique("big");
    let initial = bulk_users(&pool, &prefix, 10_000).await;
    let extra = bulk_users(&pool, &format!("{prefix}-x"), 5).await;
    let replacement = bulk_users(&pool, &format!("{prefix}-r"), 10_000).await;

    let started = Instant::now();
    let g = dir
        .create_group(GroupInput {
            members: initial.iter().map(|id| member(*id)).collect(),
            ..group_input(&format!("{prefix}-all-staff"))
        })
        .await
        .unwrap();
    let create = started.elapsed();
    assert_eq!(g.members.len(), 10_000);

    let mut patch_times = Vec::new();
    for new_member in &extra {
        let started = Instant::now();
        let g = dir
            .patch_group(
                g.id,
                vec![PatchOp::Add {
                    path: path("members"),
                    value: json!([{ "value": new_member }]),
                }],
            )
            .await
            .unwrap();
        patch_times.push(started.elapsed());
        assert!(g.members.iter().any(|m| m.value == *new_member));
    }
    patch_times.sort();
    let patch_median = patch_times[patch_times.len() / 2];

    let started = Instant::now();
    let g = dir
        .replace_group(
            g.id,
            GroupInput {
                members: replacement.iter().map(|id| member(*id)).collect(),
                ..group_input(&g.display_name)
            },
        )
        .await
        .unwrap();
    let replace_all = started.elapsed();
    assert_eq!(g.members.len(), 10_000);
    assert!(g.members.iter().all(|m| !initial.contains(&m.value)));
    assert_eq!(g.meta.version, 1 + 5 + 1);

    println!(
        "groupe de 10 000 membres : création {create:?}, PATCH +1 membre médiane \
         {patch_median:?} (min {:?}, max {:?}), remplacement complet {replace_all:?}",
        patch_times[0],
        patch_times[patch_times.len() - 1]
    );
    let limit = Duration::from_millis(if cfg!(debug_assertions) { 500 } else { 100 });
    assert!(
        patch_median < limit,
        "PATCH +1 membre sur 10 000 : {patch_median:?}"
    );
}

// ------------------------------------------------------- acteur ambiant

/// Critère « Terminé quand » : l'acteur ambiant arrive dans
/// `audit_log.actor` (et sa source dans `audit_log.source`) ; hors de tout
/// `scope`, l'acteur par défaut reste `scim` / `scim-client`.
#[tokio::test]
async fn l_acteur_ambiant_arrive_dans_l_audit() {
    let pool = pool().await;
    let dir = PgDirectory::new(pool.clone());
    let audit_of = |id: Uuid| {
        let pool = pool.clone();
        async move {
            sqlx::query_as::<_, (String, String, String)>(
                "SELECT source, actor, action FROM audit_log \
                 WHERE resource_id = $1 ORDER BY id",
            )
            .bind(id)
            .fetch_all(&pool)
            .await
            .unwrap()
        }
    };

    let u = actor::scope(
        Actor::scim("okta-prod"),
        dir.create_user(user_input(&unique("actor"))),
    )
    .await
    .unwrap();
    actor::scope(
        Actor::ldap("cn=admin,dc=example,dc=org"),
        dir.patch_user(u.id, vec![replace("displayName", json!("X"))]),
    )
    .await
    .unwrap();
    // Hors scope : l'acteur par défaut, rien ne fuit du scope précédent.
    assert_eq!(actor::current(), Actor::default());
    dir.delete_user(u.id).await.unwrap();

    assert_eq!(
        audit_of(u.id).await,
        vec![
            ("scim".into(), "okta-prod".into(), "create".into()),
            (
                "ldap".into(),
                "cn=admin,dc=example,dc=org".into(),
                "patch".into()
            ),
            ("scim".into(), "scim-client".into(), "delete".into()),
        ]
    );
}
