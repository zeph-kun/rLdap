//! Tests d'intégration du décorateur [`CachedDirectory`] : index RAM en
//! write-through devant l'adapter PostgreSQL.
//!
//! Base dédiée `ldap_scim_cache` (jamais la base de dev). Deux familles
//! d'exigences :
//!
//! 1. **Équivalence cache ↔ pg** : les lectures non filtrées servies depuis
//!    la RAM sont identiques, champ à champ, à celles d'un `PgDirectory`
//!    direct (ordre, totaux, cas limites de pagination). Les noms mélangant
//!    les cas (ex. `Zulu` vs `alpha`) verrouillent l'accord avec la
//!    collation `en_US.utf8` de la base, qui compare sans la casse.
//! 2. **Cohérence write-through** : chaque écriture déléguée à PostgreSQL
//!    met à jour les index RAM depuis la valeur renvoyée — sans relecture
//!    SQL des lectures. `reload()` est le seul chemin de rafraîchissement.
//!
//! Les tests de ce fichier s'exécutent sous un verrou global : ils
//! comparent des listes COMPLÈTES cache ↔ pg, et une écriture concurrente
//! d'un autre test de ce fichier créerait un faux échec.

use ldap_scim_core::cache::{CacheObserver, CacheView, CachedDirectory, Dirty};
use ldap_scim_core::directory::{Directory, Page, PageReq, PgDirectory};
use ldap_scim_core::error::DirectoryError;
use ldap_scim_core::filter::{AttrPath, ScimFilter, ScimValue};
use ldap_scim_core::model::{
    Email, Group, GroupRef, MemberRef, PatchOp, PosixAccount, User, UserInput,
};
use ldap_scim_core::model::{GroupInput, Name};
use serde_json::json;
use sqlx::PgPool;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use uuid::Uuid;

const DEV_URL: &str = concat!(
    "postgresql://ldap_scim:ldap_scim@",
    env!("LDAP_SCIM_TEST_PG"),
    "/ldap_scim"
);
const TEST_URL: &str = concat!(
    "postgresql://ldap_scim:ldap_scim@",
    env!("LDAP_SCIM_TEST_PG"),
    "/ldap_scim_cache"
);

static INIT: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Verrou global du fichier (voir l'en-tête du module).
async fn locked() -> tokio::sync::MutexGuard<'static, ()> {
    SERIAL.lock().await
}

/// Installation une seule fois : base dédiée + migrations + séquences POSIX
/// repositionnées (le seed insère des numéros fixes sans les consommer).
async fn setup() {
    INIT.get_or_init(|| async {
        let admin = PgPool::connect(DEV_URL).await.expect(
            "PostgreSQL doit être joignable sur LDAP_SCIM_TEST_PG (défaut localhost:55432)",
        );
        let _ = sqlx::query("CREATE DATABASE ldap_scim_cache")
            .execute(&admin)
            .await;
        admin.close().await;

        let pool = PgPool::connect(TEST_URL)
            .await
            .expect("connexion à ldap_scim_cache");
        sqlx::migrate!("../../migrations")
            .run(&pool)
            .await
            .expect("migrations sur ldap_scim_cache");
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
        .expect("connexion à ldap_scim_cache")
}

/// Cache chargé depuis la base (eager load) + pool nu pour les lectures
/// `sqlx` directes et le `PgDirectory` de comparaison.
async fn cache() -> (PgPool, CachedDirectory) {
    let pool = pool().await;
    let cache = CachedDirectory::load(PgDirectory::new(pool.clone()))
        .await
        .expect("eager load du cache");
    (pool, cache)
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

fn eq(attr: &str, value: &str) -> ScimFilter {
    ScimFilter::Eq(path(attr), ScimValue::Str(value.into()))
}

fn filtered_path(attr: &str, filter: ScimFilter) -> AttrPath {
    AttrPath {
        attr: attr.to_ascii_lowercase(),
        sub_attr: None,
        value_filter: Some(Box::new(filter)),
    }
}

/// Sonde des attributs POSIX tenus en RAM. Le cache ne les expose plus par
/// `Directory` (la vue LDAP les lit par `CacheView`) : un observateur
/// recopie la table POSIX de la vue à l'abonnement, au rechargement et à
/// chaque mutation.
#[derive(Default)]
struct PosixProbe {
    accounts: Mutex<HashMap<Uuid, PosixAccount>>,
    gids: Mutex<HashMap<Uuid, i64>>,
}

type PosixTables = (HashMap<Uuid, PosixAccount>, HashMap<Uuid, i64>);

impl PosixProbe {
    /// Abonne une sonde au cache ; elle est peuplée à l'abonnement.
    async fn attach(cache: &CachedDirectory) -> Arc<Self> {
        let probe = Arc::new(Self::default());
        cache.observe(probe.clone()).await.expect("cache indexable");
        probe
    }

    fn tables(view: CacheView<'_>) -> PosixTables {
        let accounts = view
            .user_ids()
            .filter_map(|id| Some((id, view.user(id)?.1?.clone())))
            .collect();
        let gids = view
            .group_ids()
            .filter_map(|id| Some((id, view.group(id)?.1?)))
            .collect();
        (accounts, gids)
    }

    fn publish(&self, (accounts, gids): PosixTables) {
        *self.accounts.lock().unwrap() = accounts;
        *self.gids.lock().unwrap() = gids;
    }

    fn account(&self, id: Uuid) -> Option<PosixAccount> {
        self.accounts.lock().unwrap().get(&id).cloned()
    }

    fn gid(&self, id: Uuid) -> Option<i64> {
        self.gids.lock().unwrap().get(&id).copied()
    }
}

impl CacheObserver for PosixProbe {
    fn key(&self) -> String {
        "posix-probe".into()
    }

    fn prepare(&self, view: CacheView<'_>) -> Box<dyn FnOnce() + Send + '_> {
        let tables = Self::tables(view);
        Box::new(move || self.publish(tables))
    }

    fn apply(&self, view: CacheView<'_>, _dirty: &Dirty) {
        self.publish(Self::tables(view));
    }
}

/// Attributs POSIX d'un utilisateur, lus en base (référence de la sonde).
async fn pg_posix(pg: &PgDirectory, id: Uuid) -> Option<PosixAccount> {
    pg.user_record(id).await.unwrap().and_then(|r| r.posix)
}

/// `gidNumber` d'un groupe, lu en base (référence de la sonde).
async fn pg_gid(pg: &PgDirectory, id: Uuid) -> Option<i64> {
    pg.group_record(id)
        .await
        .unwrap()
        .and_then(|r| r.gid_number)
}

/// `Page` ne dérive pas `PartialEq` : comparaison champ à champ.
fn assert_pages_equal<T: PartialEq + std::fmt::Debug>(a: &Page<T>, b: &Page<T>, what: &str) {
    assert_eq!(a.total_results, b.total_results, "total ({what})");
    assert_eq!(a.items, b.items, "items ({what})");
}

/// Un seul utilisateur de ce nom dans la page complète (unicité par nom).
fn the_one(users: &[User], user_name: &str) -> User {
    let found: Vec<&User> = users.iter().filter(|u| u.user_name == user_name).collect();
    assert_eq!(found.len(), 1, "exactement un « {user_name} »");
    (*found[0]).clone()
}

// ------------------------------------------------------- 1. équivalence

#[tokio::test]
async fn equivalence_champ_par_champ_avec_pg_apres_ecritures_via_le_cache() {
    let _lock = locked().await;
    let (pool, cache) = cache().await;

    // Population via le CACHE : chaque écriture traverse PgDirectory puis
    // met à jour la RAM (write-through). Noms mélangant les cas : ils
    // verrouillent l'accord avec l'ORDER BY réel de la base (ordre octet
    // des noms bruts sur cette image Alpine/musl).
    let s = Uuid::new_v4().simple().to_string();
    let zulu = cache
        .create_user(UserInput {
            name: Some(Name {
                formatted: Some("Zulu Prime".into()),
                family_name: Some("Prime".into()),
                given_name: Some("Zulu".into()),
            }),
            ..user_input(&format!("Zulu-{s}"))
        })
        .await
        .unwrap();
    let alpha = cache
        .create_user(UserInput {
            display_name: Some("Alpha".into()),
            emails: vec![Email {
                value: "alpha@example.org".into(),
                email_type: Some("work".into()),
                primary: Some(true),
            }],
            ..user_input(&format!("alpha-{s}"))
        })
        .await
        .unwrap();
    let mike = cache
        .create_user(UserInput {
            active: Some(false),
            ..user_input(&format!("Mike-{s}"))
        })
        .await
        .unwrap();
    let team = cache
        .create_group(GroupInput {
            members: vec![member(zulu.id), member(alpha.id)],
            ..group_input(&format!("Team-{s}"))
        })
        .await
        .unwrap();

    let pg = PgDirectory::new(pool.clone());

    // get_user / get_group : identiques champ à champ (y compris User.groups
    // et Group.members dérivés).
    for u in [&zulu, &alpha, &mike] {
        assert_eq!(
            cache.get_user(u.id).await.unwrap(),
            pg.get_user(u.id).await.unwrap(),
            "get_user({})",
            u.user_name
        );
    }
    assert_eq!(
        cache.get_group(team.id).await.unwrap(),
        pg.get_group(team.id).await.unwrap()
    );

    // Index lower(userName) : la recherche est insensible à la casse, comme
    // l'unicité SQL, et renvoie la même entrée que pg.
    for query in [
        format!("Zulu-{s}"),
        format!("zulu-{s}"),
        format!("ZULU-{s}"),
        format!("zUlU-{s}"),
    ] {
        assert_eq!(
            cache.get_user_by_user_name(&query).await.unwrap(),
            pg.get_user_by_user_name(&query).await.unwrap(),
            "get_user_by_user_name({query})"
        );
        assert_eq!(
            cache
                .get_user_by_user_name(&query)
                .await
                .unwrap()
                .unwrap()
                .id,
            zulu.id
        );
    }
    let unknown = unique("nobody");
    assert_eq!(
        cache.get_user_by_user_name(&unknown).await.unwrap(),
        pg.get_user_by_user_name(&unknown).await.unwrap(),
        "inconnu => None des deux côtés"
    );

    // Attributs POSIX : stockés dans l'entrée RAM, identiques à pg.
    let probe = PosixProbe::attach(&cache).await;
    for u in [&zulu, &alpha, &mike] {
        assert_eq!(
            probe.account(u.id),
            pg_posix(&pg, u.id).await,
            "posix({})",
            u.user_name
        );
    }
    assert_eq!(probe.gid(team.id), pg_gid(&pg, team.id).await);
    assert!(
        probe.gid(team.id).is_some(),
        "gidNumber attribué à la création"
    );

    // Listes non filtrées COMPLÈTES : ordre, total, contenu identiques.
    // L'image Alpine (musl) réduit la collation en_US.utf8 de la base à
    // l'ordre OCTET des noms bruts : Mike < Zulu < alpha. L'index RAM
    // doit reproduire exactement cet ordre.
    assert_pages_equal(
        &cache.list_users(PageReq::new(1, 1000)).await.unwrap(),
        &pg.list_users(PageReq::new(1, 1000)).await.unwrap(),
        "list_users",
    );
    assert_pages_equal(
        &cache.list_groups(PageReq::new(1, 1000)).await.unwrap(),
        &pg.list_groups(PageReq::new(1, 1000)).await.unwrap(),
        "list_groups",
    );
    let all = pg.list_users(PageReq::new(1, 1000)).await.unwrap();
    let names: Vec<&str> = all.items.iter().map(|u| u.user_name.as_str()).collect();
    let pos = |n: &str| names.iter().position(|x| *x == n).unwrap();
    assert!(
        pos(&format!("Mike-{s}")) < pos(&format!("Zulu-{s}"))
            && pos(&format!("Zulu-{s}")) < pos(&format!("alpha-{s}")),
        "ordre octet : Mike < Zulu < alpha, trouvé : {names:?}"
    );
}

// --------------------------------------------------------- 2. pagination

#[tokio::test]
async fn pagination_meme_semantique_que_pg_les_cas_limites_inclus() {
    let _lock = locked().await;
    let (pool, cache) = cache().await;

    for i in 0..4 {
        cache
            .create_user(user_input(&unique(&format!("page-u{i}"))))
            .await
            .unwrap();
    }
    for i in 0..3 {
        cache
            .create_group(group_input(&unique(&format!("page-g{i}"))))
            .await
            .unwrap();
    }
    let pg = PgDirectory::new(pool.clone());

    let total = cache
        .list_users(PageReq::new(1, 0))
        .await
        .unwrap()
        .total_results;
    for req in [
        PageReq::new(1, 2),
        PageReq::new(0, 2),             // start_index < 1 => page 1
        PageReq::new(-5, 3),            // idem, négatif
        PageReq::new(1, 0),             // count = 0 => aucun item, total exact
        PageReq::new(0, 0),             // les deux cas limites combinés
        PageReq::new(2, 1),             // la page 2 n répète pas la page 1
        PageReq::new(total + 1000, 10), // au-delà de la fin => vide + total
        PageReq::new(1, 1000),
    ] {
        assert_pages_equal(
            &cache.list_users(req).await.unwrap(),
            &pg.list_users(req).await.unwrap(),
            &format!("list_users {req:?}"),
        );
        assert_pages_equal(
            &cache.list_groups(req).await.unwrap(),
            &pg.list_groups(req).await.unwrap(),
            &format!("list_groups {req:?}"),
        );
    }

    // start_index = 0 est la page 1 : mêmes items que start_index = 1.
    let zero = cache.list_users(PageReq::new(0, 2)).await.unwrap();
    let one = cache.list_users(PageReq::new(1, 2)).await.unwrap();
    assert_eq!(zero.items, one.items);
    assert_eq!(zero.total_results, one.total_results);

    // count = 0 : aucun item mais le total exact.
    let empty = cache.list_users(PageReq::new(1, 0)).await.unwrap();
    assert!(empty.items.is_empty());
    assert_eq!(empty.total_results, total);

    // Page 2 avance d'un item, ordre stable entre pages.
    let p1 = cache.list_users(PageReq::new(1, 1)).await.unwrap();
    let p2 = cache.list_users(PageReq::new(2, 1)).await.unwrap();
    assert_eq!(p1.items.len(), 1);
    assert_eq!(p2.items.len(), 1);
    assert_ne!(p1.items[0].id, p2.items[0].id);
    assert!(p1.items[0].user_name.to_lowercase() < p2.items[0].user_name.to_lowercase());
}

// ------------------------------------------------- 3. cohérence write-through

#[tokio::test]
async fn write_through_create_est_visible_dans_la_ram() {
    let _lock = locked().await;
    let (_pool, cache) = cache().await;

    let name = unique("wt-create");
    let created = cache
        .create_user(UserInput {
            emails: vec![Email {
                value: "wt@example.org".into(),
                email_type: Some("work".into()),
                primary: None,
            }],
            ..user_input(&name)
        })
        .await
        .unwrap();

    // Visible en RAM immédiatement (get_user sert depuis l'index).
    let got = cache.get_user(created.id).await.unwrap().unwrap();
    assert_eq!(got.user_name, name);
    assert_eq!(got.emails.len(), 1);
    assert_eq!(got.emails[0].value, "wt@example.org");

    // POSIX attribué à la création : servi depuis l'entrée RAM.
    let probe = PosixProbe::attach(&cache).await;
    let posix = probe.account(created.id).unwrap();
    assert_eq!(
        posix.home_directory.as_deref(),
        Some(format!("/home/{name}").as_str())
    );
    assert_eq!(posix.uid_number, posix.gid_number);

    // Le groupe créé via le cache apparaît dans les deux sens : le
    // MemberRef côté groupe, le GroupRef (dérivé) côté utilisateur.
    let gname = unique("wt-team");
    let g = cache
        .create_group(GroupInput {
            members: vec![member(created.id)],
            ..group_input(&gname)
        })
        .await
        .unwrap();

    let got = cache.get_user(created.id).await.unwrap().unwrap();
    assert_eq!(
        got.groups,
        vec![GroupRef {
            value: g.id,
            display: Some(gname.clone()),
            ref_: None,
        }],
        "User.groups dérivé de l'index inverse d'appartenance"
    );
    let got_g = cache.get_group(g.id).await.unwrap().unwrap();
    assert_eq!(got_g.members.len(), 1);
    assert_eq!(got_g.members[0].value, created.id);
    assert_eq!(got_g.members[0].display.as_deref(), Some(name.as_str()));
}

#[tokio::test]
async fn write_through_rename_deplace_l_index_user_name_et_restaure_les_groupes() {
    let _lock = locked().await;
    let (pool, cache) = cache().await;
    let pg = PgDirectory::new(pool.clone());

    // Un membre « aaa » avant « zzz » : le renommage vers « zzzz » doit
    // le déplacer APRÈS « zzz » dans Group.members (ordre = user_name
    // brut, comme ORDER BY u.user_name côté pg ; « wt-zzz- » < « wt-zzzz- »).
    let aaa = cache
        .create_user(user_input(&unique("wt-aaa")))
        .await
        .unwrap();
    let zzz = cache
        .create_user(user_input(&unique("wt-zzz")))
        .await
        .unwrap();
    let g = cache
        .create_group(GroupInput {
            members: vec![member(aaa.id), member(zzz.id)],
            ..group_input(&unique("wt-rename-team"))
        })
        .await
        .unwrap();

    let old = aaa.user_name.clone();
    let new = unique("wt-zzzz");
    let patched = cache
        .patch_user(
            aaa.id,
            vec![PatchOp::Replace {
                path: Some(path("username")),
                value: json!(new),
            }],
        )
        .await
        .unwrap();
    assert_eq!(patched.user_name, new);

    // L'ancien nom ne pointe plus, le nouveau pointe : index à jour.
    assert!(cache.get_user_by_user_name(&old).await.unwrap().is_none());
    let got = cache.get_user_by_user_name(&new).await.unwrap().unwrap();
    assert_eq!(got.id, aaa.id);

    // L'entrée des groupes contenant l'utilisateur reste correcte :
    // display renommé + nouvel ordre (le renommé APRÈS zzz), comme pg.
    let got_g = cache.get_group(g.id).await.unwrap().unwrap();
    let ids: Vec<Uuid> = got_g.members.iter().map(|m| m.value).collect();
    assert_eq!(ids, vec![zzz.id, aaa.id], "le renommé passe après zzz");
    assert_eq!(got_g.members[1].display.as_deref(), Some(new.as_str()));
    assert_eq!(
        got_g,
        pg.get_group(g.id).await.unwrap().unwrap(),
        "Group.members du cache = pg après renommage"
    );

    // L'appartenance elle-même est inchangée, et la vue utilisateur est
    // identique à pg.
    assert_eq!(got.groups.len(), 1);
    assert_eq!(got, pg.get_user(aaa.id).await.unwrap().unwrap());
    assert_eq!(
        cache.get_user(zzz.id).await.unwrap(),
        pg.get_user(zzz.id).await.unwrap()
    );
}

#[tokio::test]
async fn write_through_patch_emails_et_active_sont_visibles() {
    let _lock = locked().await;
    let (pool, cache) = cache().await;
    let pg = PgDirectory::new(pool.clone());

    let created = cache
        .create_user(UserInput {
            emails: vec![Email {
                value: "work@example.org".into(),
                email_type: Some("work".into()),
                primary: None,
            }],
            ..user_input(&unique("wt-mail"))
        })
        .await
        .unwrap();

    cache
        .patch_user(
            created.id,
            vec![PatchOp::Add {
                path: Some(path("emails")),
                value: json!([{ "value": "home@example.org", "type": "home" }]),
            }],
        )
        .await
        .unwrap();
    let got = cache.get_user(created.id).await.unwrap().unwrap();
    let values: Vec<&str> = got.emails.iter().map(|e| e.value.as_str()).collect();
    assert_eq!(values, ["work@example.org", "home@example.org"]);
    assert_eq!(got, pg.get_user(created.id).await.unwrap().unwrap());

    cache
        .patch_user(
            created.id,
            vec![PatchOp::Replace {
                path: None,
                value: json!({ "active": false }),
            }],
        )
        .await
        .unwrap();
    let got = cache.get_user(created.id).await.unwrap().unwrap();
    assert!(!got.active, "patch active visible en RAM");
    assert_eq!(got, pg.get_user(created.id).await.unwrap().unwrap());
}

#[tokio::test]
async fn write_through_delete_user_le_retire_de_tout_en_ram() {
    let _lock = locked().await;
    let (pool, cache) = cache().await;
    let pg = PgDirectory::new(pool.clone());

    let u1 = cache
        .create_user(user_input(&unique("wt-del1")))
        .await
        .unwrap();
    let u2 = cache
        .create_user(user_input(&unique("wt-del2")))
        .await
        .unwrap();
    let g1name = unique("wt-del-team1");
    let g2name = unique("wt-del-team2");
    let g1 = cache
        .create_group(GroupInput {
            members: vec![member(u1.id), member(u2.id)],
            ..group_input(&g1name)
        })
        .await
        .unwrap();
    let g2 = cache
        .create_group(GroupInput {
            members: vec![member(u1.id)],
            ..group_input(&g2name)
        })
        .await
        .unwrap();
    let probe = PosixProbe::attach(&cache).await;
    assert!(probe.account(u1.id).is_some());

    cache.delete_user(u1.id).await.unwrap();

    // Disparu par id, par nom, et côté POSIX.
    assert!(cache.get_user(u1.id).await.unwrap().is_none());
    assert!(
        cache
            .get_user_by_user_name(&u1.user_name)
            .await
            .unwrap()
            .is_none()
    );
    assert!(probe.account(u1.id).is_none());
    assert!(probe.account(u2.id).is_some(), "u2 garde ses attributs");

    // Disparu des members de TOUS les groupes RAM ; u2 reste en place.
    let got_g1 = cache.get_group(g1.id).await.unwrap().unwrap();
    assert_eq!(
        got_g1.members.iter().map(|m| m.value).collect::<Vec<_>>(),
        vec![u2.id]
    );
    let got_g2 = cache.get_group(g2.id).await.unwrap().unwrap();
    assert!(got_g2.members.is_empty());
    // Contrat (migration 0005) : la suppression d'un membre change
    // l'appartenance du groupe, PostgreSQL incrémente donc sa version et
    // son lastModified. Le cache write-through actuel ne relit pas le
    // groupe : seules les données sont comparées ici, `meta` attendra la
    // garde par version du cache.
    let mut from_pg = pg.get_group(g1.id).await.unwrap().unwrap();
    assert_eq!(from_pg.meta.version, got_g1.meta.version + 1);
    from_pg.meta = got_g1.meta.clone();
    assert_eq!(got_g1, from_pg, "équivalent à pg après suppression");

    // L'index inverse : u2 appartient toujours à g1, u1 n'appartient plus rien.
    let got_u2 = cache.get_user(u2.id).await.unwrap().unwrap();
    assert_eq!(
        got_u2.groups,
        vec![GroupRef {
            value: g1.id,
            display: Some(g1name),
            ref_: None,
        }]
    );

    // Double suppression => NotFound (déléguée à pg).
    assert!(matches!(
        cache.delete_user(u1.id).await,
        Err(DirectoryError::NotFound)
    ));
}

#[tokio::test]
async fn write_through_group_suivent_les_deltas_de_membres() {
    let _lock = locked().await;
    let (pool, cache) = cache().await;
    let pg = PgDirectory::new(pool.clone());

    let u1 = cache
        .create_user(user_input(&unique("wt-g1")))
        .await
        .unwrap();
    let u2 = cache
        .create_user(user_input(&unique("wt-g2")))
        .await
        .unwrap();
    let u3 = cache
        .create_user(user_input(&unique("wt-g3")))
        .await
        .unwrap();

    // create_group [u1, u2].
    let g = cache
        .create_group(GroupInput {
            members: vec![member(u1.id), member(u2.id)],
            ..group_input(&unique("wt-gteam"))
        })
        .await
        .unwrap();
    assert!(belongs_to_group(&cache, u1.id, g.id).await);
    assert!(belongs_to_group(&cache, u2.id, g.id).await);
    assert!(!belongs_to_group(&cache, u3.id, g.id).await);

    // patch_group : retire u1 (filtre members.value), ajoute u3.
    cache
        .patch_group(
            g.id,
            vec![PatchOp::Remove {
                path: Some(filtered_path("members", eq("value", &u1.id.to_string()))),
            }],
        )
        .await
        .unwrap();
    cache
        .patch_group(
            g.id,
            vec![PatchOp::Add {
                path: Some(path("members")),
                value: json!([{ "value": u3.id.to_string() }]),
            }],
        )
        .await
        .unwrap();
    assert!(
        !belongs_to_group(&cache, u1.id, g.id).await,
        "u1 retiré de l'index inverse"
    );
    assert!(
        belongs_to_group(&cache, u3.id, g.id).await,
        "u3 ajouté à l'index inverse"
    );
    assert_eq!(
        cache.get_group(g.id).await.unwrap().unwrap(),
        pg.get_group(g.id).await.unwrap().unwrap()
    );

    // replace_group [u1] : remplacement exact du tableau.
    cache
        .replace_group(
            g.id,
            GroupInput {
                members: vec![member(u1.id)],
                ..group_input(&unique("wt-gteam-r"))
            },
        )
        .await
        .unwrap();
    assert!(belongs_to_group(&cache, u1.id, g.id).await);
    assert!(!belongs_to_group(&cache, u2.id, g.id).await);
    assert!(!belongs_to_group(&cache, u3.id, g.id).await);

    // delete_group : l'utilisateur survivant n'appartient plus à rien.
    cache.delete_group(g.id).await.unwrap();
    assert!(cache.get_group(g.id).await.unwrap().is_none());
    let got_u1 = cache.get_user(u1.id).await.unwrap().unwrap();
    assert!(
        got_u1.groups.is_empty(),
        "user.groups vidé après delete_group"
    );
    assert!(matches!(
        cache.delete_group(g.id).await,
        Err(DirectoryError::NotFound)
    ));
}

// ------------------------------------------- 4. suppression puis re-création

#[tokio::test]
async fn delete_puis_recreation_du_meme_user_name_ne_ressuscite_rien() {
    let _lock = locked().await;
    let (pool, cache) = cache().await;
    let pg = PgDirectory::new(pool.clone());

    let name = unique("phoenix");
    let first = cache.create_user(user_input(&name)).await.unwrap();
    cache.delete_user(first.id).await.unwrap();

    // Re-création du MÊME userName : la vieille entrée ne ressuscite pas.
    let second = cache.create_user(user_input(&name)).await.unwrap();
    assert_ne!(second.id, first.id);

    let by_name = cache.get_user_by_user_name(&name).await.unwrap().unwrap();
    assert_eq!(
        by_name.id, second.id,
        "l'index lower() pointe vers la nouvelle entrée"
    );
    assert!(
        cache.get_user(first.id).await.unwrap().is_none(),
        "l'ancien id est mort"
    );

    // Un seul « name » dans la liste RAM, et identique à pg.
    assert_pages_equal(
        &cache.list_users(PageReq::new(1, 1000)).await.unwrap(),
        &pg.list_users(PageReq::new(1, 1000)).await.unwrap(),
        "list_users",
    );
    let all = cache.list_users(PageReq::new(1, 1000)).await.unwrap();
    assert_eq!(the_one(&all.items, &name).id, second.id);

    // Re-création avec une autre casse : l'unicité CI le permet et
    // l'index lower() doit être cohérent.
    cache.delete_user(second.id).await.unwrap();
    let cased = name.to_uppercase();
    let third = cache.create_user(user_input(&cased)).await.unwrap();
    let found = cache.get_user_by_user_name(&name).await.unwrap().unwrap();
    assert_eq!(found.id, third.id, "recherche insensible à la casse");
    assert!(matches!(
        cache.create_user(user_input(&name)).await,
        Err(DirectoryError::Uniqueness(_))
    ));
}

// -------------------------------------------------------------- 5. reload

#[tokio::test]
async fn reload_reflete_les_changements_faits_en_sql_derriere_le_dos_du_cache() {
    let _lock = locked().await;
    let (pool, cache) = cache().await;
    let pg = PgDirectory::new(pool.clone());

    // INSERT direct, hors du processus unique : le cache ne le voit PAS
    // (preuve que les lectures servent depuis la RAM, pas depuis SQL).
    let ghost_id = Uuid::new_v4();
    let ghost = unique("ghost");
    sqlx::query("INSERT INTO users (id, user_name) VALUES ($1, $2)")
        .bind(ghost_id)
        .bind(&ghost)
        .execute(&pool)
        .await
        .unwrap();
    assert!(cache.get_user(ghost_id).await.unwrap().is_none());
    assert!(cache.get_user_by_user_name(&ghost).await.unwrap().is_none());
    assert!(
        pg.get_user(ghost_id).await.unwrap().is_some(),
        "pg voit le fantôme"
    );

    // reload() : le fantôme entre dans les index, cohérent avec pg.
    cache.reload().await.unwrap();
    let got = cache.get_user_by_user_name(&ghost).await.unwrap().unwrap();
    assert_eq!(got.id, ghost_id);
    assert_eq!(got, pg.get_user(ghost_id).await.unwrap().unwrap());
    // L'INSERT sauvage n'a pas de numéros POSIX : None, comme pg.
    let probe = PosixProbe::attach(&cache).await;
    assert_eq!(probe.account(ghost_id), pg_posix(&pg, ghost_id).await);
    assert!(probe.account(ghost_id).is_none());

    // DELETE direct d'un utilisateur créé via le cache : périmé en RAM
    // jusqu'au reload.
    let victim = cache
        .create_user(user_input(&unique("victim")))
        .await
        .unwrap();
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(victim.id)
        .execute(&pool)
        .await
        .unwrap();
    assert!(
        cache.get_user(victim.id).await.unwrap().is_some(),
        "périmé tant que pas rechargé"
    );
    cache.reload().await.unwrap();
    assert!(cache.get_user(victim.id).await.unwrap().is_none());
    assert!(
        cache
            .get_user_by_user_name(&victim.user_name)
            .await
            .unwrap()
            .is_none()
    );

    // Les listes rechargées redeviennent équivalentes à pg.
    assert_pages_equal(
        &cache.list_users(PageReq::new(1, 1000)).await.unwrap(),
        &pg.list_users(PageReq::new(1, 1000)).await.unwrap(),
        "list_users après reload",
    );
}

// ---------------------------------------------------------- 6. multi-clone

#[tokio::test]
async fn deux_clones_partagent_le_meme_etat_interne() {
    let _lock = locked().await;
    let (_pool, cache) = cache().await;

    // Le clone partage l'état : une écriture via A est visible via B.
    let view_b = cache.clone();
    let written_by_a = cache
        .create_user(user_input(&unique("clone-a")))
        .await
        .unwrap();
    let seen_by_b = view_b.get_user(written_by_a.id).await.unwrap().unwrap();
    assert_eq!(seen_by_b, written_by_a);
    assert!(
        view_b
            .get_user_by_user_name(&written_by_a.user_name)
            .await
            .unwrap()
            .is_some()
    );

    // Et dans l'autre sens : une écriture via B est visible via A.
    let g = view_b
        .create_group(GroupInput {
            members: vec![member(written_by_a.id)],
            ..group_input(&unique("clone-b"))
        })
        .await
        .unwrap();
    let seen_by_a = cache.get_user(written_by_a.id).await.unwrap().unwrap();
    assert_eq!(seen_by_a.groups.len(), 1);
    assert_eq!(seen_by_a.groups[0].value, g.id);
    assert_eq!(
        cache.get_group(g.id).await.unwrap().unwrap(),
        view_b.get_group(g.id).await.unwrap().unwrap()
    );

    // Même total des deux côtés (même état, pas deux copies).
    let total_a = cache
        .list_users(PageReq::new(1, 0))
        .await
        .unwrap()
        .total_results;
    let total_b = view_b
        .list_users(PageReq::new(1, 0))
        .await
        .unwrap()
        .total_results;
    assert_eq!(total_a, total_b);
}

// -------------------------------------------------------- 7. concurrence

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lectures_concurrentes_pendant_les_ecritures_sans_deadlock() {
    let _lock = locked().await;
    let (_pool, cache) = cache().await;

    // Population initiale : les lecteurs y font des lectures qui DOIVENT
    // réussir pendant que l'écrivain écrit ailleurs.
    let steady: Vec<_> = steady_users(&cache).await;
    assert_eq!(steady.len(), 3, "trois utilisateurs de référence");
    let gid = cache
        .create_group(GroupInput {
            members: vec![member(steady[0].id), member(steady[1].id)],
            ..group_input(&unique("conc-team"))
        })
        .await
        .unwrap()
        .id;

    // 8 lecteurs concurrents qui martèlent les lectures RAM.
    let probe = PosixProbe::attach(&cache).await;
    let mut readers = Vec::new();
    for r in 0..8 {
        let c = cache.clone();
        let probe = probe.clone();
        let ids: Vec<Uuid> = steady.iter().map(|u| u.id).collect();
        let names: Vec<String> = steady.iter().map(|u| u.user_name.clone()).collect();
        readers.push(tokio::spawn(async move {
            for i in 0..25 {
                for id in &ids {
                    assert!(
                        c.get_user(*id).await.unwrap().is_some(),
                        "lecteur {r} itération {i}"
                    );
                }
                for n in &names {
                    assert!(c.get_user_by_user_name(n).await.unwrap().is_some());
                }
                let page = c.list_users(PageReq::new(1, 10)).await.unwrap();
                assert!(page.total_results >= 3);
                assert!(c.get_group(gid).await.unwrap().is_some());
                assert!(ids.iter().any(|id| probe.account(*id).is_some()));
            }
        }));
    }

    // 1 écrivain : crée, patche puis supprime ses propres utilisateurs.
    let writer = {
        let c = cache.clone();
        tokio::spawn(async move {
            for i in 0..5 {
                let u = c.create_user(user_input(&unique("conc-w"))).await.unwrap();
                c.patch_user(
                    u.id,
                    vec![PatchOp::Replace {
                        path: Some(path("displayname")),
                        value: json!(format!("Écrivain {i}")),
                    }],
                )
                .await
                .unwrap();
                assert!(c.get_user(u.id).await.unwrap().is_some());
                c.delete_user(u.id).await.unwrap();
                assert!(c.get_user(u.id).await.unwrap().is_none());
            }
        })
    };

    // Aucun deadlock, aucune erreur : tout le monde termine.
    writer.await.unwrap();
    for r in readers {
        r.await.unwrap();
    }
}

/// `User.groups` (dérivé) contient-il ce groupe ?
async fn belongs_to_group(cache: &CachedDirectory, id: Uuid, gid: Uuid) -> bool {
    let groups = cache.get_user(id).await.unwrap().unwrap().groups;
    groups.iter().any(|g| g.value == gid)
}

/// Population de référence pour le test de concurrence.
async fn steady_users(cache: &CachedDirectory) -> Vec<ldap_scim_core::model::User> {
    let mut out = Vec::new();
    for i in 0..3 {
        out.push(
            cache
                .create_user(user_input(&unique(&format!("conc-steady{i}"))))
                .await
                .unwrap(),
        );
    }
    out
}

// ------------------------------------------- 5. sw displayName : casse (RAM == PG)

/// Le chemin rapide RAM `displayName sw "x"` doit avoir la MÊME sémantique
/// que le SQL de référence (`lower(display_name) LIKE 'x%'`) : un préfixe
/// en minuscules trouve des noms à casse mélangée. Régression piégée :
/// l'index d'ordre est clé BRUTE (ordre octet), le préfixe lower() ne
/// doit donc jamais le parcourir directement.
#[tokio::test]
async fn sw_displayname_insensible_a_la_casse_ram_et_pg_toujours_daccord() {
    let _lock = locked().await;
    let (pool, cache) = cache().await;
    let pg = PgDirectory::new(pool.clone());

    let tag = Uuid::new_v4().simple().to_string();
    let prefix = format!("swcase{tag}");
    let sw = ScimFilter::Sw(path("displayname"), ScimValue::Str(prefix.clone()));

    // Casse mélangée sur le préfixe + un groupe hors plage.
    let g1 = cache
        .create_group(group_input(&format!("SwCase{tag}Alpha")))
        .await
        .unwrap();
    let g2 = cache
        .create_group(group_input(&format!("SWCASE{tag}Beta")))
        .await
        .unwrap();
    let _other = cache
        .create_group(group_input(&format!("Other{tag}Zulu")))
        .await
        .unwrap();

    let ids_in = |page: &Page<Group>| -> Vec<Uuid> {
        let mut v: Vec<Uuid> = page.items.iter().map(|g| g.id).collect();
        v.sort();
        v
    };
    let mut expected = vec![g1.id, g2.id];
    expected.sort();

    // Préfixe en MINUSCULES : les deux groupes, pas l'autre — et le RAM
    // d'accord avec le PG (total_results compris).
    let ram = cache
        .list_groups_filtered(&sw, PageReq::new(1, 1000))
        .await
        .unwrap();
    let sql = pg
        .list_groups_filtered(&sw, PageReq::new(1, 1000))
        .await
        .unwrap();
    assert_eq!(
        ids_in(&ram),
        expected,
        "RAM : préfixe minuscule trouve tout"
    );
    assert_eq!(
        ram.total_results, sql.total_results,
        "total RAM == total SQL"
    );

    // Préfixe en MAJUSCULES : même sémantique (lower des deux côtés).
    let sw_upper = ScimFilter::Sw(path("displayname"), ScimValue::Str(prefix.to_uppercase()));
    let ram = cache
        .list_groups_filtered(&sw_upper, PageReq::new(1, 1000))
        .await
        .unwrap();
    assert_eq!(
        ids_in(&ram),
        expected,
        "RAM : préfixe majuscule trouve tout"
    );

    // Renommage de g1 : l'ancienne clé lower disparaît de la plage.
    cache
        .replace_group(g1.id, group_input(&format!("Renamed{tag}Alpha")))
        .await
        .unwrap();
    let ram = cache
        .list_groups_filtered(&sw, PageReq::new(1, 1000))
        .await
        .unwrap();
    let sql = pg
        .list_groups_filtered(&sw, PageReq::new(1, 1000))
        .await
        .unwrap();
    assert_eq!(
        ids_in(&ram),
        vec![g2.id],
        "RAM : g1 renommé sort de la plage"
    );
    assert_eq!(
        ram.total_results, sql.total_results,
        "total RAM == total SQL après renommage"
    );

    // Suppression de g2 : plage vide.
    cache.delete_group(g2.id).await.unwrap();
    let ram = cache
        .list_groups_filtered(&sw, PageReq::new(1, 1000))
        .await
        .unwrap();
    assert!(
        ram.items.is_empty() && ram.total_results == 0,
        "RAM : plage vide après delete"
    );

    cache.delete_group(g1.id).await.unwrap();
    cache.delete_group(_other.id).await.unwrap();
}

// ------------------------------- 6. homeDirectory NULL : le chargement ne panique pas

/// Les groupes présents au CHARGEMENT (et non créés à travers le cache)
/// doivent être trouvés par `displayName sw` servi depuis la RAM.
#[tokio::test]
async fn sw_displayname_trouve_les_groupes_charges_au_demarrage() {
    let _g = locked().await;
    let (pool, before) = cache().await;
    let name = unique("Charge");
    let group = before.create_group(group_input(&name)).await.unwrap();

    let loaded = CachedDirectory::load(PgDirectory::new(pool)).await.unwrap();
    let filter = ScimFilter::Sw(path("displayname"), ScimValue::Str(name.to_lowercase()));
    let page = loaded
        .list_groups_filtered(&filter, PageReq::new(1, 10))
        .await
        .unwrap();
    assert_eq!(page.total_results, 1);
    assert_eq!(page.items[0].id, group.id);

    loaded.delete_group(group.id).await.unwrap();
}

/// Régression : une ligne avec uid/gid mais home_directory NULL (écriture
/// SQL externe) faisait paniquer `row.get::<String>` au chargement du
/// cache -> panne totale au démarrage. home_directory est Option : le
/// chargement réussit et l'attribut LDAP est omis.
#[tokio::test]
async fn load_avec_home_directory_null_ne_panique_pas() {
    let _lock = locked().await;
    let (pool, _cache) = cache().await;
    let name = unique("nohome");
    sqlx::query(
        "INSERT INTO users (id, user_name, display_name, emails, active, uid_number, gid_number, home_directory) \
         VALUES (gen_random_uuid(), $1, $2, '[]'::jsonb, true, nextval('uid_number_seq')::int, nextval('uid_number_seq')::int, NULL)",
    )
    .bind(&name)
    .bind(&name)
    .execute(&pool)
    .await
    .unwrap();

    // Le chargement complet (eager load) ne doit pas paniquer.
    let reloaded = CachedDirectory::load(PgDirectory::new(pool.clone()))
        .await
        .unwrap();
    let page = reloaded.list_users(PageReq::new(1, 1000)).await.unwrap();
    assert!(
        page.items.iter().any(|u| u.user_name == name),
        "l'utilisateur est listé"
    );
    let u = reloaded
        .get_user_by_user_name(&name)
        .await
        .unwrap()
        .expect("présent");
    let probe = PosixProbe::attach(&reloaded).await;
    let posix = probe.account(u.id).expect("uid/gid présents => posix");
    assert_eq!(
        posix.home_directory, None,
        "home_directory NULL => None, pas de panique"
    );

    sqlx::query("DELETE FROM users WHERE user_name = $1")
        .bind(&name)
        .execute(&pool)
        .await
        .unwrap();
}
