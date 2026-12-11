//! Courses du cache, rejouées sans PostgreSQL sur un adapter scripté de
//! [`CacheSource`].
//!
//! Le cache applique des lectures de la source sans verrou (garde de
//! version, pierres tombales, journal du rechargement : voir l'en-tête de
//! `cache.rs`). Ces protections ne servent que si une lecture ancienne
//! arrive APRÈS une écriture plus récente. Avec PostgreSQL, il faut des
//! verrous de lignes ou des `pg_sleep` pour l'obtenir ; ici l'adapter
//! prend sa lecture, puis la retient (`hold`) jusqu'à ce que le test la
//! relâche : l'entrelacement est exactement celui qu'on écrit, à chaque
//! exécution.
//!
//! Les tests contre PostgreSQL (`cache*.rs`) restent les tests de
//! l'adapter de production.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use chrono::{TimeZone, Utc};
use ldap_scim_core::cache::CachedDirectory;
use ldap_scim_core::directory::{Directory, Page, PageReq};
use ldap_scim_core::error::DirectoryError;
use ldap_scim_core::kdf::Kdf;
use ldap_scim_core::model::{Group, Meta, User, UserInput};
use ldap_scim_core::source::{
    CacheSource, Changes, ChangesSince, GroupRecord, ResourceKind, Snapshot, Tombstone, UserRecord,
    Watermark,
};
use tokio::sync::oneshot;
use uuid::Uuid;

// ------------------------------------------------------- adapter scripté

/// Appel de la source qu'un test peut retenir.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum At {
    Snapshot,
    ChangesSince,
    UserRecord,
    Write,
}

/// Un appel retenu : le test attend `arrived`, fait ce qu'il veut pendant
/// que l'appel est suspendu, puis `release`.
struct Hold {
    arrived: oneshot::Receiver<()>,
    release: oneshot::Sender<()>,
}

impl Hold {
    /// Rend la main quand la source a pris sa lecture (ou son écriture) et
    /// la retient.
    async fn arrived(&mut self) {
        (&mut self.arrived)
            .await
            .expect("la source a atteint le point retenu");
    }

    fn release(self) {
        let _ = self.release.send(());
    }
}

struct Trap {
    at: At,
    arrived: oneshot::Sender<()>,
    release: oneshot::Receiver<()>,
}

/// Une ligne et le pas d'horloge où elle a été écrite.
#[derive(Default)]
struct Store {
    users: HashMap<Uuid, (u64, UserRecord)>,
    groups: HashMap<Uuid, (u64, GroupRecord)>,
    tombstones: Vec<(u64, Tombstone)>,
    /// Un « commit » = un pas. Sert de filigrane et de version.
    clock: u64,
}

impl Store {
    /// Écrit (crée ou remplace) un utilisateur : sa version avance.
    fn put_user(&mut self, id: Uuid, name: &str) -> UserRecord {
        self.clock += 1;
        let version = self
            .users
            .get(&id)
            .map_or(1, |(_, known)| known.user.meta.version + 1);
        let at = Utc.with_ymd_and_hms(2026, 12, 11, 12, 0, 0).unwrap();
        let record = UserRecord {
            user: User {
                id,
                external_id: None,
                user_name: name.into(),
                name: None,
                display_name: None,
                emails: Vec::new(),
                active: true,
                groups: Vec::new(),
                enterprise: None,
                meta: Meta {
                    resource_type: "User".into(),
                    created: at,
                    last_modified: at,
                    location: None,
                    version,
                },
            },
            posix: None,
            password_hash: None,
        };
        self.users.insert(id, (self.clock, record.clone()));
        record
    }

    fn remove_user(&mut self, id: Uuid) -> bool {
        if self.users.remove(&id).is_none() {
            return false;
        }
        self.clock += 1;
        self.tombstones.push((
            self.clock,
            Tombstone {
                kind: ResourceKind::User,
                id,
                deleted_at: Utc.with_ymd_and_hms(2026, 12, 11, 12, 0, 0).unwrap(),
            },
        ));
        true
    }
}

struct Shared {
    store: Mutex<Store>,
    traps: Mutex<Vec<Trap>>,
    kdf: Kdf,
}

/// Source en mémoire dont les lectures et les écritures se retiennent à la
/// demande. Les clones partagent la même base.
#[derive(Clone)]
struct Scripted(Arc<Shared>);

impl Scripted {
    fn new() -> Self {
        Self(Arc::new(Shared {
            store: Mutex::new(Store::default()),
            traps: Mutex::new(Vec::new()),
            kdf: Kdf::default(),
        }))
    }

    fn store(&self) -> MutexGuard<'_, Store> {
        self.0.store.lock().unwrap()
    }

    /// Retient le PROCHAIN appel `at`. Pour une lecture, la donnée est lue
    /// au moment de l'appel et rendue au relâchement : c'est une lecture
    /// ancienne qui arrive tard.
    fn hold(&self, at: At) -> Hold {
        let (arrived_tx, arrived) = oneshot::channel();
        let (release, release_rx) = oneshot::channel();
        self.0.traps.lock().unwrap().push(Trap {
            at,
            arrived: arrived_tx,
            release: release_rx,
        });
        Hold { arrived, release }
    }

    async fn pass(&self, at: At) {
        let trap = {
            let mut traps = self.0.traps.lock().unwrap();
            traps
                .iter()
                .position(|t| t.at == at)
                .map(|i| traps.remove(i))
        };
        if let Some(trap) = trap {
            let _ = trap.arrived.send(());
            let _ = trap.release.await;
        }
    }

    /// Écrit directement dans la base, dans le dos du cache (une autre
    /// instance, un script SQL).
    fn seed_user(&self, name: &str) -> Uuid {
        let id = Uuid::new_v4();
        self.store().put_user(id, name);
        id
    }

    fn rename_behind_the_back(&self, id: Uuid, name: &str) {
        self.store().put_user(id, name);
    }

    fn id_of(&self, name: &str) -> Uuid {
        self.store()
            .users
            .values()
            .find(|(_, r)| r.user.user_name == name)
            .map(|(_, r)| r.user.id)
            .expect("utilisateur présent dans la source")
    }
}

fn unsupported<T>() -> Result<T, DirectoryError> {
    Err(DirectoryError::Invalid(
        "lecture directe hors sujet : le cache lit sa RAM".into(),
    ))
}

#[async_trait::async_trait]
impl Directory for Scripted {
    async fn list_users(&self, _page: PageReq) -> Result<Page<User>, DirectoryError> {
        unsupported()
    }
    async fn get_user(&self, _id: Uuid) -> Result<Option<User>, DirectoryError> {
        unsupported()
    }
    async fn list_groups(&self, _page: PageReq) -> Result<Page<Group>, DirectoryError> {
        unsupported()
    }
    async fn get_group(&self, _id: Uuid) -> Result<Option<Group>, DirectoryError> {
        unsupported()
    }

    async fn create_user(&self, input: UserInput) -> Result<User, DirectoryError> {
        self.pass(At::Write).await;
        Ok(self.store().put_user(Uuid::new_v4(), &input.user_name).user)
    }

    async fn replace_user(&self, id: Uuid, input: UserInput) -> Result<User, DirectoryError> {
        self.pass(At::Write).await;
        let mut store = self.store();
        if !store.users.contains_key(&id) {
            return Err(DirectoryError::NotFound);
        }
        Ok(store.put_user(id, &input.user_name).user)
    }

    async fn delete_user(&self, id: Uuid) -> Result<(), DirectoryError> {
        self.pass(At::Write).await;
        if self.store().remove_user(id) {
            Ok(())
        } else {
            Err(DirectoryError::NotFound)
        }
    }
}

#[async_trait::async_trait]
impl CacheSource for Scripted {
    async fn snapshot(&self) -> Result<Snapshot, DirectoryError> {
        let snapshot = {
            let store = self.store();
            Snapshot {
                users: store.users.values().map(|(_, r)| r.clone()).collect(),
                groups: store.groups.values().map(|(_, r)| r.clone()).collect(),
                watermark: Watermark(store.clock),
            }
        };
        self.pass(At::Snapshot).await;
        Ok(snapshot)
    }

    async fn changes_since(&self, since: Watermark) -> Result<ChangesSince, DirectoryError> {
        let changes = {
            let store = self.store();
            Changes {
                users: store
                    .users
                    .values()
                    .filter(|(stamp, _)| *stamp > since.0)
                    .map(|(_, r)| r.clone())
                    .collect(),
                groups: store
                    .groups
                    .values()
                    .filter(|(stamp, _)| *stamp > since.0)
                    .map(|(_, r)| r.clone())
                    .collect(),
                tombstones: store
                    .tombstones
                    .iter()
                    .filter(|(stamp, _)| *stamp > since.0)
                    .map(|(_, t)| t.clone())
                    .collect(),
                watermark: Watermark(store.clock),
            }
        };
        self.pass(At::ChangesSince).await;
        Ok(ChangesSince::Changes(changes))
    }

    async fn user_record(&self, id: Uuid) -> Result<Option<UserRecord>, DirectoryError> {
        let record = self.store().users.get(&id).map(|(_, r)| r.clone());
        self.pass(At::UserRecord).await;
        Ok(record)
    }

    async fn group_record(&self, id: Uuid) -> Result<Option<GroupRecord>, DirectoryError> {
        Ok(self.store().groups.get(&id).map(|(_, r)| r.clone()))
    }

    fn kdf(&self) -> &Kdf {
        &self.0.kdf
    }

    async fn audit_bind(
        &self,
        _actor: &str,
        _success: bool,
        _resource_id: Option<Uuid>,
    ) -> Result<(), DirectoryError> {
        Ok(())
    }

    async fn rehash(&self, _id: Uuid, _old_hash: &str, _password: &str) {}
}

// --------------------------------------------------------------- helpers

fn input(name: &str) -> UserInput {
    UserInput {
        user_name: name.into(),
        ..Default::default()
    }
}

async fn loaded(source: &Scripted) -> CachedDirectory {
    CachedDirectory::load(source.clone())
        .await
        .expect("chargement depuis la source scriptée")
}

async fn name_of(cache: &CachedDirectory, id: Uuid) -> Option<String> {
    cache.get_user(id).await.unwrap().map(|u| u.user_name)
}

/// Une tâche qui attend la fin d'un appel du cache retenu dans la source.
fn spawn<T: Send + 'static>(
    future: impl std::future::Future<Output = T> + Send + 'static,
) -> tokio::task::JoinHandle<T> {
    tokio::spawn(future)
}

// ----------------------------------------------------------------- tests

/// Pierre tombale contre lecture périmée : l'écriture d'un utilisateur
/// relit sa ligne ; si la ligne est supprimée entre la lecture et son
/// application, la lecture ancienne ne le ressuscite pas.
#[tokio::test]
async fn une_lecture_par_id_perimee_ne_ressuscite_pas_un_utilisateur_supprime() {
    let source = Scripted::new();
    let cache = loaded(&source).await;

    // La relecture qui suit la création est suspendue après sa lecture.
    let mut hold = source.hold(At::UserRecord);
    let creation = spawn({
        let cache = cache.clone();
        async move { cache.create_user(input("ephemere")).await }
    });
    hold.arrived().await;

    // Pendant ce temps, l'utilisateur est supprimé, cache compris.
    let id = source.id_of("ephemere");
    cache.delete_user(id).await.unwrap();

    hold.release();
    creation.await.unwrap().unwrap();

    assert_eq!(
        name_of(&cache, id).await,
        None,
        "la lecture faite avant la suppression ne doit pas la défaire"
    );
}

/// Le même cas par le resync : des changements lus avant une suppression
/// locale ne la défont pas.
#[tokio::test]
async fn un_resync_perime_ne_ressuscite_pas_un_utilisateur_supprime() {
    let source = Scripted::new();
    let id = source.seed_user("ancien");
    let cache = loaded(&source).await;

    // Une autre instance réécrit l'utilisateur : le prochain resync le lit.
    source.rename_behind_the_back(id, "ancien-v2");
    let mut hold = source.hold(At::ChangesSince);
    let resync = spawn({
        let cache = cache.clone();
        async move { cache.resync().await }
    });
    hold.arrived().await;

    cache.delete_user(id).await.unwrap();

    hold.release();
    resync.await.unwrap().unwrap();

    assert_eq!(name_of(&cache, id).await, None);
}

/// Garde de version : un resync qui apporte une version plus ancienne que
/// celle d'une écriture locale déjà appliquée ne la fait pas reculer.
#[tokio::test]
async fn un_resync_perime_ne_fait_pas_reculer_une_ecriture_locale() {
    let source = Scripted::new();
    let id = source.seed_user("v1");
    let cache = loaded(&source).await;

    source.rename_behind_the_back(id, "v2");
    let mut hold = source.hold(At::ChangesSince);
    let resync = spawn({
        let cache = cache.clone();
        async move { cache.resync().await }
    });
    hold.arrived().await;

    // Écriture locale, plus récente que ce que le resync a lu.
    cache.replace_user(id, input("v3")).await.unwrap();
    assert_eq!(name_of(&cache, id).await.as_deref(), Some("v3"));

    hold.release();
    resync.await.unwrap().unwrap();

    assert_eq!(
        name_of(&cache, id).await.as_deref(),
        Some("v3"),
        "la version 2, lue avant l'écriture de la version 3, est ignorée"
    );
}

/// Report du journal : une création appliquée pendant la lecture du
/// snapshot d'un rechargement figure encore dans le nouvel état, alors que
/// le snapshot ne la contient pas.
#[tokio::test]
async fn un_rechargement_garde_la_creation_faite_pendant_la_lecture_du_snapshot() {
    let source = Scripted::new();
    let alice = source.seed_user("alice");
    let cache = loaded(&source).await;

    let mut hold = source.hold(At::Snapshot);
    let reload = spawn({
        let cache = cache.clone();
        async move { cache.reload().await }
    });
    hold.arrived().await;

    let bob = cache.create_user(input("bob")).await.unwrap().id;

    hold.release();
    reload.await.unwrap().unwrap();

    assert_eq!(name_of(&cache, alice).await.as_deref(), Some("alice"));
    assert_eq!(
        name_of(&cache, bob).await.as_deref(),
        Some("bob"),
        "absent du snapshot, reporté depuis le journal"
    );
}

/// Report du journal, côté suppressions : un utilisateur supprimé pendant
/// la lecture du snapshot ne revient pas avec lui.
#[tokio::test]
async fn un_rechargement_ne_ressuscite_pas_l_utilisateur_supprime_pendant_la_lecture() {
    let source = Scripted::new();
    let alice = source.seed_user("alice");
    let bob = source.seed_user("bob");
    let cache = loaded(&source).await;

    let mut hold = source.hold(At::Snapshot);
    let reload = spawn({
        let cache = cache.clone();
        async move { cache.reload().await }
    });
    hold.arrived().await;

    cache.delete_user(bob).await.unwrap();

    hold.release();
    reload.await.unwrap().unwrap();

    assert_eq!(name_of(&cache, alice).await.as_deref(), Some("alice"));
    assert_eq!(
        name_of(&cache, bob).await,
        None,
        "présent dans le snapshot, mais supprimé depuis"
    );
}

/// Une écriture que la source n'achève pas ne retarde aucune lecture : le
/// cache ne tient aucun verrou pendant qu'il attend la source.
#[tokio::test]
async fn une_ecriture_lente_dans_la_source_ne_retarde_aucune_lecture() {
    let source = Scripted::new();
    source.seed_user("alice");
    let cache = loaded(&source).await;

    let mut hold = source.hold(At::Write);
    let creation = spawn({
        let cache = cache.clone();
        async move { cache.create_user(input("bob")).await }
    });
    hold.arrived().await;

    let read = async {
        let page = cache.list_users(PageReq::new(1, 100)).await.unwrap();
        let alice = cache.get_user_by_user_name("alice").await.unwrap();
        (page.total_results, alice.is_some())
    };
    let (total, alice_found) = tokio::time::timeout(Duration::from_secs(5), read)
        .await
        .expect("les lectures n'attendent pas l'écriture de la source");
    assert_eq!((total, alice_found), (1, true));

    hold.release();
    let bob = creation.await.unwrap().unwrap();
    assert_eq!(name_of(&cache, bob.id).await.as_deref(), Some("bob"));
}
