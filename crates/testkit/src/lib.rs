//! Support des tests d'intégration : des bases PostgreSQL dédiées, créées,
//! migrées et alignées en une ligne.
//!
//! Chaque fichier de test travaille dans SA base (`ldap_scim_<nom>`) du
//! PostgreSQL de test (`docker compose up -d`, adresse lue à la
//! compilation dans `LDAP_SCIM_TEST_PG`) : la base de dev seedée n'est
//! jamais écrite, seul `CREATE DATABASE` la traverse. Deux familles :
//!
//! - [`database`] : base persistante, installée une fois par processus
//!   (création si absente, migrations, séquences POSIX alignées), pool
//!   neuf à chaque appel. Les tests s'isolent par noms uniques.
//! - [`fresh_database`] / [`fresh_url`] : base supprimée puis recréée à
//!   chaque appel, pour les tests qui comptent des lignes exactes ou qui
//!   lancent le binaire (qui migre lui-même).
//!
//! Crate de dev uniquement (`publish = false`, jamais dans le binaire).

use sqlx::migrate::Migrator;
use sqlx::postgres::PgPoolOptions;
use sqlx::{Connection, PgConnection, PgPool};

/// Migrations du dépôt, embarquées à la compilation.
static MIGRATIONS: Migrator = sqlx::migrate!("../../migrations");

/// Adresse (`hôte:port`) du PostgreSQL de test.
const HOST: &str = env!("LDAP_SCIM_TEST_PG");

/// Base de dev du compose : les connexions d'administration s'y posent
/// pour émettre `CREATE DATABASE` / `DROP DATABASE`, rien n'y est écrit.
const ADMIN_DATABASE: &str = "ldap_scim";

/// Bases déjà installées par ce processus. Le verrou est tenu pendant
/// l'installation : deux tests qui demandent la même base n'exécutent pas
/// les migrations en concurrence.
static INSTALLED: tokio::sync::Mutex<Vec<String>> = tokio::sync::Mutex::const_new(Vec::new());

/// URL de connexion à `database` sur le PostgreSQL de test.
pub fn url(database: &str) -> String {
    format!("postgresql://ldap_scim:ldap_scim@{HOST}/{database}")
}

/// Pool sur la base de dev seedée (`ldap_scim`), pour les tests qui la LISENT
/// (elle n'est jamais écrite) et pour les opérations d'administration du
/// cluster d'un test de panne (`ALTER DATABASE`, `pg_terminate_backend`).
pub async fn dev_pool() -> PgPool {
    connect(ADMIN_DATABASE, PgPoolOptions::new()).await
}

/// Pool sur la base dédiée `name`, installée au premier appel du
/// processus : créée si absente, rouverte aux connexions (une exécution
/// interrompue pendant un test de panne a pu la fermer), migrée, séquences
/// POSIX alignées sur les numéros que le seed insère sans les consommer.
pub async fn database(name: &str) -> PgPool {
    database_with(name, PgPoolOptions::new()).await
}

/// [`database`] avec des options de pool explicites (délai d'acquisition
/// court pour les tests de panne, taille bornée pour les tests de saturation).
pub async fn database_with(name: &str, options: PgPoolOptions) -> PgPool {
    install(name).await;
    connect(name, options).await
}

/// Base `name` supprimée puis recréée vide (connexions en cours coupées),
/// migrée et alignée : l'état de départ est identique à chaque appel.
pub async fn fresh_database(name: &str) -> PgPool {
    recreate(name).await;
    let pool = connect(name, PgPoolOptions::new()).await;
    migrate_and_align(&pool).await;
    pool
}

/// Base `name` supprimée puis recréée VIDE, sans migration : pour les tests
/// qui lancent le binaire (c'est `migrate` ou `serve` qui la migre). Rend
/// l'URL de connexion.
pub async fn fresh_url(name: &str) -> String {
    recreate(name).await;
    url(name)
}

async fn install(name: &str) {
    check_identifier(name);
    let mut installed = INSTALLED.lock().await;
    if installed.iter().any(|done| done == name) {
        return;
    }
    let mut admin = admin().await;
    // « already exists » est ignoré volontairement : la base persiste d'une
    // exécution à l'autre.
    let _ = sqlx::query(&format!("CREATE DATABASE {name}"))
        .execute(&mut admin)
        .await;
    sqlx::query(&format!("ALTER DATABASE {name} ALLOW_CONNECTIONS true"))
        .execute(&mut admin)
        .await
        .expect("réouverture de la base de test");
    let _ = admin.close().await;
    let pool = connect(name, PgPoolOptions::new()).await;
    migrate_and_align(&pool).await;
    pool.close().await;
    installed.push(name.to_owned());
}

async fn recreate(name: &str) {
    check_identifier(name);
    // La base n'est plus installée, quoi que dise le registre.
    INSTALLED.lock().await.retain(|done| done != name);
    let mut admin = admin().await;
    sqlx::query(&format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)"))
        .execute(&mut admin)
        .await
        .expect("suppression de la base de test");
    sqlx::query(&format!("CREATE DATABASE {name}"))
        .execute(&mut admin)
        .await
        .expect("création de la base de test");
    let _ = admin.close().await;
}

async fn admin() -> PgConnection {
    PgConnection::connect(&url(ADMIN_DATABASE))
        .await
        .expect("PostgreSQL doit être joignable sur LDAP_SCIM_TEST_PG (défaut localhost:55432)")
}

async fn connect(name: &str, options: PgPoolOptions) -> PgPool {
    options
        .connect(&url(name))
        .await
        .unwrap_or_else(|err| panic!("connexion à {name} : {err}"))
}

async fn migrate_and_align(pool: &PgPool) {
    MIGRATIONS.run(pool).await.expect("migrations");
    for sql in [
        "SELECT setval('uid_number_seq', (SELECT COALESCE(MAX(uid_number), 1) FROM users))",
        "SELECT setval('gid_number_seq', (SELECT COALESCE(MAX(gid_number), 1) FROM groups))",
    ] {
        let _: (i64,) = sqlx::query_as(sql)
            .fetch_one(pool)
            .await
            .expect("alignement des séquences POSIX");
    }
}

/// Les noms de base sont interpolés dans du SQL (pas de paramètre possible
/// pour un identifiant) : seuls les identifiants simples passent.
fn check_identifier(name: &str) {
    assert!(
        !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
        "nom de base de test invalide : {name:?}"
    );
}
