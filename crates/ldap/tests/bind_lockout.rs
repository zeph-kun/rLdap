//! Tests d'intégration A3 — lockout du bind LDAP (durcissement prod).
//!
//! Base dédiée `ldap_scim_a3_lock` (jamais la base dev), serveur sur
//! `127.0.0.1:0`, client `ldap3` au seam public. Contrat A3 :
//!
//! - `LDAP_BIND_LOCKOUT_MAX` échecs (défaut 5) dans
//!   `LDAP_BIND_LOCKOUT_WINDOW_SECS` (défaut 60) => lockout de
//!   `LDAP_BIND_LOCKOUT_SECONDS` (défaut 300) ;
//! - pendant le lockout : réponse `invalidCredentials` IDENTIQUE (le
//!   lockout n'est pas divulgué) et AUCUN argon2 exécuté (CPU protégé) ;
//! - bind réussi => compteur remis à zéro ; lockout expiré => retour à
//!   la normale ; le compte readonly est couvert aussi.

use ldap3::LdapConnAsync;
use ldap_scim_core::directory::{Directory, PgDirectory};
use ldap_scim_core::model::UserInput;
use ldap_scim_ldap::{LdapConfig, serve};
use sqlx::PgPool;
use std::net::SocketAddr;
use std::time::Duration;
use uuid::Uuid;

const DEV_URL: &str = "postgresql://ldap_scim:ldap_scim@localhost:55432/ldap_scim";
const LOCK_URL: &str =
    "postgresql://ldap_scim:ldap_scim@localhost:55432/ldap_scim_a3_lock";
const PEOPLE: &str = "ou=people,dc=example,dc=org";
const RO_DN: &str = "cn=readonly,dc=example,dc=org";
const RO_PW: &str = "ro-secret-pw";

static INIT: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();

/// Installation une seule fois : base dédiée si absente, migrations,
/// alignement des séquences POSIX (même harnais que ldap_view.rs).
async fn setup() {
    INIT.get_or_init(|| async {
        let admin = PgPool::connect(DEV_URL)
            .await
            .expect("PostgreSQL doit être joignable sur localhost:55432");
        let _ = sqlx::query("CREATE DATABASE ldap_scim_a3_lock")
            .execute(&admin)
            .await;
        admin.close().await;

        let pool = PgPool::connect(LOCK_URL)
            .await
            .expect("connexion à ldap_scim_a3_lock");
        sqlx::migrate!("../../migrations")
            .run(&pool)
            .await
            .expect("migrations sur ldap_scim_a3_lock");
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
    PgPool::connect(LOCK_URL)
        .await
        .expect("connexion à ldap_scim_a3_lock")
}

fn unique(prefix: &str) -> String {
    format!("{prefix}-{}", Uuid::new_v4().simple())
}

fn user_dn(name: &str) -> String {
    format!("uid={name},{PEOPLE}")
}

/// Serveur de test avec le lockout du contrat réglé court.
fn config(max: u32, window_secs: u64, lockout_secs: u64) -> LdapConfig {
    LdapConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        readonly_password: RO_PW.into(),
        bind_lockout_max: max,
        bind_lockout_window_secs: window_secs,
        bind_lockout_seconds: lockout_secs,
        ..Default::default()
    }
}

/// Démarre le serveur LDAP sur port éphémère avec la config lockout donnée.
async fn start_server(cfg: LdapConfig) -> SocketAddr {
    let dir = PgDirectory::new(pool().await);
    serve(std::sync::Arc::new(dir), cfg)
        .await
        .expect("serveur LDAP démarré sur port éphémère")
}

/// Utilisateur de test avec mot de passe (hash réel argon2 côté Core).
async fn create_user(name: &str, password: &str) {
    PgDirectory::new(pool().await)
        .create_user(UserInput {
            user_name: name.into(),
            password: Some(password.to_string()),
            ..Default::default()
        })
        .await
        .expect("utilisateur de test créé");
}

async fn bind(addr: SocketAddr, dn: &str, pw: &str) -> ldap3::LdapResult {
    let (conn, mut ldap) = LdapConnAsync::new(&format!("ldap://{addr}"))
        .await
        .expect("connexion TCP");
    ldap3::drive!(conn);
    ldap.simple_bind(dn, pw).await.expect("bind envoyé")
}

/// Nombre de lignes d'audit pour un userName donné (l'actor d'un bind
/// utilisateur est le userName, calculé depuis le DN par la vue ; le mot
/// de passe n'y transite jamais).
async fn audit_rows(actor: &str) -> i64 {
    let pool = pool().await;
    let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM audit_log WHERE actor = $1")
        .bind(actor)
        .fetch_one(&pool)
        .await
        .unwrap();
    n
}

const PW: &str = "mot-de-passe-de-test-123";
const MAUVAIS: &str = "mauvais-mot-de-passe";

#[tokio::test]
async fn lockout_apres_max_echecs_refuse_meme_le_bon_mot_de_passe() {
    let name = unique("lockout");
    create_user(&name, PW).await;
    let addr = start_server(config(3, 60, 2)).await;

    // Trois échecs => le compte est verrouillé.
    for _ in 0..3 {
        let res = bind(addr, &user_dn(&name), MAUVAIS).await;
        assert_eq!(res.rc, 49 /* invalidCredentials */);
    }

    // Le N+1e bind, AVEC LE BON MOT DE PASSE, est refusé. Et la réponse
    // est IDENTIQUE à un échec ordinaire : même code, même texte — le
    // lockout n'est pas divulgué.
    let locked = bind(addr, &user_dn(&name), PW).await;
    let normal = bind(addr, &user_dn(&format!("{name}-inconnu")), PW).await;
    assert_eq!(locked.rc, 49, "refusé pendant le lockout");
    assert_eq!(
        locked.rc, normal.rc,
        "même code qu'un échec ordinaire (pas de divulgation)"
    );
    assert_eq!(locked.text, normal.text, "même texte : rien ne distingue le lockout");
}

#[tokio::test]
async fn bind_reussi_remet_le_compteur_a_zero() {
    let name = unique("reset");
    create_user(&name, PW).await;
    let addr = start_server(config(3, 60, 60)).await;

    // Deux échecs, puis un bind RÉUSSI : le compteur repart de zéro.
    for _ in 0..2 {
        let _ = bind(addr, &user_dn(&name), MAUVAIS).await;
    }
    let res = bind(addr, &user_dn(&name), PW).await;
    assert_eq!(res.rc, 0, "bind réussi après 2 échecs");

    // Après le reset : 2 nouveaux échecs ne verrouillent PAS (le budget
    // est de 3, pas 5 — le compteur a bien été remis à zéro).
    for _ in 0..2 {
        let _ = bind(addr, &user_dn(&name), MAUVAIS).await;
    }
    let res = bind(addr, &user_dn(&name), PW).await;
    assert_eq!(res.rc, 0, "4 échecs au total MAIS 2 seulement depuis le reset");

    // Sans le reset, le 5e échec historique aurait verrouillé : preuve
    // contraire par 3 échecs consécutifs qui verrouillent, eux.
    for _ in 0..3 {
        let _ = bind(addr, &user_dn(&name), MAUVAIS).await;
    }
    let res = bind(addr, &user_dn(&name), PW).await;
    assert_eq!(res.rc, 49, "3 échecs consécutifs => verrouillé");
}

#[tokio::test]
async fn le_lockout_expire_automatiquement() {
    let name = unique("expire");
    create_user(&name, PW).await;
    // max=1 : un seul échec verrouille, pour 1 seconde.
    let addr = start_server(config(1, 60, 1)).await;

    let _ = bind(addr, &user_dn(&name), MAUVAIS).await;
    let res = bind(addr, &user_dn(&name), PW).await;
    assert_eq!(res.rc, 49, "verrouillé juste après l'échec");

    tokio::time::sleep(Duration::from_millis(1200)).await;
    let res = bind(addr, &user_dn(&name), PW).await;
    assert_eq!(res.rc, 0, "lockout expiré : le bon mot de passe passe à nouveau");
}

#[tokio::test]
async fn fenetre_glissante_les_echecs_trop_vieux_ne_comptent_plus() {
    let name = unique("glissant");
    create_user(&name, PW).await;
    // max=3 sur une fenêtre de 1 seconde : seuls les échecs de la
    // dernière seconde comptent.
    let addr = start_server(config(3, 1, 60)).await;

    let _ = bind(addr, &user_dn(&name), MAUVAIS).await;
    let _ = bind(addr, &user_dn(&name), MAUVAIS).await;
    tokio::time::sleep(Duration::from_millis(1300)).await;
    let _ = bind(addr, &user_dn(&name), MAUVAIS).await;
    let _ = bind(addr, &user_dn(&name), MAUVAIS).await;

    // 4 échecs au total, mais 2 seulement dans la fenêtre : pas de
    // lockout, le bind réussi passe.
    let res = bind(addr, &user_dn(&name), PW).await;
    assert_eq!(res.rc, 0, "les échecs hors fenêtre ont glissé hors compteur");
}

#[tokio::test]
async fn pendant_le_lockout_aucun_argon2_n_est_execute() {
    let name = unique("silence");
    create_user(&name, PW).await;
    // max=1, lockout long : une fois verrouillé, les tentatives suivantes
    // ne doivent JAMAIS atteindre la vérification argon2 du Core.
    let addr = start_server(config(1, 60, 300)).await;

    // Un échec normal EST audité par le Core (verify_bind passe).
    // L'actor d'audit est le userName, pas le DN.
    let _ = bind(addr, &user_dn(&name), MAUVAIS).await;
    let apres_echec = audit_rows(&name).await;
    assert_eq!(apres_echec, 1, "l'échec ordinaire laisse une trace d'audit");

    // Le bind verrouillé (avec le BON mot de passe) : la tentative ne
    // descend JUSQU'À la vérification — aucun verify_bind, donc aucune
    // ligne d'audit écrite. C'est le seam public qui prouve qu'argon2
    // (et la base) n'ont pas été sollicités.
    let res = bind(addr, &user_dn(&name), PW).await;
    assert_eq!(res.rc, 49, "verrouillé");
    let apres_lockout = audit_rows(&name).await;
    assert_eq!(
        apres_lockout, apres_echec,
        "aucune nouvelle ligne : le lockout court-circuite verify_bind (argon2)"
    );
}

#[tokio::test]
async fn le_compte_readonly_est_couvert_par_le_lockout() {
    // Le compte de service n'a pas d'argon2 (comparaison en temps
    // constant), mais le lockout s'applique à lui aussi.
    let addr = start_server(config(2, 60, 60)).await;

    for _ in 0..2 {
        let res = bind(addr, RO_DN, "mauvais-readonly").await;
        assert_eq!(res.rc, 49);
    }
    // Le bon mot de passe est refusé pendant le lockout.
    let res = bind(addr, RO_DN, RO_PW).await;
    assert_eq!(res.rc, 49, "readonly verrouillé après 2 échecs");
}

#[tokio::test]
async fn un_autre_dn_n_est_pas_affecte_par_le_lockout_d_un_voisin() {
    // Le lockout est PAR DN : verrouiller alice ne verrouille pas bob.
    let alice = unique("voisine");
    let bob = unique("voisin");
    create_user(&alice, PW).await;
    create_user(&bob, PW).await;
    let addr = start_server(config(1, 60, 60)).await;

    let _ = bind(addr, &user_dn(&alice), MAUVAIS).await;
    let res = bind(addr, &user_dn(&bob), PW).await;
    assert_eq!(res.rc, 0, "bob n'est pas puni pour les échecs d'alice");
}

#[tokio::test]
async fn les_structures_prealables_ne_sont_pas_comme_des_echecs() {
    // Le bind « unauthenticated » (DN + mot de passe vide) reste
    // refusé SANS compter comme un échec de lockout : c'est une erreur
    // de protocole (RFC 4513 §5.1.2), pas une tentative de credentials.
    let name = unique("structurel");
    create_user(&name, PW).await;
    let addr = start_server(config(1, 60, 60)).await;

    let res = bind(addr, &user_dn(&name), "").await;
    assert_eq!(res.rc, 53, "unwillingToPerform : mot de passe vide");
    // Aucun échec compté : le bind avec le bon mot de passe passe.
    let res = bind(addr, &user_dn(&name), PW).await;
    assert_eq!(res.rc, 0);
}
