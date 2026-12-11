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

use ldap_scim_core::audit_sink::{AuditSink, AuditSinkConfig};
use ldap_scim_core::cache::CachedDirectory;
use ldap_scim_core::directory::{Directory, PgDirectory};
use ldap_scim_core::kdf::Kdf;
use ldap_scim_core::model::UserInput;
use ldap_scim_ldap::{LdapConfig, LdapLimits, serve};
use ldap3::LdapConnAsync;
use sqlx::PgPool;
use std::net::SocketAddr;
use std::time::Duration;
use uuid::Uuid;

const DEV_URL: &str = concat!(
    "postgresql://ldap_scim:ldap_scim@",
    env!("LDAP_SCIM_TEST_PG"),
    "/ldap_scim"
);
const LOCK_URL: &str = concat!(
    "postgresql://ldap_scim:ldap_scim@",
    env!("LDAP_SCIM_TEST_PG"),
    "/ldap_scim_a3_lock"
);
const PEOPLE: &str = "ou=people,dc=example,dc=org";
const RO_DN: &str = "cn=readonly,dc=example,dc=org";
const RO_PW: &str = "ro-secret-pw";

static INIT: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();

/// Installation une seule fois : base dédiée si absente, migrations,
/// alignement des séquences POSIX (même harnais que ldap_view.rs).
async fn setup() {
    INIT.get_or_init(|| async {
        let admin = PgPool::connect(DEV_URL).await.expect(
            "PostgreSQL doit être joignable sur LDAP_SCIM_TEST_PG (défaut localhost:55432)",
        );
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
        limits: LdapLimits {
            bind_lockout_max: max,
            bind_lockout_window_secs: window_secs,
            bind_lockout_seconds: lockout_secs,
            ..LdapLimits::default()
        },
        ..Default::default()
    }
}

/// Démarre le serveur LDAP sur port éphémère avec la config lockout donnée.
/// L'annuaire est celui de la production : `CachedDirectory`, bind servi
/// depuis la RAM. Les comptes de test sont créés AVANT le démarrage : le
/// cache les charge à l'ouverture.
async fn start_server(cfg: LdapConfig) -> SocketAddr {
    let pool = pool().await;
    let audit = AuditSink::new(pool.clone(), AuditSinkConfig::default());
    *SERVER_AUDIT.lock().unwrap() = Some(audit.clone());
    let dir = std::sync::Arc::new(
        CachedDirectory::load(PgDirectory::with_parts(pool, Kdf::default(), audit))
            .await
            .expect("cache chargé depuis la base de test"),
    );
    serve(dir, cfg)
        .await
        .expect("serveur LDAP démarré sur port éphémère")
}

/// A2 : l'audit des binds part par l'écrivain asynchrone du serveur.
/// Les comptages le vident d'abord ; les tests s'exécutent en série, le
/// dernier serveur démarré est donc celui du test courant.
static SERVER_AUDIT: std::sync::Mutex<Option<AuditSink>> = std::sync::Mutex::new(None);

async fn flush_server_audit() {
    let audit = SERVER_AUDIT.lock().unwrap().clone();
    if let Some(audit) = audit {
        audit.flush().await;
    }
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
    flush_server_audit().await;
    let pool = pool().await;
    let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM audit_log WHERE actor = $1")
        .bind(actor)
        .fetch_one(&pool)
        .await
        .unwrap();
    n
}

/// Les tests de ce fichier partagent la base `ldap_scim_a3_lock` et font
/// des assertions de COMPTAGE sur `audit_log` : ils s'exécutent en série
/// (verrou statique) et chacun repart d'une table d'audit vide.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn exclusive() -> tokio::sync::MutexGuard<'static, ()> {
    SERIAL.lock().await
}

async fn clean_audit() {
    let pool = pool().await;
    sqlx::query("DELETE FROM audit_log")
        .execute(&pool)
        .await
        .unwrap();
}

/// Nombre de lignes d'audit dont le `detail` jsonb vaut "locked".
async fn locked_rows() -> i64 {
    flush_server_audit().await;
    let pool = pool().await;
    let (n,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM audit_log WHERE detail #>> '{}' = 'locked'")
            .fetch_one(&pool)
            .await
            .unwrap();
    n
}

/// Ligne 'locked' pour un actor (DN) donné, rendue en texte pour vérifier
/// qu'aucun secret n'y transite.
async fn locked_row_text(actor: &str) -> String {
    flush_server_audit().await;
    let pool = pool().await;
    sqlx::query_scalar::<_, String>(
        "SELECT source || '|' || actor || '|' || action || '|' || coalesce(resource_type,'~')          || '|' || coalesce(resource_id::text,'~') || '|' || coalesce(detail::text,'~')          FROM audit_log WHERE actor = $1 AND detail #>> '{}' = 'locked'",
    )
    .bind(actor)
    .fetch_one(&pool)
    .await
    .unwrap()
}

const PW: &str = "mot-de-passe-de-test-123";
const MAUVAIS: &str = "mauvais-mot-de-passe";

#[tokio::test]
async fn lockout_apres_max_echecs_refuse_meme_le_bon_mot_de_passe() {
    let _guard = exclusive().await;
    clean_audit().await;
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
    assert_eq!(
        locked.text, normal.text,
        "même texte : rien ne distingue le lockout"
    );
}

#[tokio::test]
async fn bind_reussi_remet_le_compteur_a_zero() {
    let _guard = exclusive().await;
    clean_audit().await;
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
    assert_eq!(
        res.rc, 0,
        "4 échecs au total MAIS 2 seulement depuis le reset"
    );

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
    let _guard = exclusive().await;
    clean_audit().await;
    let name = unique("expire");
    create_user(&name, PW).await;
    // max=1 : un seul échec verrouille, pour 1 seconde.
    let addr = start_server(config(1, 60, 1)).await;

    let _ = bind(addr, &user_dn(&name), MAUVAIS).await;
    let res = bind(addr, &user_dn(&name), PW).await;
    assert_eq!(res.rc, 49, "verrouillé juste après l'échec");

    tokio::time::sleep(Duration::from_millis(1200)).await;
    let res = bind(addr, &user_dn(&name), PW).await;
    assert_eq!(
        res.rc, 0,
        "lockout expiré : le bon mot de passe passe à nouveau"
    );
}

#[tokio::test]
async fn fenetre_glissante_les_echecs_trop_vieux_ne_comptent_plus() {
    let _guard = exclusive().await;
    clean_audit().await;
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
    assert_eq!(
        res.rc, 0,
        "les échecs hors fenêtre ont glissé hors compteur"
    );
}

#[tokio::test]
async fn rejet_lockout_audite_une_ligne_locked_sans_appeler_verify_bind() {
    let _guard = exclusive().await;
    clean_audit().await;
    let name = unique("auditlock");
    create_user(&name, PW).await;
    // max=1 : un seul échec verrouille, lockout long.
    let addr = start_server(config(1, 60, 300)).await;

    // Un échec ordinaire EST audité par verify_bind : actor = userName,
    // detail NULL (comportement M6 inchangé).
    let _ = bind(addr, &user_dn(&name), MAUVAIS).await;
    assert_eq!(audit_rows(&name).await, 1, "échec ordinaire audité");
    assert_eq!(locked_rows().await, 0, "pas encore de ligne 'locked'");

    // Le bind verrouillé (AVEC le bon mot de passe) : exactement UNE
    // ligne 'locked', actor = DN brut, resource_id NULL (le DN n'est pas
    // résolu : rien n'est divulgué) — et toujours AUCUNE ligne avec
    // actor = userName, preuve que verify_bind (donc argon2) n'a pas été
    // appelé.
    let res = bind(addr, &user_dn(&name), PW).await;
    assert_eq!(res.rc, 49, "verrouillé");
    assert_eq!(
        audit_rows(&name).await,
        1,
        "verify_bind toujours pas appelé (pas d'argon2)"
    );
    assert_eq!(
        locked_rows().await,
        1,
        "exactement UNE ligne 'locked' pour le rejet"
    );

    let dn = user_dn(&name);
    let row = locked_row_text(&dn).await;
    let fields: Vec<&str> = row.split('|').collect();
    assert_eq!(fields[0], "ldap", "source : {row}");
    assert_eq!(fields[1], dn, "actor = DN brut : {row}");
    assert_eq!(fields[2], "bind_failure", "action : {row}");
    assert_eq!(fields[3], "~", "resource_type NULL : {row}");
    assert_eq!(fields[4], "~", "resource_id NULL : {row}");
    assert_eq!(fields[5], "\"locked\"", "detail = locked : {row}");
    assert!(
        !row.contains(PW),
        "jamais le mot de passe dans la ligne : {row}"
    );
    assert!(
        !row.contains(MAUVAIS),
        "jamais de secret dans la ligne : {row}"
    );

    // Un second bind verrouillé ajoute une seconde ligne 'locked' (une
    // par tentative rejetée), toujours sans toucher verify_bind.
    let res = bind(addr, &user_dn(&name), PW).await;
    assert_eq!(res.rc, 49);
    assert_eq!(locked_rows().await, 2);
    assert_eq!(audit_rows(&name).await, 1);
}

#[tokio::test]
async fn echec_ordinaire_reste_audite_comme_avant_sans_doublon() {
    let _guard = exclusive().await;
    clean_audit().await;
    let name = unique("auditordinaire");
    create_user(&name, PW).await;
    let addr = start_server(config(5, 60, 60)).await;

    // Mauvais mot de passe, PAS de lockout : une seule ligne, actor =
    // userName, detail NULL — exactement le comportement M6 d'avant.
    let res = bind(addr, &user_dn(&name), MAUVAIS).await;
    assert_eq!(res.rc, 49);
    assert_eq!(
        audit_rows(&name).await,
        1,
        "une ligne d'échec, pas de doublon"
    );
    assert_eq!(locked_rows().await, 0, "aucune ligne 'locked' hors lockout");

    let pool = pool().await;
    let (detail,): (Option<String>,) =
        sqlx::query_as("SELECT detail::text FROM audit_log WHERE actor = $1")
            .bind(&name)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(
        detail.is_none(),
        "l'échec ordinaire a detail NULL : {detail:?}"
    );
}

#[tokio::test]
async fn bind_reussi_n_ecrit_pas_de_ligne_locked() {
    let _guard = exclusive().await;
    clean_audit().await;
    let name = unique("auditsuccess");
    create_user(&name, PW).await;
    let addr = start_server(config(5, 60, 60)).await;

    let res = bind(addr, &user_dn(&name), PW).await;
    assert_eq!(res.rc, 0, "bind réussi");
    assert_eq!(
        locked_rows().await,
        0,
        "jamais de ligne 'locked' sur un succès"
    );
    assert_eq!(
        audit_rows(&name).await,
        1,
        "succès audité par verify_bind (bind_success)"
    );
}

#[tokio::test]
async fn reponse_du_rejet_lockout_identique_a_un_echec_ordinaire() {
    let _guard = exclusive().await;
    clean_audit().await;
    let name = unique("identique");
    create_user(&name, PW).await;
    // max=1 : le premier échec verrouille immédiatement.
    let addr = start_server(config(1, 60, 300)).await;

    // Échec ordinaire (mauvais mot de passe) : capture de la réponse.
    let ordinaire = bind(addr, &user_dn(&name), MAUVAIS).await;
    assert_eq!(ordinaire.rc, 49);

    // Rejet par lockout (bon mot de passe, DN verrouillé).
    let verrouille = bind(addr, &user_dn(&name), PW).await;
    assert_eq!(verrouille.rc, 49);

    // Champ par champ, la réponse est identique : même code, même
    // matched DN, même texte, mêmes refs — le BER émis est donc
    // octet-identique (hors msgid, propre à chaque requête).
    assert_eq!(verrouille.rc, ordinaire.rc, "même code");
    assert_eq!(verrouille.matched, ordinaire.matched, "même matched DN");
    assert_eq!(
        verrouille.text, ordinaire.text,
        "même texte (vide) : pas de divulgation du lockout"
    );
    assert_eq!(verrouille.refs, ordinaire.refs, "mêmes refs");
}
#[tokio::test]
async fn le_compte_readonly_est_couvert_par_le_lockout() {
    let _guard = exclusive().await;
    clean_audit().await;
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
    let _guard = exclusive().await;
    clean_audit().await;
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
    let _guard = exclusive().await;
    clean_audit().await;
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
