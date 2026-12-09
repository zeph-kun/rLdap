//! `import-ldif` de bout en bout : le binaire lit un export LDIF et écrit
//! dans PostgreSQL ; on relit ensuite par le Core (bind, hash hérité,
//! identifiants POSIX, appartenances, audit).
//!
//! Base dédiée `ldap_scim_cli_import`, recréée à chaque test.

use ldap_scim_core::directory::{Directory, PgDirectory};
use ldap_scim_core::model::UserInput;
use sqlx::{Connection, PgConnection, PgPool, Row};
use std::process::{Command, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_ldap_scim_server");
/// Mot de passe d'amelie, haché en `{SSHA}` par slappasswd (vecteur de
/// `kdf.rs`).
const PW: &str = "Mïgration-42!";
const SSHA: &str = "{SSHA}1mcrTIeiooqjJJnSYqjw68wxNeOFnhYw";

fn url(db: &str) -> String {
    format!(
        "postgresql://ldap_scim:ldap_scim@{}/{db}",
        env!("LDAP_SCIM_TEST_PG")
    )
}

async fn fresh_database(name: &str) -> String {
    let mut admin = PgConnection::connect(&url("postgres"))
        .await
        .expect("PostgreSQL doit être joignable sur LDAP_SCIM_TEST_PG");
    sqlx::query(&format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)"))
        .execute(&mut admin)
        .await
        .unwrap();
    sqlx::query(&format!("CREATE DATABASE {name}"))
        .execute(&mut admin)
        .await
        .unwrap();
    admin.close().await.unwrap();
    url(name)
}

/// Lance `import-ldif` (environnement vidé hors `PATH`), rend le code de
/// sortie et la sortie standard. `database` : `None` pour ne rien donner.
fn import(database: Option<&str>, args: &[&str]) -> (Option<i32>, String, String) {
    let mut cmd = Command::new(BIN);
    cmd.arg("import-ldif")
        .args(args)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        // Hachage rapide : les paramètres de production coûtent ~14 ms.
        .env("PASSWORD_ARGON2_M_KIB", "64")
        .env("PASSWORD_ARGON2_T", "1")
        .env("PASSWORD_ARGON2_P", "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(database) = database {
        cmd.env("DATABASE_URL", database);
    }
    let out = cmd.output().expect("lancement du binaire");
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn write_file(name: &str, content: &str) -> String {
    let path = std::env::temp_dir().join(format!("{}_{name}", std::process::id()));
    std::fs::write(&path, content).unwrap();
    path.to_str().unwrap().to_string()
}

fn export() -> String {
    format!(
        "\
version: 1

dn: dc=example,dc=org
objectClass: dcObject
dc: example

dn: uid=amelie,ou=people,dc=example,dc=org
objectClass: inetOrgPerson
objectClass: posixAccount
uid: amelie
cn: Amelie Martin
sn: Martin
givenName: Amelie
mail: amelie@example.org
departmentNumber: R&D
manager: uid=basile,ou=people,dc=example,dc=org
uidNumber: 2001
gidNumber: 2001
homeDirectory: /srv/home/amelie
userPassword: {SSHA}
loginShell: /bin/bash

dn: uid=basile,ou=people,dc=example,dc=org
objectClass: inetOrgPerson
uid: basile
cn: Basile
sn: Basile
manager: uid=amelie,ou=people,dc=example,dc=org
userPassword: {{CLEARTEXT}}basile-secret
pwdAccountLockedTime: 000001010000Z

dn: uid=carl,ou=people,dc=example,dc=org
objectClass: inetOrgPerson
uid: carl
cn: Carl
sn: Carl
userPassword: {{MD5}}Xr4ilOzQ4PCOq3aQ0qbuaQ==

dn: cn=eng,ou=groups,dc=example,dc=org
objectClass: posixGroup
cn: eng
gidNumber: 3001
memberUid: amelie
memberUid: ghost

dn: cn=staff,ou=groups,dc=example,dc=org
objectClass: groupOfNames
cn: staff
member: uid=amelie,ou=people,dc=example,dc=org
member: uid=basile,ou=people,dc=example,dc=org
",
        SSHA = SSHA
    )
}

async fn scalar(pool: &PgPool, sql: &str) -> i64 {
    sqlx::query(sql)
        .fetch_one(pool)
        .await
        .unwrap()
        .get::<i64, _>(0)
}

#[tokio::test(flavor = "multi_thread")]
async fn l_import_ecrit_comptes_groupes_posix_et_hash_herites() {
    let database = fresh_database("ldap_scim_cli_import").await;
    let file = write_file("export.ldif", &export());
    let database_for_run = database.clone();
    let file_for_run = file.clone();
    let (code, stdout, stderr) =
        tokio::task::spawn_blocking(move || import(Some(&database_for_run), &[&file_for_run]))
            .await
            .unwrap();
    assert_eq!(code, Some(0), "stdout : {stdout}\nstderr : {stderr}");
    assert!(stdout.contains("3 créé(s), 0 déjà présent(s)"), "{stdout}");
    assert!(stdout.contains("2 créé(s)"), "groupes : {stdout}");
    // carl : schéma {MD5} inconnu, jamais le secret dans la sortie.
    assert!(
        stdout.contains("{MD5}") && !stdout.contains("Xr4il"),
        "{stdout}"
    );
    assert!(stdout.contains("loginShell"), "{stdout}");
    assert!(stdout.contains("ghost"), "{stdout}");

    let pool = PgPool::connect(&database).await.unwrap();
    let dir = PgDirectory::new(pool.clone());

    // Le hash hérité est gardé tel quel : le bind réussit, puis re-hache.
    let stored: String =
        sqlx::query_scalar("SELECT password_hash FROM users WHERE user_name = 'amelie'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(stored, SSHA);
    assert!(dir.verify_bind("amelie", PW).await.unwrap().is_some());
    let rehashed: String =
        sqlx::query_scalar("SELECT password_hash FROM users WHERE user_name = 'amelie'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(rehashed.starts_with("$argon2id$"), "{rehashed}");
    assert!(dir.verify_bind("amelie", PW).await.unwrap().is_some());
    assert!(dir.verify_bind("amelie", "faux").await.unwrap().is_none());

    // {CLEARTEXT} haché ; compte verrouillé = inactif ; {MD5} sans mot de passe.
    let basile: (Option<String>, bool) =
        sqlx::query_as("SELECT password_hash, active FROM users WHERE user_name = 'basile'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(basile.0.unwrap().starts_with("$argon2id$"));
    assert!(!basile.1);
    let carl: Option<String> =
        sqlx::query_scalar("SELECT password_hash FROM users WHERE user_name = 'carl'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(carl.is_none());

    // POSIX repris ; managers posés (cycle amelie <-> basile compris).
    let amelie: (i32, i32, String, Option<String>) = sqlx::query_as(
        "SELECT uid_number, gid_number, home_directory, department FROM users \
         WHERE user_name = 'amelie'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        amelie,
        (2001, 2001, "/srv/home/amelie".into(), Some("R&D".into()))
    );
    assert_eq!(
        scalar(
            &pool,
            "SELECT count(*) FROM users a JOIN users b ON a.manager_id = b.id \
             WHERE a.user_name = 'amelie' AND b.user_name = 'basile'"
        )
        .await,
        1
    );
    assert_eq!(
        scalar(
            &pool,
            "SELECT count(*) FROM users a JOIN users b ON a.manager_id = b.id \
             WHERE a.user_name = 'basile' AND b.user_name = 'amelie'"
        )
        .await,
        1
    );
    // Le manager posé par le second passage n'a pas écrasé le mot de passe.
    assert!(
        sqlx::query_scalar::<_, Option<String>>(
            "SELECT password_hash FROM users WHERE user_name = 'basile'"
        )
        .fetch_one(&pool)
        .await
        .unwrap()
        .is_some()
    );

    // Groupes : gidNumber repris, membres résolus (ghost ignoré).
    assert_eq!(
        scalar(
            &pool,
            "SELECT gid_number::bigint FROM groups WHERE display_name = 'eng'"
        )
        .await,
        3001
    );
    assert_eq!(
        scalar(
            &pool,
            "SELECT count(*) FROM memberships m JOIN groups g ON g.id = m.group_id \
             WHERE g.display_name = 'eng'"
        )
        .await,
        1
    );
    assert_eq!(
        scalar(
            &pool,
            "SELECT count(*) FROM memberships m JOIN groups g ON g.id = m.group_id \
             WHERE g.display_name = 'staff'"
        )
        .await,
        2
    );

    // Les séquences ont dépassé les numéros repris : la création suivante
    // ne rentre pas en collision.
    let next = dir
        .create_user(UserInput {
            user_name: "nouveau".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    let uid: i32 = sqlx::query_scalar("SELECT uid_number FROM users WHERE id = $1")
        .bind(next.id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(uid > 2001, "uid attribué : {uid}");
    let group_gid: i64 = scalar(&pool, "SELECT nextval('gid_number_seq')").await;
    assert!(group_gid > 3001, "gid attribué : {group_gid}");

    // Le Core refuse un hash d'un schéma inconnu, et password + hash.
    for input in [
        UserInput {
            user_name: "refuse1".into(),
            imported_hash: Some("{MD5}Xr4ilOzQ4PCOq3aQ0qbuaQ==".into()),
            ..Default::default()
        },
        UserInput {
            user_name: "refuse2".into(),
            password: Some("a".into()),
            imported_hash: Some(SSHA.into()),
            ..Default::default()
        },
    ] {
        assert!(dir.create_user(input).await.is_err());
    }
    assert_eq!(
        scalar(
            &pool,
            "SELECT count(*) FROM users WHERE user_name LIKE 'refuse%'"
        )
        .await,
        0
    );

    // L'audit dit d'où vient l'écriture.
    assert!(
        scalar(
            &pool,
            "SELECT count(*) FROM audit_log \
             WHERE source = 'import' AND actor = 'import-ldif' AND action = 'create'"
        )
        .await
            >= 5
    );

    // Relancer le même fichier ne change rien.
    let file_again = file.clone();
    let database_again = database.clone();
    let (code, stdout, _) =
        tokio::task::spawn_blocking(move || import(Some(&database_again), &[&file_again]))
            .await
            .unwrap();
    assert_eq!(code, Some(0), "{stdout}");
    assert!(stdout.contains("0 créé(s), 3 déjà présent(s)"), "{stdout}");
    assert_eq!(
        scalar(
            &pool,
            "SELECT count(*) FROM groups WHERE display_name IN ('eng','staff')"
        )
        .await,
        2
    );

    // Un uidNumber déjà pris est une erreur d'entrée : les autres passent.
    let clash = write_file(
        "clash.ldif",
        "dn: uid=dave,dc=e\nobjectClass: posixAccount\nuid: dave\nuidNumber: 2001\n\n\
         dn: uid=erin,dc=e\nobjectClass: posixAccount\nuid: erin\nuidNumber: 2500\n",
    );
    let database_clash = database.clone();
    let (code, stdout, stderr) =
        tokio::task::spawn_blocking(move || import(Some(&database_clash), &[&clash]))
            .await
            .unwrap();
    assert_eq!(code, Some(1), "{stdout}\n{stderr}");
    assert!(stdout.contains("uidNumber déjà pris"), "{stdout}");
    assert!(stdout.contains("1 créé(s)"), "{stdout}");
    assert_eq!(
        scalar(&pool, "SELECT count(*) FROM users WHERE user_name = 'erin'").await,
        1
    );
    assert_eq!(
        scalar(&pool, "SELECT count(*) FROM users WHERE user_name = 'dave'").await,
        0
    );

    pool.close().await;
}

#[test]
fn l_essai_a_blanc_n_ouvre_pas_la_base_et_un_ldif_invalide_n_importe_rien() {
    // Aucune DATABASE_URL : s'il touchait à la base, il échouerait.
    let file = write_file("dry.ldif", &export());
    let (code, stdout, _) = import(None, &["--dry-run", &file]);
    assert_eq!(code, Some(0), "{stdout}");
    assert!(stdout.contains("3 utilisateur(s), 2 groupe(s), 1 entrée(s) ignorée(s)"));
    assert!(stdout.contains("rien n'a été écrit"));

    let bad = write_file(
        "bad.ldif",
        "dn: uid=a,dc=e\nobjectClass: person\nuid: a\n\nsans deux points\n",
    );
    let (code, stdout, stderr) = import(None, &[&bad]);
    assert_eq!(code, Some(1));
    assert!(stdout.is_empty(), "{stdout}");
    assert!(
        stderr.contains("rien n'a été importé") && stderr.contains("ligne 5"),
        "{stderr}"
    );

    let (code, _, stderr) = import(None, &["/nexiste/pas.ldif"]);
    assert_eq!(code, Some(1));
    assert!(stderr.contains("lecture de"), "{stderr}");
}
