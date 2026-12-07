//! Tests sémantiques du filtrage SCIM contre la vraie base PostgreSQL
//! (seed de dev : alice 1 email work, bob work+home, carol inactive sans
//! email ; groupes engineering/sales ; carol ∈ sales, alice+bob ∈
//! engineering). LECTURE SEULE, sauf un utilisateur temporaire créé dans
//! une transaction puis supprimé (cas crucial b : deux emails différents
//! peuvent matcher des conditions indépendantes).

use ldap_scim_core::filter::{SqlBind, compile_group_filter, compile_user_filter, parse_filter};
use sqlx::{Executor, PgPool, Postgres};
use uuid::Uuid;

const DATABASE_URL: &str = concat!(
    "postgresql://ldap_scim:ldap_scim@",
    env!("LDAP_SCIM_TEST_PG"),
    "/ldap_scim"
);

async fn pool() -> PgPool {
    PgPool::connect(DATABASE_URL)
        .await
        .expect("PostgreSQL doit être joignable sur LDAP_SCIM_TEST_PG (défaut localhost:55432)")
}

/// Exécute « SELECT COUNT(*) FROM users u WHERE <clause> » avec les binds.
async fn count_users<'e, E>(executor: E, clause: &str, binds: &[SqlBind]) -> i64
where
    E: Executor<'e, Database = Postgres>,
{
    let sql = format!("SELECT COUNT(*) FROM users u WHERE {clause}");
    let mut q = sqlx::query_scalar::<_, i64>(&sql);
    for b in binds {
        q = match b {
            SqlBind::Text(t) => q.bind(t.clone()),
            SqlBind::Bool(x) => q.bind(*x),
        };
    }
    q.fetch_one(executor).await.unwrap()
}

/// Exécute « SELECT COUNT(*) FROM groups g WHERE <clause> ».
async fn count_groups<'e, E>(executor: E, clause: &str, binds: &[SqlBind]) -> i64
where
    E: Executor<'e, Database = Postgres>,
{
    let sql = format!("SELECT COUNT(*) FROM groups g WHERE {clause}");
    let mut q = sqlx::query_scalar::<_, i64>(&sql);
    for b in binds {
        q = match b {
            SqlBind::Text(t) => q.bind(t.clone()),
            SqlBind::Bool(x) => q.bind(*x),
        };
    }
    q.fetch_one(executor).await.unwrap()
}

/// Parse + compile un filtre User et compte les lignes correspondantes.
async fn count_user_filter<'e, E>(executor: E, input: &str) -> i64
where
    E: Executor<'e, Database = Postgres>,
{
    let f = parse_filter(input).unwrap();
    let mut binds = Vec::new();
    let clause = compile_user_filter(&f, &mut binds).unwrap();
    count_users(executor, &clause, &binds).await
}

async fn count_group_filter<'e, E>(executor: E, input: &str) -> i64
where
    E: Executor<'e, Database = Postgres>,
{
    let f = parse_filter(input).unwrap();
    let mut binds = Vec::new();
    let clause = compile_group_filter(&f, &mut binds).unwrap();
    count_groups(executor, &clause, &binds).await
}

const ALICE_ID: &str = "11111111-1111-1111-1111-111111111111";
const ENGINEERING_ID: &str = "aaaa1111-1111-1111-1111-111111111111";
const SALES_ID: &str = "aaaa2222-2222-2222-2222-222222222222";

// -------------------------------------------------------- cas cruciaux M2

#[tokio::test]
async fn cas_crucial_a_les_deux_conditions_sur_le_meme_email() {
    // SPEC.md M2 : emails[type eq "work" and value co "bob@"] n'accepte
    // QUE les utilisateurs dont UN MÊME email est work ET contient
    // "bob@". Dans le seed, seul bob → 1.
    let pool = pool().await;
    let n = count_user_filter(&pool, r#"emails[type eq "work" and value co "bob@"]"#).await;
    assert_eq!(n, 1, "seul bob a un email work contenant « bob@ »");
}

#[tokio::test]
async fn cas_crucial_b_deux_emails_differents_peuvent_matcher() {
    // emails.type eq "work" AND emails.value co "bob@" : deux EXISTS
    // indépendants. Le seed ne suffit pas à distinguer (bob matcherait
    // les deux formes) : on crée un utilisateur temporaire dont l'email
    // work ne contient PAS "bob@" mais dont un autre email le contient.
    // Il matche la forme (b) mais pas la forme (a). Transaction + DELETE.
    let pool = pool().await;
    let mut tx = pool.begin().await.unwrap();
    let tmp_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO users (id, user_name, emails, active) \
         VALUES ($1, 'zz_m2_tmp', $2::jsonb, true)",
    )
    .bind(tmp_id)
    .bind(
        r#"[{"value":"zz@corp.example.org","type":"work"},
            {"value":"bob@corp.example.org","type":"home"}]"#,
    )
    .execute(&mut *tx)
    .await
    .unwrap();

    // (a) même élément : le tmp n'a AUCUN email work contenant "bob@".
    let a = count_user_filter(&mut *tx, r#"emails[type eq "work" and value co "bob@"]"#).await;
    // (b) deux EXISTS indépendants : le tmp a un email work (zz@) ET un
    // email contenant "bob@" (home) → il matche, en plus de bob.
    let b = count_user_filter(
        &mut *tx,
        r#"emails.type eq "work" and emails.value co "bob@""#,
    )
    .await;

    assert_eq!(a, 1, "(a) un seul EXISTS : seul bob (même email)");
    assert_eq!(
        b, 2,
        "(b) deux EXISTS : bob ET le temporaire (deux emails différents)"
    );

    // Nettoyage : DELETE explicite puis ROLLBACK (double sécurité).
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(tmp_id)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.rollback().await.unwrap();
}

#[tokio::test]
async fn value_path_avec_sous_attribut_exige_aussi_le_meme_email() {
    // emails[type eq "home"].value co "perso" : le MÊME élément doit être
    // home ET contenir "perso" → seul bob (bob.perso@, home).
    let pool = pool().await;
    let n = count_user_filter(&pool, r#"emails[type eq "home"].value co "perso""#).await;
    assert_eq!(n, 1);
}

// ------------------------------------------------- priorité and / or (c)

#[tokio::test]
async fn priorite_and_sur_or_est_visible_en_base() {
    // userName sw "a" or userName sw "b" and active eq false
    // = (sw "a") OR ((sw "b") AND inactive) → alice seule.
    // Le mauvais parenthésage ((a or b) and inactive) donnerait 0.
    let pool = pool().await;
    let n = count_user_filter(
        &pool,
        r#"userName sw "a" or userName sw "b" and active eq false"#,
    )
    .await;
    assert_eq!(
        n, 1,
        "alice (sw a) ; bob est actif ; carol ne commence ni par a ni par b"
    );

    // Vérité en base : la sémantique attendue du bon parenthésage.
    let (correct,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM users u \
         WHERE (lower(u.user_name) LIKE 'a%') \
            OR (lower(u.user_name) LIKE 'b%' AND u.active = false)",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(n, correct);

    let (wrong,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM users u \
         WHERE (lower(u.user_name) LIKE 'a%' OR lower(u.user_name) LIKE 'b%') \
           AND u.active = false",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        wrong, 0,
        "carol (le seul inactif) ne commence ni par a ni par b"
    );
}

// --------------------------------------------------- injection SQL (d)

#[tokio::test]
async fn injection_via_eq_reste_liee_et_ne_matche_rien() {
    let pool = pool().await;
    let n = count_user_filter(&pool, r#"userName eq "alice' OR '1'='1""#).await;
    assert_eq!(
        n, 0,
        "la charge SQL est une valeur littérale liée, pas du SQL"
    );
}

#[tokio::test]
async fn injection_via_co_reste_liee_et_ne_matche_rien() {
    let pool = pool().await;
    let n = count_user_filter(&pool, r#"userName co "%' or 1=1--""#).await;
    assert_eq!(n, 0, "le motif LIKE est bindé et échappé, pas interpolé");
}

// --------------------------------------------------- sémantique générale

#[tokio::test]
async fn eq_insensible_a_la_casse_sur_username_et_valeur() {
    let pool = pool().await;
    assert_eq!(count_user_filter(&pool, r#"userName eq "alice""#).await, 1);
    assert_eq!(count_user_filter(&pool, r#"UserName EQ "ALICE""#).await, 1);
}

#[tokio::test]
async fn emails_type_et_primary_en_jsonb() {
    let pool = pool().await;
    // alice et bob ont un email work ; carol n'a aucun email.
    assert_eq!(
        count_user_filter(&pool, r#"emails.type eq "work""#).await,
        2
    );
    // Seul l'email d'alice est primary.
    assert_eq!(count_user_filter(&pool, "emails.primary eq true").await, 1);
    // Filtre de valeur : un email work ET primary → alice.
    assert_eq!(
        count_user_filter(&pool, r#"emails[type eq "work" and primary eq true]"#).await,
        1
    );
}

#[tokio::test]
async fn case_exact_sur_externalid_et_employeenumber() {
    let pool = pool().await;
    assert_eq!(
        count_user_filter(&pool, r#"employeeNumber eq "E0001""#).await,
        1
    );
    // Sensible à la casse : "e0001" ≠ "E0001".
    assert_eq!(
        count_user_filter(&pool, r#"employeeNumber eq "e0001""#).await,
        0
    );
    assert_eq!(
        count_user_filter(&pool, r#"employeeNumber co "000""#).await,
        2
    );
}

#[tokio::test]
async fn sous_attributs_name_et_department() {
    let pool = pool().await;
    assert_eq!(
        count_user_filter(&pool, r#"name.familyName eq "MARTIN""#).await,
        1
    );
    assert_eq!(
        count_user_filter(&pool, r#"name.formatted sw "bob""#).await,
        1
    );
    assert_eq!(
        count_user_filter(&pool, r#"department co "ngineering""#).await,
        1
    );
    assert_eq!(
        count_user_filter(&pool, r#"displayName eq "Alice Martin""#).await,
        1
    );
}

#[tokio::test]
async fn uuid_et_appartenance_de_groupe() {
    let pool = pool().await;
    // id : UUID lié et casté.
    assert_eq!(
        count_user_filter(&pool, r#"id eq "11111111-1111-1111-1111-111111111111""#).await,
        1
    );
    assert_eq!(
        count_user_filter(&pool, r#"id eq "AAAAAAAA-1111-1111-1111-111111111111""#).await,
        0
    );
    // groups.value eq engineering : alice et bob.
    assert_eq!(
        count_user_filter(
            &pool,
            r#"groups.value eq "aaaa1111-1111-1111-1111-111111111111""#
        )
        .await,
        2
    );
    // Filtre de valeur sur groups : même sémantique.
    assert_eq!(
        count_user_filter(
            &pool,
            r#"groups[value eq "aaaa1111-1111-1111-1111-111111111111"]"#
        )
        .await,
        2
    );
    // manager : personne n'en a un dans le seed.
    assert_eq!(
        count_user_filter(
            &pool,
            r#"manager.value eq "11111111-1111-1111-1111-111111111111""#
        )
        .await,
        0
    );
}

#[tokio::test]
async fn booleen_active() {
    let pool = pool().await;
    assert_eq!(count_user_filter(&pool, "active eq false").await, 1);
    assert_eq!(
        count_user_filter(&pool, r#"active eq true and userName sw "c""#).await,
        0,
        "carol commence par c mais est inactive"
    );
}

#[tokio::test]
async fn filtres_de_groupes() {
    let pool = pool().await;
    assert_eq!(
        count_group_filter(&pool, r#"displayName eq "engineering""#).await,
        1
    );
    assert_eq!(
        count_group_filter(&pool, r#"displayName EQ "ENGINEERING""#).await,
        1
    );
    assert_eq!(
        count_group_filter(&pool, r#"displayName co "sal""#).await,
        1
    );
    assert_eq!(count_group_filter(&pool, r#"displayName sw "s""#).await, 1);
    assert_eq!(
        count_group_filter(&pool, r#"externalId eq "grp-1""#).await,
        0
    );

    // members.value : engineering contient alice (et bob).
    assert_eq!(
        count_group_filter(&pool, &format!(r#"members.value eq "{ALICE_ID}""#)).await,
        1
    );
    assert_eq!(
        count_group_filter(&pool, &format!(r#"members.value eq "{ENGINEERING_ID}""#)).await,
        0
    );
    // id : UUID insensible à la casse côté valeur.
    assert_eq!(
        count_group_filter(&pool, &format!(r#"id eq "{SALES_ID}""#)).await,
        1
    );
    assert_eq!(
        count_group_filter(&pool, r#"id eq "AAAA2222-2222-2222-2222-222222222222""#).await,
        1
    );
}
