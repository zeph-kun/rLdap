//! Adapter PostgreSQL du trait [`Directory`].
//!
//! Le SQL n'utilise que des paramètres liés : les noms de tables et de
//! colonnes sont des littéraux dans le code, jamais interpolés. Les erreurs
//! `sqlx` remontent en [`DirectoryError::Internal`] via le `#[from]` déjà en
//! place.

use crate::directory::{Directory, Page, PageReq};
use crate::error::DirectoryError;
use crate::filter::{AttrPath, ScimFilter, ScimValue};
use crate::model::{
    Email, EnterpriseUser, Group, GroupInput, GroupRef, ManagerRef, MemberRef, Meta, Name,
    PatchOp, PosixAccount, User, UserInput,
};
use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use serde_json::Value;
use sqlx::postgres::PgRow;
use sqlx::types::Json;
use sqlx::{PgConnection, PgPool, Row};
use std::collections::{HashMap, HashSet};
use uuid::Uuid;

/// Bornes SQL d'une page : `start_index` base 1 (< 1 => 1), `count <= 0`
/// => `LIMIT 0` (aucun item, le total reste calculé séparément).
fn page_bounds(page: PageReq) -> (i64, i64) {
    let start = page.start_index.max(1);
    let limit = if page.count <= 0 { 0 } else { page.count };
    (limit, start - 1)
}

/// Construit un [`Group`] depuis une ligne de `groups`. `members` est passé
/// par l'appelant : l'appartenance se modifie par `Group.members` et
/// uniquement là (invariant SPEC.md).
fn group_from_row(row: &PgRow, members: Vec<MemberRef>) -> Group {
    Group {
        id: row.get("id"),
        external_id: row.get("external_id"),
        display_name: row.get("display_name"),
        members,
        meta: Meta {
            resource_type: "Group".to_string(),
            created: row.get("created_at"),
            last_modified: row.get("updated_at"),
            location: None,
        },
    }
}

/// Colonnes d'un utilisateur, manager inclus (LEFT JOIN : `manager_name`
/// est NULL quand `manager_id` l'est ou vise une ligne absente).
const USER_COLUMNS: &str = "u.id, u.external_id, u.user_name, u.formatted_name, \
     u.family_name, u.given_name, u.display_name, u.emails, u.active, \
     u.employee_number, u.department, u.manager_id, \
     m.user_name AS manager_name, u.created_at, u.updated_at";

/// Construit un [`User`] depuis une ligne de `users` (jointure manager
/// incluse). `groups` est passé par l'appelant : lecture seule, dérivée de
/// `Group.members` (invariant SPEC.md).
fn user_from_row(row: &PgRow, groups: Vec<GroupRef>) -> User {
    let formatted: Option<String> = row.get("formatted_name");
    let family: Option<String> = row.get("family_name");
    let given: Option<String> = row.get("given_name");
    let name = if formatted.is_none() && family.is_none() && given.is_none() {
        None
    } else {
        Some(Name {
            formatted,
            family_name: family,
            given_name: given,
        })
    };

    let employee_number: Option<String> = row.get("employee_number");
    let department: Option<String> = row.get("department");
    let manager_id: Option<Uuid> = row.get("manager_id");
    let manager = manager_id.map(|value| ManagerRef {
        value,
        display: row.get("manager_name"),
    });
    let enterprise = if employee_number.is_none() && department.is_none() && manager.is_none() {
        None
    } else {
        Some(EnterpriseUser {
            employee_number,
            department,
            manager,
        })
    };

    User {
        id: row.get("id"),
        external_id: row.get("external_id"),
        user_name: row.get("user_name"),
        name,
        display_name: row.get("display_name"),
        emails: row.get::<sqlx::types::Json<Vec<Email>>, _>("emails").0,
        active: row.get("active"),
        groups,
        enterprise,
        meta: Meta {
            resource_type: "User".to_string(),
            created: row.get("created_at"),
            last_modified: row.get("updated_at"),
            location: None,
        },
    }
}

// ---------------------------------------------------------------------------
// M2 : écritures (CRUD + PATCH). Tout le SQL ci-dessous n'utilise que des
// paramètres liés ; noms de tables, colonnes et séquences sont des littéraux.
// ---------------------------------------------------------------------------

/// L'allocation `uidNumber`/`gidNumber` par séquence peut heurter des lignes
/// existantes si la séquence a été laissée en arrière (ex. seed insérant des
/// numéros explicites sans appeler `nextval`). Le retry borné consomme la
/// valeur suivante à chaque tentative ; toute autre violation d'unicité
/// sort immédiatement.
const POSIX_ID_ATTEMPTS: usize = 16;

/// Hache un mot de passe en argon2id avec un sel aléatoire (16 octets). Le
/// clair n'est persisté nulle part : seule la chaîne PHC (`$argon2id$...`)
/// l'est, et elle ne ressort jamais du Core.
fn hash_password(plain: &str) -> Result<String, DirectoryError> {
    // Sel aléatoire fourni par le rand_core d'argon2 (16 octets par défaut).
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(plain.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|_| DirectoryError::Invalid("hachage du mot de passe impossible".into()))
}

/// Traduit une erreur d'écriture PostgreSQL :
/// - violation d'unicité (23505) → [`DirectoryError::Uniqueness`] avec le
///   nom de la contrainte (`users_user_name_ci`, `groups_display_name_ci`) ;
/// - violation de clé étrangère (23503 : manager ou membre inconnu) →
///   [`DirectoryError::Invalid`] ;
/// - le reste → `Internal` (le détail ne sort jamais du Core).
fn map_write_error(err: sqlx::Error) -> DirectoryError {
    if let sqlx::Error::Database(db) = &err {
        if db.is_unique_violation() {
            return DirectoryError::Uniqueness(db.constraint().unwrap_or("?").to_string());
        }
        if db.is_foreign_key_violation() {
            return DirectoryError::Invalid(format!(
                "référence vers une ressource inexistante ({})",
                db.constraint().unwrap_or("?")
            ));
        }
    }
    err.into()
}

/// La collision vient-elle d'un `uidNumber`/`gidNumber` déjà pris (retry) ?
fn is_posix_collision(err: &DirectoryError) -> bool {
    matches!(err, DirectoryError::Uniqueness(c)
        if c.contains("uid_number") || c.contains("gid_number"))
}

/// Attributs d'extension présents dans un `UserInput`/`UserState`.
fn enterprise_parts(enterprise: &Option<EnterpriseUser>) -> (Option<String>, Option<String>, Option<Uuid>) {
    match enterprise {
        None => (None, None, None),
        Some(e) => (
            e.employee_number.clone(),
            e.department.clone(),
            e.manager.as_ref().map(|m| m.value),
        ),
    }
}

/// Les trois colonnes `name` d'un `Name` optionnel.
fn name_parts(name: &Option<Name>) -> (Option<String>, Option<String>, Option<String>) {
    match name {
        None => (None, None, None),
        Some(n) => (n.formatted.clone(), n.family_name.clone(), n.given_name.clone()),
    }
}

/// Nature d'une opération PATCH (RFC 7644 §3.5.2).
#[derive(Clone, Copy, PartialEq)]
enum OpKind {
    Add,
    Replace,
    Remove,
}

// ------------------------------------------------------- valeurs JSON -> typées

fn expect_str(v: &Value, attr: &str) -> Result<String, DirectoryError> {
    v.as_str()
        .map(str::to_string)
        .ok_or_else(|| DirectoryError::Invalid(format!("{attr} : chaîne attendue")))
}

fn expect_bool(v: &Value, attr: &str) -> Result<bool, DirectoryError> {
    v.as_bool()
        .ok_or_else(|| DirectoryError::Invalid(format!("{attr} : booléen attendu")))
}

fn expect_uuid(v: &Value, attr: &str) -> Result<Uuid, DirectoryError> {
    Uuid::parse_str(&expect_str(v, attr)?)
        .map_err(|_| DirectoryError::Invalid(format!("{attr} : UUID attendu")))
}

/// `null` ≡ non assigné (RFC 7643 §2.5) : une valeur NULL efface l'attribut.
fn opt_str(v: &Value, attr: &str) -> Result<Option<String>, DirectoryError> {
    match v {
        Value::Null => Ok(None),
        _ => Ok(Some(expect_str(v, attr)?)),
    }
}

fn parse_name(value: &Value) -> Result<Name, DirectoryError> {
    let mut slot: Option<Name> = None;
    merge_name(&mut slot, value)?;
    Ok(slot.unwrap_or(Name {
        formatted: None,
        family_name: None,
        given_name: None,
    }))
}

/// Fusionne les sous-attributs `name` fournis dans l'existant (sémantique
/// `add` d'un objet complexe, RFC 7644 §3.5.2).
fn merge_name(name: &mut Option<Name>, value: &Value) -> Result<(), DirectoryError> {
    let Value::Object(map) = value else {
        return Err(DirectoryError::Invalid("name : objet attendu".into()));
    };
    for (key, v) in map {
        let field = match key.to_ascii_lowercase().as_str() {
            "formatted" => "formatted",
            "familyname" => "familyname",
            "givenname" => "givenname",
            other => {
                return Err(DirectoryError::Invalid(format!(
                    "name.{other} : sous-attribut inconnu"
                )))
            }
        };
        set_name_field(name, field, opt_str(v, "name")?);
    }
    Ok(())
}

fn set_name_field(name: &mut Option<Name>, field: &str, v: Option<String>) {
    let n = name.get_or_insert_with(|| Name {
        formatted: None,
        family_name: None,
        given_name: None,
    });
    match field {
        "formatted" => n.formatted = v,
        "familyname" => n.family_name = v,
        _ => n.given_name = v,
    }
}

/// Analyse un tableau d'emails (ou un objet unique, ou `null` → vide).
fn parse_emails(value: &Value) -> Result<Vec<Email>, DirectoryError> {
    let items: Vec<&Value> = match value {
        Value::Array(items) => items.iter().collect(),
        Value::Object(_) => vec![value],
        Value::Null => return Ok(vec![]),
        _ => return Err(DirectoryError::Invalid("emails : tableau attendu".into())),
    };
    items.iter().map(|v| parse_one_email(v)).collect()
}

fn parse_one_email(value: &Value) -> Result<Email, DirectoryError> {
    let mut email = Email {
        value: String::new(),
        email_type: None,
        primary: None,
    };
    merge_email_value(&mut email, value)?;
    if email.value.is_empty() {
        return Err(DirectoryError::Invalid("emails.value est requis".into()));
    }
    Ok(email)
}

/// Fusionne les champs fournis d'un objet email dans l'existant.
fn merge_email_value(email: &mut Email, value: &Value) -> Result<(), DirectoryError> {
    let Value::Object(map) = value else {
        return Err(DirectoryError::Invalid("emails : objet attendu".into()));
    };
    for (key, v) in map {
        match key.to_ascii_lowercase().as_str() {
            "value" => email.value = expect_str(v, "emails.value")?,
            "type" => email.email_type = opt_str(v, "emails.type")?,
            "primary" => email.primary = Some(expect_bool(v, "emails.primary")?),
            other => {
                return Err(DirectoryError::Invalid(format!(
                    "emails.{other} : sous-attribut inconnu"
                )))
            }
        }
    }
    Ok(())
}

/// Écrase la sous-valeur `sub` d'un email (avec ou sans filtre).
fn set_email_sub(email: &mut Email, sub: &str, value: &Value) -> Result<(), DirectoryError> {
    match sub {
        "value" => email.value = expect_str(value, "emails.value")?,
        "type" => email.email_type = opt_str(value, "emails.type")?,
        "primary" => email.primary = Some(expect_bool(value, "emails.primary")?),
        other => {
            return Err(DirectoryError::Invalid(format!(
                "emails.{other} : sous-attribut inconnu"
            )))
        }
    }
    Ok(())
}

/// Valeur d'un champ d'un élément `emails`, pour évaluer un filtre de valeur.
fn email_field(email: &Email, attr: &str) -> Option<ScimValue> {
    match attr {
        "value" => Some(ScimValue::Str(email.value.clone())),
        "type" => email.email_type.clone().map(ScimValue::Str),
        "primary" => email.primary.map(ScimValue::Bool),
        _ => None,
    }
}

/// `eq` sur les attributs `caseIgnore` (RFC 7643 §2.2) : chaînes comparées
/// sans la casse.
fn scim_eq(a: &ScimValue, b: &ScimValue) -> bool {
    match (a, b) {
        (ScimValue::Str(x), ScimValue::Str(y)) => x.eq_ignore_ascii_case(y),
        (ScimValue::Bool(x), ScimValue::Bool(y)) => x == y,
        (ScimValue::Number(x), ScimValue::Number(y)) => x == y,
        _ => false,
    }
}

fn scim_co(a: &ScimValue, b: &ScimValue) -> bool {
    match (a, b) {
        (ScimValue::Str(x), ScimValue::Str(y)) => x.to_lowercase().contains(&y.to_lowercase()),
        _ => false,
    }
}

fn scim_sw(a: &ScimValue, b: &ScimValue) -> bool {
    match (a, b) {
        (ScimValue::Str(x), ScimValue::Str(y)) => {
            x.to_lowercase().starts_with(&y.to_lowercase())
        }
        _ => false,
    }
}

/// Évalue un filtre de valeur sur UN élément d'emails (RFC 7644 §3.5.2 :
/// `emails[type eq "work"]` cible le même élément pour toutes les
/// conditions du filtre).
fn eval_email_filter(email: &Email, filter: &ScimFilter) -> bool {
    match filter {
        ScimFilter::Eq(p, v) => {
            email_field(email, &p.attr).is_some_and(|f| scim_eq(&f, v))
        }
        ScimFilter::Co(p, v) => email_field(email, &p.attr).is_some_and(|f| scim_co(&f, v)),
        ScimFilter::Sw(p, v) => email_field(email, &p.attr).is_some_and(|f| scim_sw(&f, v)),
        ScimFilter::And(a, b) => eval_email_filter(email, a) && eval_email_filter(email, b),
        ScimFilter::Or(a, b) => eval_email_filter(email, a) || eval_email_filter(email, b),
    }
}

/// Filtre de valeur sur `members` : seul `value` (l'UUID du membre) est
/// filtrable ; les autres attributs sont recalculés à la lecture.
fn eval_member_filter(member: Uuid, filter: &ScimFilter) -> Result<bool, DirectoryError> {
    let compare = |p: &AttrPath, v: &ScimValue, f: &dyn Fn(&str, &str) -> bool| -> Result<bool, DirectoryError> {
        if p.attr != "value" || p.sub_attr.is_some() {
            return Err(DirectoryError::Invalid(
                "seul members[value eq \"<uuid>\"] est filtrable".into(),
            ));
        }
        match v {
            ScimValue::Str(s) => Ok(f(&member.to_string(), s)),
            _ => Ok(false),
        }
    };
    match filter {
        ScimFilter::Eq(p, v) => compare(p, v, &|a, b| a.eq_ignore_ascii_case(b)),
        ScimFilter::Co(p, v) => compare(p, v, &|a, b| a.to_lowercase().contains(&b.to_lowercase())),
        ScimFilter::Sw(p, v) => compare(p, v, &|a, b| a.to_lowercase().starts_with(&b.to_lowercase())),
        ScimFilter::And(a, b) => Ok(eval_member_filter(member, a)? && eval_member_filter(member, b)?),
        ScimFilter::Or(a, b) => Ok(eval_member_filter(member, a)? || eval_member_filter(member, b)?),
    }
}

/// Analyse un tableau de `members` (objet unique accepté). `display`/`$ref`
/// sont ignorés à l'écriture et recalculés à la lecture.
fn parse_members(value: &Value) -> Result<Vec<Uuid>, DirectoryError> {
    let items: Vec<&Value> = match value {
        Value::Array(items) => items.iter().collect(),
        Value::Object(_) => vec![value],
        Value::Null => return Ok(vec![]),
        _ => return Err(DirectoryError::Invalid("members : tableau attendu".into())),
    };
    items
        .iter()
        .map(|v| {
            let Value::Object(map) = v else {
                return Err(DirectoryError::Invalid(
                    "members : objet {\"value\": uuid} attendu".into(),
                ));
            };
            let Some(val) = map.get("value") else {
                return Err(DirectoryError::Invalid("members.value est requis".into()));
            };
            expect_uuid(val, "members.value")
        })
        .collect()
}

/// Dédoublonne en conservant l'ordre.
fn dedup_members(members: Vec<Uuid>) -> Vec<Uuid> {
    let mut seen = HashSet::new();
    members.into_iter().filter(|u| seen.insert(*u)).collect()
}

fn invalid(msg: &str) -> DirectoryError {
    DirectoryError::Invalid(msg.into())
}

// ---------------------------------------------------------------------------
// M6 : audit. Chaque écriture journalise son événement DANS LA MÊME
// TRANSACTION que l'écriture : un échec roule les deux back ensemble.
// Aucune donnée secrète ne transite par l'audit (invariant sécurité
// SPEC.md) : ni mot de passe, ni hash, ni rien qui en dérive.
// ---------------------------------------------------------------------------

/// Insère une entrée d'audit d'écriture dans la transaction ouverte.
/// Source `scim`, actor `scim-client` : la vue SCIM est le seul auteur
/// d'écritures (l'annuaire LDAP est en lecture seule, invariant SPEC.md),
/// le Core n'a donc pas besoin qu'on lui passe l'auteur.
async fn audit_write(
    tx: &mut PgConnection,
    action: &str,
    resource_type: &str,
    resource_id: Uuid,
    detail: Option<Value>,
) -> Result<(), DirectoryError> {
    sqlx::query(
        "INSERT INTO audit_log (source, actor, action, resource_type, resource_id, detail) \
         VALUES ('scim', 'scim-client', $1, $2, $3, $4)",
    )
    .bind(action)
    .bind(resource_type)
    .bind(resource_id)
    .bind(detail.map(Json))
    .execute(&mut *tx)
    .await?;
    Ok(())
}

// ------------------------------------------------------------- PATCH : états

/// État modifiable d'une ligne `users`, chargé sous verrou `FOR UPDATE`,
/// modifié en mémoire par les `PatchOp`, puis réécrit en une seule fois :
/// c'est ce qui rend le PATCH atomique.
struct UserState {
    external_id: Option<String>,
    user_name: String,
    name: Option<Name>,
    display_name: Option<String>,
    emails: Vec<Email>,
    active: bool,
    password_hash: Option<String>,
    employee_number: Option<String>,
    department: Option<String>,
    manager_id: Option<Uuid>,
}

impl UserState {
    fn from_row(row: &PgRow) -> Self {
        let (formatted, family, given) = (
            row.get::<Option<String>, _>("formatted_name"),
            row.get::<Option<String>, _>("family_name"),
            row.get::<Option<String>, _>("given_name"),
        );
        let name = if formatted.is_none() && family.is_none() && given.is_none() {
            None
        } else {
            Some(Name {
                formatted,
                family_name: family,
                given_name: given,
            })
        };
        Self {
            external_id: row.get("external_id"),
            user_name: row.get("user_name"),
            name,
            display_name: row.get("display_name"),
            emails: row.get::<Json<Vec<Email>>, _>("emails").0,
            active: row.get("active"),
            password_hash: row.get("password_hash"),
            employee_number: row.get("employee_number"),
            department: row.get("department"),
            manager_id: row.get("manager_id"),
        }
    }

    /// Écrit l'état final (une seule requête, dans la transaction ouverte).
    async fn write(&self, tx: &mut PgConnection, id: Uuid) -> Result<(), DirectoryError> {
        let (formatted, family, given) = name_parts(&self.name);
        let result = sqlx::query(
            "UPDATE users SET external_id = $1, user_name = $2, formatted_name = $3, \
             family_name = $4, given_name = $5, display_name = $6, emails = $7, active = $8, \
             password_hash = $9, employee_number = $10, department = $11, manager_id = $12, \
             updated_at = now() WHERE id = $13",
        )
        .bind(&self.external_id)
        .bind(&self.user_name)
        .bind(&formatted)
        .bind(&family)
        .bind(&given)
        .bind(&self.display_name)
        .bind(Json(&self.emails))
        .bind(self.active)
        .bind(&self.password_hash)
        .bind(&self.employee_number)
        .bind(&self.department)
        .bind(self.manager_id)
        .bind(id)
        .execute(&mut *tx)
        .await;
        match result {
            Ok(r) if r.rows_affected() == 0 => Err(DirectoryError::NotFound),
            Ok(_) => Ok(()),
            Err(e) => Err(map_write_error(e)),
        }
    }
}

/// État modifiable d'une ligne `groups` + ses membres.
struct GroupState {
    external_id: Option<String>,
    display_name: String,
    members: Vec<Uuid>,
}

impl GroupState {
    /// Écrit l'état final : ligne du groupe, puis membership exacte
    /// (suppression totale puis réinsertion dédoublonnée).
    async fn write(&self, tx: &mut PgConnection, id: Uuid) -> Result<(), DirectoryError> {
        let result = sqlx::query(
            "UPDATE groups SET external_id = $1, display_name = $2, updated_at = now() \
             WHERE id = $3",
        )
        .bind(&self.external_id)
        .bind(&self.display_name)
        .bind(id)
        .execute(&mut *tx)
        .await;
        match result {
            Ok(r) if r.rows_affected() == 0 => return Err(DirectoryError::NotFound),
            Ok(_) => {}
            Err(e) => return Err(map_write_error(e)),
        }
        sqlx::query("DELETE FROM memberships WHERE group_id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        for user_id in &self.members {
            sqlx::query("INSERT INTO memberships (group_id, user_id) VALUES ($1, $2)")
                .bind(id)
                .bind(user_id)
                .execute(&mut *tx)
                .await
                .map_err(map_write_error)?;
        }
        Ok(())
    }
}

// --------------------------------------------------------- PATCH : opérations

/// Refuse un `sub_attr` là où il n'a pas de sens (`userName`, `active`...).
fn no_sub_attr(p: &AttrPath, attr: &str) -> Result<(), DirectoryError> {
    if p.sub_attr.is_some() {
        return Err(invalid(&format!("{attr} : sous-attribut non supporté")));
    }
    Ok(())
}

fn apply_user_op(state: &mut UserState, op: &PatchOp) -> Result<(), DirectoryError> {
    match op {
        // Sans path : la valeur est un objet partiel ; `add` fusionne les
        // attributs fournis, `replace` les remplace, `remove` est invalide.
        PatchOp::Add { path: None, value } => merge_user_object(state, value, OpKind::Add),
        PatchOp::Replace { path: None, value } => {
            merge_user_object(state, value, OpKind::Replace)
        }
        PatchOp::Remove { path: None } => Err(invalid(
            "remove sans path est invalide (RFC 7644 §3.5.2)",
        )),
        PatchOp::Add { path: Some(p), value } => apply_user_path(state, p, value, OpKind::Add),
        PatchOp::Replace { path: Some(p), value } => {
            apply_user_path(state, p, value, OpKind::Replace)
        }
        PatchOp::Remove { path: Some(p) } => {
            apply_user_path(state, p, &Value::Null, OpKind::Remove)
        }
    }
}

/// Fusion (add) ou remplacement (replace) des attributs d'un objet partiel.
fn merge_user_object(
    state: &mut UserState,
    value: &Value,
    mode: OpKind,
) -> Result<(), DirectoryError> {
    let Value::Object(map) = value else {
        return Err(invalid("sans path, la valeur doit être un objet partiel"));
    };
    for (key, v) in map {
        match key.to_ascii_lowercase().as_str() {
            // Gérés par le serveur : ignorés dans un objet partiel.
            "schemas" | "meta" => {}
            "id" => return Err(invalid("id est immuable")),
            "groups" => return Err(invalid("User.groups est en lecture seule (invariant)")),
            "username" => state.user_name = expect_str(v, "userName")?,
            "externalid" => state.external_id = opt_str(v, "externalId")?,
            "displayname" => state.display_name = opt_str(v, "displayName")?,
            "active" => state.active = expect_bool(v, "active")?,
            "password" => state.password_hash = Some(hash_password(&expect_str(v, "password")?)?),
            "name" => match mode {
                OpKind::Add => merge_name(&mut state.name, v)?,
                _ => state.name = Some(parse_name(v)?),
            },
            "emails" => match mode {
                OpKind::Add => state.emails.extend(parse_emails(v)?),
                _ => state.emails = parse_emails(v)?,
            },
            "employeenumber" => state.employee_number = opt_str(v, "employeeNumber")?,
            "department" => state.department = opt_str(v, "department")?,
            "manager" => state.manager_id = opt_manager(v)?,
            "urn:ietf:params:scim:schemas:extension:enterprise:2.0:user" => {
                merge_enterprise(state, v)?
            }
            other => return Err(invalid(&format!("attribut inconnu : {other}"))),
        }
    }
    Ok(())
}

fn merge_enterprise(state: &mut UserState, value: &Value) -> Result<(), DirectoryError> {
    let Value::Object(map) = value else {
        return Err(invalid("extension enterprise : objet attendu"));
    };
    for (key, v) in map {
        match key.to_ascii_lowercase().as_str() {
            "employeenumber" => state.employee_number = opt_str(v, "employeeNumber")?,
            "department" => state.department = opt_str(v, "department")?,
            "manager" => state.manager_id = opt_manager(v)?,
            other => return Err(invalid(&format!("attribut inconnu : {other}"))),
        }
    }
    Ok(())
}

fn opt_manager(v: &Value) -> Result<Option<Uuid>, DirectoryError> {
    if v.is_null() {
        return Ok(None);
    }
    Ok(Some(parse_manager(v)?))
}

/// `manager` : objet `{"value": uuid, ...}` ou UUID en chaîne.
fn parse_manager(v: &Value) -> Result<Uuid, DirectoryError> {
    match v {
        Value::String(_) => expect_uuid(v, "manager.value"),
        Value::Object(map) => match map.get("value") {
            Some(val) => expect_uuid(val, "manager.value"),
            None => Err(invalid("manager : objet avec « value » attendu")),
        },
        _ => Err(invalid("manager : objet avec « value » attendu")),
    }
}

fn apply_user_path(
    state: &mut UserState,
    p: &AttrPath,
    value: &Value,
    kind: OpKind,
) -> Result<(), DirectoryError> {
    if p.value_filter.is_some() && p.attr != "emails" {
        return Err(invalid(&format!(
            "filtre de valeur non supporté sur « {} »",
            p.attr
        )));
    }
    match p.attr.as_str() {
        "groups" => Err(invalid("User.groups est en lecture seule (invariant)")),
        "id" | "meta" => Err(invalid(&format!("{} est immuable", p.attr))),
        "username" => {
            no_sub_attr(p, "userName")?;
            match kind {
                // `userName` est requis (RFC 7643 §7) : pas de remove.
                OpKind::Remove => Err(invalid("userName est requis et ne peut être supprimé")),
                _ => {
                    state.user_name = expect_str(value, "userName")?;
                    Ok(())
                }
            }
        }
        "active" => {
            no_sub_attr(p, "active")?;
            match kind {
                OpKind::Remove => Err(invalid("active ne peut être supprimé")),
                _ => {
                    state.active = expect_bool(value, "active")?;
                    Ok(())
                }
            }
        }
        "externalid" | "displayname" | "employeenumber" | "department" => {
            no_sub_attr(p, &p.attr)?;
            let slot = match p.attr.as_str() {
                "externalid" => &mut state.external_id,
                "displayname" => &mut state.display_name,
                "employeenumber" => &mut state.employee_number,
                _ => &mut state.department,
            };
            *slot = match kind {
                OpKind::Remove => None,
                _ => opt_str(value, &p.attr)?,
            };
            Ok(())
        }
        "password" => {
            no_sub_attr(p, "password")?;
            // Haché à l'écriture, jamais relu : le hash seul est persisté.
            state.password_hash = match kind {
                OpKind::Remove => None,
                _ => Some(hash_password(&expect_str(value, "password")?)?),
            };
            Ok(())
        }
        "name" => apply_name_path(state, p, value, kind),
        "manager" => apply_manager_path(state, p, value, kind),
        "emails" => apply_emails_path(state, p, value, kind),
        other => Err(invalid(&format!("attribut inconnu : {other}"))),
    }
}

fn apply_name_path(
    state: &mut UserState,
    p: &AttrPath,
    value: &Value,
    kind: OpKind,
) -> Result<(), DirectoryError> {
    match p.sub_attr.as_deref() {
        None => match kind {
            OpKind::Remove => {
                state.name = None;
                Ok(())
            }
            OpKind::Add => merge_name(&mut state.name, value),
            OpKind::Replace => {
                state.name = Some(parse_name(value)?);
                Ok(())
            }
        },
        Some(sub @ ("formatted" | "familyname" | "givenname")) => {
            match kind {
                OpKind::Remove => set_name_field(&mut state.name, sub, None),
                _ => set_name_field(
                    &mut state.name,
                    sub,
                    Some(expect_str(value, "name")?),
                ),
            }
            Ok(())
        }
        Some(other) => Err(invalid(&format!("name.{other} : sous-attribut inconnu"))),
    }
}

fn apply_manager_path(
    state: &mut UserState,
    p: &AttrPath,
    value: &Value,
    kind: OpKind,
) -> Result<(), DirectoryError> {
    match p.sub_attr.as_deref() {
        None => {
            state.manager_id = match kind {
                OpKind::Remove => None,
                _ => opt_manager(value)?,
            };
            Ok(())
        }
        Some("value") => {
            state.manager_id = match kind {
                OpKind::Remove => None,
                _ => Some(expect_uuid(value, "manager.value")?),
            };
            Ok(())
        }
        // `display` est recalculé à la lecture (user_name du manager).
        Some("display") => Err(invalid("manager.display est recalculé à la lecture")),
        Some(other) => Err(invalid(&format!("manager.{other} : sous-attribut inconnu"))),
    }
}

/// `emails`, `emails[...]`, `emails[...].value` : sémantique multi-valuée de
/// la RFC 7644 §3.5.2, évaluée sur les éléments matchant le filtre de valeur.
fn apply_emails_path(
    state: &mut UserState,
    p: &AttrPath,
    value: &Value,
    kind: OpKind,
) -> Result<(), DirectoryError> {
    let Some(filter) = &p.value_filter else {
        // Pas de filtre : le tableau entier.
        match kind {
            OpKind::Remove => state.emails.clear(),
            OpKind::Add => state.emails.extend(parse_emails(value)?),
            OpKind::Replace => state.emails = parse_emails(value)?,
        }
        return Ok(());
    };
    match kind {
        OpKind::Remove => match p.sub_attr.as_deref() {
            // `value` est le contenu de l'email : le retirer retire l'élément.
            None | Some("value") => {
                state.emails.retain(|e| !eval_email_filter(e, filter));
                Ok(())
            }
            Some("type") => {
                for e in &mut state.emails {
                    if eval_email_filter(e, filter) {
                        e.email_type = None;
                    }
                }
                Ok(())
            }
            Some("primary") => {
                for e in &mut state.emails {
                    if eval_email_filter(e, filter) {
                        e.primary = None;
                    }
                }
                Ok(())
            }
            Some(other) => Err(invalid(&format!("emails.{other} : sous-attribut inconnu"))),
        },
        OpKind::Add | OpKind::Replace => match p.sub_attr.as_deref() {
            None => {
                match value {
                    // Tableau : les éléments matchants sont remplacés par
                    // le contenu fourni.
                    Value::Array(_) => {
                        let provided = parse_emails(value)?;
                        state.emails.retain(|e| !eval_email_filter(e, filter));
                        state.emails.extend(provided);
                    }
                    // Objet : fusion dans chaque élément matchant ; s'il
                    // n'en existe aucun, l'objet devient un nouvel email.
                    Value::Object(_) => {
                        let mut matched = false;
                        for e in &mut state.emails {
                            if eval_email_filter(e, filter) {
                                merge_email_value(e, value)?;
                                matched = true;
                            }
                        }
                        if !matched {
                            let mut e = Email {
                                value: String::new(),
                                email_type: None,
                                primary: None,
                            };
                            merge_email_value(&mut e, value)?;
                            if e.value.is_empty() {
                                return Err(invalid("emails.value est requis"));
                            }
                            state.emails.push(e);
                        }
                    }
                    _ => return Err(invalid("emails : tableau ou objet attendu")),
                }
                Ok(())
            }
            Some(sub) => {
                let matched: Vec<usize> = state
                    .emails
                    .iter()
                    .enumerate()
                    .filter(|(_, e)| eval_email_filter(e, filter))
                    .map(|(i, _)| i)
                    .collect();
                if matched.is_empty() {
                    return Err(invalid("aucun email ne correspond au filtre"));
                }
                for i in matched {
                    set_email_sub(&mut state.emails[i], sub, value)?;
                }
                Ok(())
            }
        },
    }
}

fn apply_group_op(state: &mut GroupState, op: &PatchOp) -> Result<(), DirectoryError> {
    match op {
        PatchOp::Add { path: None, value } => merge_group_object(state, value, OpKind::Add),
        PatchOp::Replace { path: None, value } => {
            merge_group_object(state, value, OpKind::Replace)
        }
        PatchOp::Remove { path: None } => Err(invalid(
            "remove sans path est invalide (RFC 7644 §3.5.2)",
        )),
        PatchOp::Add { path: Some(p), value } => apply_group_path(state, p, value, OpKind::Add),
        PatchOp::Replace { path: Some(p), value } => {
            apply_group_path(state, p, value, OpKind::Replace)
        }
        PatchOp::Remove { path: Some(p) } => {
            apply_group_path(state, p, &Value::Null, OpKind::Remove)
        }
    }
}

fn merge_group_object(
    state: &mut GroupState,
    value: &Value,
    mode: OpKind,
) -> Result<(), DirectoryError> {
    let Value::Object(map) = value else {
        return Err(invalid("sans path, la valeur doit être un objet partiel"));
    };
    for (key, v) in map {
        match key.to_ascii_lowercase().as_str() {
            "schemas" | "meta" => {}
            "id" => return Err(invalid("id est immuable")),
            "displayname" => state.display_name = expect_str(v, "displayName")?,
            "externalid" => state.external_id = opt_str(v, "externalId")?,
            "members" => match mode {
                OpKind::Add => {
                    let add = parse_members(v)?;
                    state.members =
                        dedup_members(state.members.iter().chain(&add).copied().collect());
                }
                _ => state.members = dedup_members(parse_members(v)?),
            },
            other => return Err(invalid(&format!("attribut inconnu : {other}"))),
        }
    }
    Ok(())
}

fn apply_group_path(
    state: &mut GroupState,
    p: &AttrPath,
    value: &Value,
    kind: OpKind,
) -> Result<(), DirectoryError> {
    if p.value_filter.is_some() && p.attr != "members" {
        return Err(invalid(&format!(
            "filtre de valeur non supporté sur « {} »",
            p.attr
        )));
    }
    match p.attr.as_str() {
        "id" | "meta" => Err(invalid(&format!("{} est immuable", p.attr))),
        "displayname" => {
            no_sub_attr(p, "displayName")?;
            match kind {
                // `displayName` est requis : c'est le RDN LDAP (invariant).
                OpKind::Remove => Err(invalid("displayName est requis (RDN LDAP)")),
                _ => {
                    state.display_name = expect_str(value, "displayName")?;
                    Ok(())
                }
            }
        }
        "externalid" => {
            no_sub_attr(p, "externalId")?;
            state.external_id = match kind {
                OpKind::Remove => None,
                _ => opt_str(value, "externalId")?,
            };
            Ok(())
        }
        "members" => apply_members_path(state, p, value, kind),
        other => Err(invalid(&format!("attribut inconnu : {other}"))),
    }
}

fn apply_members_path(
    state: &mut GroupState,
    p: &AttrPath,
    value: &Value,
    kind: OpKind,
) -> Result<(), DirectoryError> {
    match &p.value_filter {
        // Sans filtre : le tableau entier (add dédoublonne, replace remplace,
        // remove vide).
        None => {
            match kind {
                OpKind::Remove => state.members.clear(),
                OpKind::Add => {
                    let add = dedup_members(parse_members(value)?);
                    state.members =
                        dedup_members(state.members.iter().chain(&add).copied().collect());
                }
                OpKind::Replace => state.members = dedup_members(parse_members(value)?),
            }
            Ok(())
        }
        Some(filter) => match kind {
            // remove : retire les membres matchant members[value eq "..."].
            OpKind::Remove => {
                let mut kept = Vec::new();
                for m in state.members.clone() {
                    if !eval_member_filter(m, filter)? {
                        kept.push(m);
                    }
                }
                state.members = kept;
                Ok(())
            }
            // replace : remplace les membres matchants par la valeur fournie.
            OpKind::Replace => {
                let mut kept = Vec::new();
                for m in state.members.clone() {
                    if !eval_member_filter(m, filter)? {
                        kept.push(m);
                    }
                }
                kept.extend(parse_members(value)?);
                state.members = dedup_members(kept);
                Ok(())
            }
            OpKind::Add => Err(invalid("add avec filtre non supporté sur members")),
        },
    }
}

/// Lie les valeurs d'un filtre compilé à une requête, dans l'ordre des
/// placeholders `$N` générés par le compilateur.
fn bind_all<'q>(
    mut query: sqlx::query::Query<'q, sqlx::Postgres, sqlx::postgres::PgArguments>,
    binds: &'q [crate::filter::SqlBind],
) -> sqlx::query::Query<'q, sqlx::Postgres, sqlx::postgres::PgArguments> {
    for bind in binds {
        query = match bind {
            crate::filter::SqlBind::Text(value) => query.bind(value),
            crate::filter::SqlBind::Bool(value) => query.bind(value),
        };
    }
    query
}

pub struct PgDirectory {
    pool: PgPool,
}

impl PgDirectory {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Journalise une tentative de bind (source `ldap`, M6). L'actor est le
    /// userName tenté : le Core ne connaît pas le DN, la vue LDAP calcule
    /// le userName depuis le DN avant de l'appeler. `resource_type` est
    /// 'user' quand la cible existe, NULL sinon (un simple INSERT est
    /// atomique en soi). Le mot de passe n'y transite jamais.
    async fn audit_bind(
        &self,
        actor: &str,
        success: bool,
        resource_id: Option<Uuid>,
    ) -> Result<(), DirectoryError> {
        sqlx::query(
            "INSERT INTO audit_log (source, actor, action, resource_type, resource_id, detail) \
             VALUES ('ldap', $1, $2, \
                     CASE WHEN $3::uuid IS NULL THEN NULL ELSE 'user' END, $3, NULL)",
        )
        .bind(actor)
        .bind(if success { "bind_success" } else { "bind_failure" })
        .bind(resource_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Vérifie un simple bind SANS écrire l'audit : renvoie l'utilisateur
    /// (`Some` si succès) et l'id visé quand il existe. Mêmes issues que
    /// [`Directory::verify_bind`] (rien n'est divulgué au client) ;
    /// l'audit interne, lui, sait qui a été visé.
    async fn check_bind(
        &self,
        user_name: &str,
        password: &str,
    ) -> Result<(Option<User>, Option<Uuid>), DirectoryError> {
        // Mot de passe vide : refusé sans consultation de la base.
        if password.is_empty() {
            return Ok((None, None));
        }
        // Une seule requête : utilisateur (insensible à la casse) + état +
        // hash. Toutes les issues suivantes renvoient le même `None` sans
        // distinction : utilisateur inconnu, compte inactif, hash absent,
        // hash illisible ou mot de passe erroné — rien n'est divulgué.
        let row = sqlx::query(
            "SELECT id, active, password_hash FROM users \
             WHERE lower(user_name) = lower($1)",
        )
        .bind(user_name)
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok((None, None));
        };
        let id: Uuid = row.get("id");
        let hash: Option<String> = row.get("password_hash");
        let verified = match hash.as_deref().and_then(|h| PasswordHash::new(h).ok()) {
            Some(parsed) => {
                row.get::<bool, _>("active")
                    && Argon2::default()
                        .verify_password(password.as_bytes(), &parsed)
                        .is_ok()
            }
            None => false,
        };
        if !verified {
            return Ok((None, Some(id)));
        }
        Ok((self.get_user(id).await?, Some(id)))
    }

    /// `User.groups` des utilisateurs d'une page, en une requête groupée.
    /// Un attribut multi-valué omis signifierait « non assigné » (RFC 7643
    /// §2.5) : les listes doivent donc charger les références réelles.
    async fn groups_for_users(
        &self,
        ids: &[Uuid],
    ) -> Result<HashMap<Uuid, Vec<GroupRef>>, DirectoryError> {
        let mut map: HashMap<Uuid, Vec<GroupRef>> = ids.iter().map(|id| (*id, vec![])).collect();
        if ids.is_empty() {
            return Ok(map);
        }
        let rows = sqlx::query(
            "SELECT m.user_id, g.id, g.display_name \
             FROM memberships m JOIN groups g ON g.id = m.group_id \
             WHERE m.user_id = ANY($1) ORDER BY g.display_name",
        )
        .bind(ids)
        .fetch_all(&self.pool)
        .await?;
        for r in &rows {
            map.entry(r.get("user_id")).or_default().push(GroupRef {
                value: r.get("id"),
                display: Some(r.get("display_name")),
                ref_: None,
            });
        }
        Ok(map)
    }

    /// `Group.members` des groupes d'une page, en une requête groupée
    /// (même raison que [`Self::groups_for_users`]).
    async fn members_for_groups(
        &self,
        ids: &[Uuid],
    ) -> Result<HashMap<Uuid, Vec<MemberRef>>, DirectoryError> {
        let mut map: HashMap<Uuid, Vec<MemberRef>> = ids.iter().map(|id| (*id, vec![])).collect();
        if ids.is_empty() {
            return Ok(map);
        }
        let rows = sqlx::query(
            "SELECT m.group_id, u.id, u.user_name \
             FROM memberships m JOIN users u ON u.id = m.user_id \
             WHERE m.group_id = ANY($1) ORDER BY u.user_name",
        )
        .bind(ids)
        .fetch_all(&self.pool)
        .await?;
        for r in &rows {
            map.entry(r.get("group_id")).or_default().push(MemberRef {
                value: r.get("id"),
                display: Some(r.get("user_name")),
                ref_: None,
            });
        }
        Ok(map)
    }
}

#[async_trait::async_trait]
impl Directory for PgDirectory {
    async fn list_users(&self, page: PageReq) -> Result<Page<User>, DirectoryError> {
        let (limit, offset) = page_bounds(page);

        let (total,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM users")
            .fetch_one(&self.pool)
            .await?;

        let rows = sqlx::query(&format!(
            "SELECT {USER_COLUMNS} FROM users u \
             LEFT JOIN users m ON m.id = u.manager_id \
             ORDER BY u.user_name LIMIT $1 OFFSET $2"
        ))
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await?;

        let ids: Vec<Uuid> = rows.iter().map(|r| r.get("id")).collect();
        let groups = self.groups_for_users(&ids).await?;

        Ok(Page {
            total_results: total,
            items: rows
                .iter()
                .map(|r| user_from_row(r, groups.get(&r.get::<Uuid, _>("id")).cloned().unwrap_or_default()))
                .collect(),
        })
    }

    /// Liste les utilisateurs selon un filtre compilé (paramètres liés
    /// uniquement, clause issue de la liste blanche du compilateur).
    async fn list_users_filtered(
        &self,
        filter: &ScimFilter,
        page: PageReq,
    ) -> Result<Page<User>, DirectoryError> {
        let (limit, offset) = page_bounds(page);

        let mut binds = Vec::new();
        let clause = crate::filter::compile_user_filter(filter, &mut binds)?;

        let count_row = bind_all(
            sqlx::query(&format!("SELECT COUNT(*) FROM users u WHERE {clause}")),
            &binds,
        )
        .fetch_one(&self.pool)
        .await?;
        let total: i64 = count_row.get(0);

        let rows = bind_all(
            sqlx::query(&format!(
                "SELECT {USER_COLUMNS} FROM users u \
                 LEFT JOIN users m ON m.id = u.manager_id \
                 WHERE {clause} \
                 ORDER BY u.user_name LIMIT ${} OFFSET ${}"
                , binds.len() + 1, binds.len() + 2
            )),
            &binds,
        )
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await?;

        let ids: Vec<Uuid> = rows.iter().map(|r| r.get("id")).collect();
        let groups = self.groups_for_users(&ids).await?;

        Ok(Page {
            total_results: total,
            items: rows
                .iter()
                .map(|r| {
                    user_from_row(
                        r,
                        groups.get(&r.get::<Uuid, _>("id")).cloned().unwrap_or_default(),
                    )
                })
                .collect(),
        })
    }

    async fn list_groups_filtered(
        &self,
        filter: &ScimFilter,
        page: PageReq,
    ) -> Result<Page<Group>, DirectoryError> {
        let (limit, offset) = page_bounds(page);

        let mut binds = Vec::new();
        let clause = crate::filter::compile_group_filter(filter, &mut binds)?;

        let count_row = bind_all(
            sqlx::query(&format!("SELECT COUNT(*) FROM groups g WHERE {clause}")),
            &binds,
        )
        .fetch_one(&self.pool)
        .await?;
        let total: i64 = count_row.get(0);

        let rows = bind_all(
            sqlx::query(&format!(
                "SELECT id, external_id, display_name, created_at, updated_at \
                 FROM groups g WHERE {clause} \
                 ORDER BY g.display_name LIMIT ${} OFFSET ${}"
                , binds.len() + 1, binds.len() + 2
            )),
            &binds,
        )
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await?;

        let ids: Vec<Uuid> = rows.iter().map(|r| r.get("id")).collect();
        let members = self.members_for_groups(&ids).await?;

        Ok(Page {
            total_results: total,
            items: rows
                .iter()
                .map(|r| {
                    group_from_row(
                        r,
                        members.get(&r.get::<Uuid, _>("id")).cloned().unwrap_or_default(),
                    )
                })
                .collect(),
        })
    }

    async fn get_user(&self, id: Uuid) -> Result<Option<User>, DirectoryError> {
        let row = sqlx::query(&format!(
            "SELECT {USER_COLUMNS} FROM users u \
             LEFT JOIN users m ON m.id = u.manager_id \
             WHERE u.id = $1"
        ))
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;

        let Some(row) = row else {
            return Ok(None);
        };

        // User.groups : lecture seule, dérivée de Group.members (invariant).
        let groups = sqlx::query(
            "SELECT g.id, g.display_name \
             FROM memberships m JOIN groups g ON g.id = m.group_id \
             WHERE m.user_id = $1 ORDER BY g.display_name",
        )
        .bind(id)
        .fetch_all(&self.pool)
        .await?;
        let groups: Vec<GroupRef> = groups
            .iter()
            .map(|r| GroupRef {
                value: r.get("id"),
                display: Some(r.get("display_name")),
                ref_: None,
            })
            .collect();

        Ok(Some(user_from_row(&row, groups)))
    }

    async fn list_groups(&self, page: PageReq) -> Result<Page<Group>, DirectoryError> {
        let (limit, offset) = page_bounds(page);

        let (total,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM groups")
            .fetch_one(&self.pool)
            .await?;

        let rows = sqlx::query(
            "SELECT id, external_id, display_name, created_at, updated_at \
             FROM groups ORDER BY display_name LIMIT $1 OFFSET $2",
        )
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await?;

        let ids: Vec<Uuid> = rows.iter().map(|r| r.get("id")).collect();
        let members = self.members_for_groups(&ids).await?;

        Ok(Page {
            total_results: total,
            items: rows
                .iter()
                .map(|r| group_from_row(r, members.get(&r.get::<Uuid, _>("id")).cloned().unwrap_or_default()))
                .collect(),
        })
    }

    async fn get_group(&self, id: Uuid) -> Result<Option<Group>, DirectoryError> {
        let row = sqlx::query(
            "SELECT id, external_id, display_name, created_at, updated_at \
             FROM groups WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;

        let Some(row) = row else {
            return Ok(None);
        };

        // Group.members : la seule façon de modifier l'appartenance (invariant).
        let members = sqlx::query(
            "SELECT u.id, u.user_name \
             FROM memberships m JOIN users u ON u.id = m.user_id \
             WHERE m.group_id = $1 ORDER BY u.user_name",
        )
        .bind(id)
        .fetch_all(&self.pool)
        .await?;
        let members: Vec<MemberRef> = members
            .iter()
            .map(|r| MemberRef {
                value: r.get("id"),
                display: Some(r.get("user_name")),
                ref_: None,
            })
            .collect();

        Ok(Some(group_from_row(&row, members)))
    }

    // --- M2 : écritures --------------------------------------------------

    async fn create_user(&self, input: UserInput) -> Result<User, DirectoryError> {
        let id = Uuid::new_v4();
        let active = input.active.unwrap_or(true);
        let password_hash = match &input.password {
            Some(plain) => Some(hash_password(plain)?),
            None => None,
        };
        let (formatted, family, given) = name_parts(&input.name);
        let (employee_number, department, manager_id) = enterprise_parts(&input.enterprise);
        let emails = Json(input.emails);

        let mut created = false;
        for _ in 0..POSIX_ID_ATTEMPTS {
            // Transaction : attribution POSIX, INSERT et entrée d'audit
            // (M6) sont atomiques ; une collision roule tout back.
            let mut tx = self.pool.begin().await?;
            // uid_number = nextval('uid_number_seq'), gid_number = même
            // valeur (SPEC.md : attribués par le Core, persistés, stables).
            let (n,): (i32,) = sqlx::query_as("SELECT nextval('uid_number_seq')::int")
                .fetch_one(&mut *tx)
                .await?;
            let result = sqlx::query(
                "INSERT INTO users (id, external_id, user_name, formatted_name, family_name, \
                 given_name, display_name, emails, active, password_hash, employee_number, \
                 department, manager_id, uid_number, gid_number, home_directory) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $14, $15)",
            )
            .bind(id)
            .bind(&input.external_id)
            .bind(&input.user_name)
            .bind(&formatted)
            .bind(&family)
            .bind(&given)
            .bind(&input.display_name)
            .bind(&emails)
            .bind(active)
            .bind(&password_hash)
            .bind(&employee_number)
            .bind(&department)
            .bind(manager_id)
            .bind(n)
            .bind(format!("/home/{}", input.user_name))
            .execute(&mut *tx)
            .await;
            match result {
                Ok(_) => {
                    // M6 : l'audit part avec l'écriture, dans la même
                    // transaction. Aucun secret dans `detail`.
                    audit_write(
                        &mut tx,
                        "create",
                        "user",
                        id,
                        Some(serde_json::json!({ "userName": input.user_name })),
                    )
                    .await?;
                    tx.commit().await?;
                    created = true;
                    break;
                }
                Err(e) => {
                    let mapped = map_write_error(e);
                    if is_posix_collision(&mapped) {
                        continue; // tx abandonnée => rollback, on retente
                    }
                    return Err(mapped);
                }
            }
        }
        if !created {
            return Err(DirectoryError::Uniqueness(
                "allocation uidNumber impossible".into(),
            ));
        }
        tracing::info!(resource = "User", id = %id, operation = "create", "utilisateur créé");
        self.get_user(id).await?.ok_or(DirectoryError::NotFound)
    }

    async fn replace_user(&self, id: Uuid, input: UserInput) -> Result<User, DirectoryError> {
        // RFC 7644 §3.5.1 : tout attribut modifiable omis est effacé, SAUF
        // `password` et `active`, conservés quand ils valent `None` (SPEC M2).
        // Transaction : l'UPDATE et l'entrée d'audit (M6) sont atomiques.
        let mut tx = self.pool.begin().await?;
        let existing: Option<(bool, Option<String>)> =
            sqlx::query_as("SELECT active, password_hash FROM users WHERE id = $1")
                .bind(id)
                .fetch_optional(&mut *tx)
                .await?;
        let Some((current_active, current_hash)) = existing else {
            return Err(DirectoryError::NotFound); // tx abandonnée => rollback
        };
        let active = input.active.unwrap_or(current_active);
        let password_hash = match &input.password {
            Some(plain) => Some(hash_password(plain)?),
            None => current_hash,
        };
        let (formatted, family, given) = name_parts(&input.name);
        let (employee_number, department, manager_id) = enterprise_parts(&input.enterprise);
        let emails = Json(input.emails);

        let result = sqlx::query(
            "UPDATE users SET external_id = $1, user_name = $2, formatted_name = $3, \
             family_name = $4, given_name = $5, display_name = $6, emails = $7, active = $8, \
             password_hash = $9, employee_number = $10, department = $11, manager_id = $12, \
             updated_at = now() WHERE id = $13",
        )
        .bind(&input.external_id)
        .bind(&input.user_name)
        .bind(&formatted)
        .bind(&family)
        .bind(&given)
        .bind(&input.display_name)
        .bind(&emails)
        .bind(active)
        .bind(&password_hash)
        .bind(&employee_number)
        .bind(&department)
        .bind(manager_id)
        .bind(id)
        .execute(&mut *tx)
        .await;
        match result {
            Ok(r) if r.rows_affected() == 0 => return Err(DirectoryError::NotFound),
            Ok(_) => {}
            Err(e) => return Err(map_write_error(e)),
        }
        // M6 : audit dans la même transaction que l'écriture.
        audit_write(
            &mut tx,
            "replace",
            "user",
            id,
            Some(serde_json::json!({ "userName": input.user_name })),
        )
        .await?;
        tx.commit().await?;
        tracing::info!(resource = "User", id = %id, operation = "replace", "utilisateur remplacé");
        self.get_user(id).await?.ok_or(DirectoryError::NotFound)
    }

    async fn patch_user(&self, id: Uuid, ops: Vec<PatchOp>) -> Result<User, DirectoryError> {
        // RFC 7644 §3.5.2 + SPEC M2 : atomique. La ligne est verrouillée
        // FOR UPDATE, les opérations s'appliquent en mémoire, l'état final
        // est écrit en une fois ; toute erreur (d'opération ou d'écriture)
        // fait rouler la transaction back : aucune opération appliquée.
        let mut tx = self.pool.begin().await?;
        let row = sqlx::query(
            "SELECT external_id, user_name, formatted_name, family_name, given_name, \
             display_name, emails, active, password_hash, employee_number, department, \
             manager_id FROM users WHERE id = $1 FOR UPDATE",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else {
            return Err(DirectoryError::NotFound); // tx abandonnée => rollback
        };
        let mut state = UserState::from_row(&row);
        for op in &ops {
            apply_user_op(&mut state, op)?;
        }
        if !ops.is_empty() {
            state.write(&mut tx, id).await?;
            // M6 : audit dans la même transaction que l'écriture ; un
            // PATCH en échec (erreur d'opération ou d'écriture) ne laisse
            // AUCUNE trace d'audit, la transaction roule back entière.
            audit_write(
                &mut tx,
                "patch",
                "user",
                id,
                Some(serde_json::json!({
                    "userName": state.user_name,
                    "ops": ops.len(),
                })),
            )
            .await?;
        }
        tx.commit().await?;
        tracing::info!(
            resource = "User", id = %id, operation = "patch", ops = ops.len(),
            "utilisateur patché"
        );
        self.get_user(id).await?.ok_or(DirectoryError::NotFound)
    }

    async fn delete_user(&self, id: Uuid) -> Result<(), DirectoryError> {
        // Transaction : la suppression (memberships en cascade) et
        // l'entrée d'audit (M6) sont atomiques.
        let mut tx = self.pool.begin().await?;
        let result = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(map_write_error)?;
        if result.rows_affected() == 0 {
            return Err(DirectoryError::NotFound); // tx abandonnée => rollback
        }
        audit_write(&mut tx, "delete", "user", id, None).await?;
        tx.commit().await?;
        tracing::info!(resource = "User", id = %id, operation = "delete", "utilisateur supprimé");
        Ok(())
    }

    async fn create_group(&self, input: GroupInput) -> Result<Group, DirectoryError> {
        let id = Uuid::new_v4();
        let members = dedup_members(input.members.iter().map(|m| m.value).collect());

        let mut created = false;
        for _ in 0..POSIX_ID_ATTEMPTS {
            let (n,): (i32,) = sqlx::query_as("SELECT nextval('gid_number_seq')::int")
                .fetch_one(&self.pool)
                .await?;
            // Transaction : le groupe et ses membres sont créés ensemble ;
            // un membre inconnu (FK) invalide la création entière.
            let mut tx = self.pool.begin().await?;
            let result = sqlx::query(
                "INSERT INTO groups (id, external_id, display_name, gid_number) \
                 VALUES ($1, $2, $3, $4)",
            )
            .bind(id)
            .bind(&input.external_id)
            .bind(&input.display_name)
            .bind(n)
            .execute(&mut *tx)
            .await;
            match result {
                Ok(_) => {
                    for user_id in &members {
                        sqlx::query("INSERT INTO memberships (group_id, user_id) VALUES ($1, $2)")
                            .bind(id)
                            .bind(user_id)
                            .execute(&mut *tx)
                            .await
                            .map_err(map_write_error)?;
                    }
                    // M6 : audit dans la même transaction que la création.
                    audit_write(
                        &mut tx,
                        "create",
                        "group",
                        id,
                        Some(serde_json::json!({ "displayName": input.display_name })),
                    )
                    .await?;
                    tx.commit().await?;
                    created = true;
                    break;
                }
                Err(e) => {
                    let mapped = map_write_error(e);
                    if is_posix_collision(&mapped) {
                        continue; // tx abandonnée => rollback, on retente
                    }
                    return Err(mapped);
                }
            }
        }
        if !created {
            return Err(DirectoryError::Uniqueness(
                "allocation gidNumber impossible".into(),
            ));
        }
        tracing::info!(resource = "Group", id = %id, operation = "create", "groupe créé");
        self.get_group(id).await?.ok_or(DirectoryError::NotFound)
    }

    async fn replace_group(&self, id: Uuid, input: GroupInput) -> Result<Group, DirectoryError> {
        let members = dedup_members(input.members.iter().map(|m| m.value).collect());
        // Transaction : la ligne et la membership exacte sont remplacées
        // ensemble ; un membre inconnu (FK) laisse le groupe inchangé.
        let mut tx = self.pool.begin().await?;
        let result = sqlx::query(
            "UPDATE groups SET external_id = $1, display_name = $2, updated_at = now() \
             WHERE id = $3",
        )
        .bind(&input.external_id)
        .bind(&input.display_name)
        .bind(id)
        .execute(&mut *tx)
        .await;
        match result {
            Ok(r) if r.rows_affected() == 0 => return Err(DirectoryError::NotFound),
            Ok(_) => {}
            Err(e) => return Err(map_write_error(e)),
        }
        sqlx::query("DELETE FROM memberships WHERE group_id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        for user_id in &members {
            sqlx::query("INSERT INTO memberships (group_id, user_id) VALUES ($1, $2)")
                .bind(id)
                .bind(user_id)
                .execute(&mut *tx)
                .await
                .map_err(map_write_error)?;
        }
        // M6 : audit dans la même transaction que le remplacement.
        audit_write(
            &mut tx,
            "replace",
            "group",
            id,
            Some(serde_json::json!({ "displayName": input.display_name })),
        )
        .await?;
        tx.commit().await?;
        tracing::info!(resource = "Group", id = %id, operation = "replace", "groupe remplacé");
        self.get_group(id).await?.ok_or(DirectoryError::NotFound)
    }

    async fn patch_group(&self, id: Uuid, ops: Vec<PatchOp>) -> Result<Group, DirectoryError> {
        // Atomique comme patch_user : FOR UPDATE, état en mémoire, une seule
        // réécriture (ligne + membership exacte) avant commit.
        let mut tx = self.pool.begin().await?;
        let row = sqlx::query("SELECT external_id, display_name FROM groups WHERE id = $1 FOR UPDATE")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
        let Some(row) = row else {
            return Err(DirectoryError::NotFound);
        };
        let members: Vec<Uuid> =
            sqlx::query_scalar("SELECT user_id FROM memberships WHERE group_id = $1")
                .bind(id)
                .fetch_all(&mut *tx)
                .await?;
        let mut state = GroupState {
            external_id: row.get("external_id"),
            display_name: row.get("display_name"),
            members,
        };
        for op in &ops {
            apply_group_op(&mut state, op)?;
        }
        if !ops.is_empty() {
            state.write(&mut tx, id).await?;
            // M6 : audit dans la même transaction que l'écriture.
            audit_write(
                &mut tx,
                "patch",
                "group",
                id,
                Some(serde_json::json!({
                    "displayName": state.display_name,
                    "ops": ops.len(),
                })),
            )
            .await?;
        }
        tx.commit().await?;
        tracing::info!(
            resource = "Group", id = %id, operation = "patch", ops = ops.len(),
            "groupe patché"
        );
        self.get_group(id).await?.ok_or(DirectoryError::NotFound)
    }

    async fn delete_group(&self, id: Uuid) -> Result<(), DirectoryError> {
        // Transaction : la suppression (memberships en cascade) et
        // l'entrée d'audit (M6) sont atomiques.
        let mut tx = self.pool.begin().await?;
        let result = sqlx::query("DELETE FROM groups WHERE id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(map_write_error)?;
        if result.rows_affected() == 0 {
            return Err(DirectoryError::NotFound); // tx abandonnée => rollback
        }
        audit_write(&mut tx, "delete", "group", id, None).await?;
        tx.commit().await?;
        tracing::info!(resource = "Group", id = %id, operation = "delete", "groupe supprimé");
        Ok(())
    }

    // --- M4 : vue LDAP ---------------------------------------------------

    async fn get_user_by_user_name(
        &self,
        user_name: &str,
    ) -> Result<Option<User>, DirectoryError> {
        // `userName` unique insensible à la casse (invariant) : lower() = lower($1).
        let row = sqlx::query(&format!(
            "SELECT {USER_COLUMNS} FROM users u \
             LEFT JOIN users m ON m.id = u.manager_id \
             WHERE lower(u.user_name) = lower($1)"
        ))
        .bind(user_name)
        .fetch_optional(&self.pool)
        .await?;

        let Some(row) = row else {
            return Ok(None);
        };
        let id: Uuid = row.get("id");

        // User.groups : lecture seule, dérivée de Group.members (invariant).
        let groups = sqlx::query(
            "SELECT g.id, g.display_name \
             FROM memberships m JOIN groups g ON g.id = m.group_id \
             WHERE m.user_id = $1 ORDER BY g.display_name",
        )
        .bind(id)
        .fetch_all(&self.pool)
        .await?;
        let groups: Vec<GroupRef> = groups
            .iter()
            .map(|r| GroupRef {
                value: r.get("id"),
                display: Some(r.get("display_name")),
                ref_: None,
            })
            .collect();

        Ok(Some(user_from_row(&row, groups)))
    }

    async fn get_posix_account(
        &self,
        id: Uuid,
    ) -> Result<Option<PosixAccount>, DirectoryError> {
        let row = sqlx::query(
            "SELECT uid_number, gid_number, home_directory FROM users WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        // Attributs POSIX attribués par le Core à la création : si la ligne
        // n'en a pas (seed manuel sans numéros), il n'y a rien à exposer.
        let uid_number: Option<i32> = row.get("uid_number");
        let gid_number: Option<i32> = row.get("gid_number");
        Ok(match (uid_number, gid_number) {
            (Some(uid), Some(gid)) => Some(PosixAccount {
                uid_number: i64::from(uid),
                gid_number: i64::from(gid),
                home_directory: row.get("home_directory"),
            }),
            _ => None,
        })
    }

    async fn get_group_gid_number(&self, id: Uuid) -> Result<Option<i64>, DirectoryError> {
        let row: Option<(Option<i32>,)> =
            sqlx::query_as("SELECT gid_number FROM groups WHERE id = $1")
                .bind(id)
                .fetch_optional(&self.pool)
                .await?;
        Ok(row.and_then(|(gid,)| gid.map(i64::from)))
    }

    async fn verify_bind(
        &self,
        user_name: &str,
        password: &str,
    ) -> Result<Option<User>, DirectoryError> {
        // M6 : chaque tentative de bind (réussie OU échouée) est auditée.
        // L'actor est le userName tenté, le `detail` reste NULL : le mot de
        // passe n'y transite jamais, et l'échec ne divulgue rien non plus.
        let (user, resource_id) = self.check_bind(user_name, password).await?;
        self.audit_bind(user_name, user.is_some(), resource_id)
            .await?;
        Ok(user)
    }

    async fn audit_service_bind(
        &self,
        actor: &str,
        success: bool,
    ) -> Result<(), DirectoryError> {
        // Bind d'un compte de service (readonly LDAP) : le compte n'est pas
        // un utilisateur du Core, l'événement est quand même journalisé
        // avec resource_id NULL (choix M6 documenté dans SPEC/README).
        self.audit_bind(actor, success, None).await
    }
}
