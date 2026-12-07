//! Adaptateur `Directory` entièrement en mémoire : deuxième implémentation
//! légitime du seam (SPEC.md : PostgreSQL en production, mémoire pour les
//! tests des vues). Aucun SQL, aucune E/S — juste les règles du trait.
//!
//! Ce fichier est un FAKE au service de la vue : il n'essaie pas d'égaler
//! le SQL de `pg.rs` ligne à ligne, mais il en reproduit les sémantiques
//! observables par HTTP :
//! - unicité `userName` / `Group.displayName` insensible à la casse ;
//! - `id` manquant → `NotFound` ; référence (manager, membre) inconnue →
//!   `Invalid` (équivalent de la violation de clé étrangère) ;
//! - `PUT` efface l'omis SAUF `password`/`active` (conservés si `None`) ;
//! - `PATCH` atomique : les opérations s'appliquent sur une copie, l'état
//!   n'est écrit qu'au succès complet ;
//! - `User.groups` et `Group.members[].display` sont recalculés à la
//!   lecture depuis l'appartenance (invariant SPEC.md).
//!
//! Le mot de passe est conservé dans un champ hors modèle de sortie : il
//! n'apparaît dans aucune ressource sérialisée. Pas d'allocation
//! `uidNumber`/`gidNumber` : champs hors modèle, hors périmètre du fake.

use std::collections::HashSet;
use std::sync::RwLock;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use ldap_scim_core::{
    Directory, DirectoryError, Email, EnterpriseUser, Group, GroupInput, GroupRef, ManagerRef,
    MemberRef, Meta, Name, Page, PageReq, User, UserInput,
};
use uuid::Uuid;

/// Enregistrement `users` : tout ce qu'une ligne PostgreSQL porte, sauf
/// les champs POSIX (hors modèle) et l'id (dans le vecteur).
#[derive(Debug, Clone)]
struct UserRecord {
    id: Uuid,
    external_id: Option<String>,
    user_name: String,
    name: Option<Name>,
    display_name: Option<String>,
    emails: Vec<Email>,
    active: bool,
    /// Hors modèle de sortie : jamais sérialisé, jamais renvoyé.
    password: Option<String>,
    employee_number: Option<String>,
    department: Option<String>,
    manager_id: Option<Uuid>,
    created: DateTime<Utc>,
    last_modified: DateTime<Utc>,
}

/// Enregistrement `groups` : l'appartenance vit ici (elle ne se modifie
/// que par `Group.members`, invariant SPEC.md).
#[derive(Debug, Clone)]
struct GroupRecord {
    id: Uuid,
    external_id: Option<String>,
    display_name: String,
    /// L'appartenance vit ici. Le `display` des fixtures `add_group` est
    /// inséré tel quel ; les écritures de l'API le recalculent depuis le
    /// userName (comme le LEFT JOIN de `pg.rs`).
    members: Vec<MemberRef>,
    created: DateTime<Utc>,
    last_modified: DateTime<Utc>,
}

/// Annuaire volatil, sûr pour un usage concurrent (`RwLock`). Ordre de
/// verrouillage constant (users puis groups) : pas d'interblocement.
#[derive(Debug, Default)]
pub struct InMemoryDirectory {
    users: RwLock<Vec<UserRecord>>,
    groups: RwLock<Vec<GroupRecord>>,
}

impl InMemoryDirectory {
    pub fn new() -> Self {
        Self::default()
    }

    /// Insère une ressource `User` telle quelle (fixture de test).
    /// `groups` est ignoré : recalculé depuis l'appartenance réelle.
    pub fn add_user(&self, user: User) {
        let rec = UserRecord {
            id: user.id,
            external_id: user.external_id,
            user_name: user.user_name,
            name: user.name,
            display_name: user.display_name,
            emails: user.emails,
            active: user.active,
            password: None,
            employee_number: user.enterprise.as_ref().and_then(|e| e.employee_number.clone()),
            department: user.enterprise.as_ref().and_then(|e| e.department.clone()),
            manager_id: user.enterprise.as_ref().and_then(|e| e.manager.as_ref().map(|m| m.value)),
            created: user.meta.created,
            last_modified: user.meta.last_modified,
        };
        self.users.write().expect("in_memory lock poisoned").push(rec);
    }

    /// Insère une ressource `Group` telle quelle (fixture de test).
    pub fn add_group(&self, group: Group) {
        let rec = GroupRecord {
            id: group.id,
            external_id: group.external_id,
            display_name: group.display_name,
            members: group.members,
            created: group.meta.created,
            last_modified: group.meta.last_modified,
        };
        self.groups
            .write()
            .expect("in_memory lock poisoned")
            .push(rec);
    }

    /// Mot de passe stocké pour un utilisateur (jamais exposé par HTTP ;
    /// helper de test pour vérifier la sémantique PUT/PATCH du fake).
    pub fn password_of(&self, id: Uuid) -> Option<String> {
        self.users
            .read()
            .expect("in_memory lock poisoned")
            .iter()
            .find(|u| u.id == id)
            .and_then(|u| u.password.clone())
    }
}

// ------------------------------------------------------------- lectures

fn user_meta(rec: &UserRecord) -> Meta {
    Meta {
        resource_type: "User".to_string(),
        created: rec.created,
        last_modified: rec.last_modified,
        location: None,
    }
}

fn group_meta(rec: &GroupRecord) -> Meta {
    Meta {
        resource_type: "Group".to_string(),
        created: rec.created,
        last_modified: rec.last_modified,
        location: None,
    }
}

/// `User.groups` : recalculé depuis l'appartenance, trié par displayName.
fn groups_of(groups: &[GroupRecord], user_id: Uuid) -> Vec<GroupRef> {
    let mut refs: Vec<GroupRef> = groups
        .iter()
        .filter(|g| g.members.iter().any(|m| m.value == user_id))
        .map(|g| GroupRef {
            value: g.id,
            display: Some(g.display_name.clone()),
            ref_: None,
        })
        .collect();
    refs.sort_by(|a, b| a.display.cmp(&b.display));
    refs
}

/// `Group.members` : tels que stockés (le display des écritures API est
/// déjà le userName, cf. `resolve_members`), filtrés sur les utilisateurs
/// existants, triés par display.
fn members_of(users: &[UserRecord], group: &GroupRecord) -> Vec<MemberRef> {
    let mut members: Vec<MemberRef> = group
        .members
        .iter()
        .filter(|m| users.iter().any(|u| u.id == m.value))
        .cloned()
        .collect();
    members.sort_by(|a, b| a.display.cmp(&b.display));
    members
}

/// Extension enterprise d'un enregistrement (None si tout est vide).
fn enterprise_of(rec: &UserRecord, users: &[UserRecord]) -> Option<EnterpriseUser> {
    let manager = rec.manager_id.map(|value| ManagerRef {
        value,
        display: users
            .iter()
            .find(|u| u.id == value)
            .map(|u| u.user_name.clone()),
    });
    if rec.employee_number.is_none() && rec.department.is_none() && manager.is_none() {
        None
    } else {
        Some(EnterpriseUser {
            employee_number: rec.employee_number.clone(),
            department: rec.department.clone(),
            manager,
        })
    }
}

/// Modèle `User` complet (lecture seule sur les verrous).
fn user_model(rec: &UserRecord, groups: &[GroupRecord], users: &[UserRecord]) -> User {
    User {
        id: rec.id,
        external_id: rec.external_id.clone(),
        user_name: rec.user_name.clone(),
        name: rec.name.clone(),
        display_name: rec.display_name.clone(),
        emails: rec.emails.clone(),
        active: rec.active,
        groups: groups_of(groups, rec.id),
        enterprise: enterprise_of(rec, users),
        meta: user_meta(rec),
    }
}

/// Modèle `Group` complet.
fn group_model(rec: &GroupRecord, users: &[UserRecord]) -> Group {
    Group {
        id: rec.id,
        external_id: rec.external_id.clone(),
        display_name: rec.display_name.clone(),
        members: members_of(users, rec),
        meta: group_meta(rec),
    }
}

fn page<T: Clone>(sorted: &[T], req: PageReq) -> Page<T> {
    let total_results = sorted.len() as i64;
    // Défensif : la vue clampe déjà, mais le trait n'impose rien — on
    // normalise ici aussi (base 1, count négatif ≡ 0).
    let start = req.start_index.max(1) as usize - 1;
    let items = if req.count <= 0 {
        Vec::new()
    } else {
        sorted
            .iter()
            .skip(start)
            .take(req.count as usize)
            .cloned()
            .collect()
    };
    Page { total_results, items }
}

// ------------------------------------------------------------ validation

fn invalid(msg: &str) -> DirectoryError {
    DirectoryError::Invalid(msg.to_string())
}

// ---------------------------------------------------------------------------
// PATCH : opérations. Port fidèle des sémantiques de `pg.rs` (mêmes formes
// acceptées, mêmes refus), appliquées sur une COPIE de l'enregistrement :
// l'état n'est écrit qu'au succès complet, ce qui rend le PATCH atomique
// comme la transaction PostgreSQL.
// ---------------------------------------------------------------------------

/// Nature d'une opération PATCH (RFC 7644 §3.5.2).
#[derive(Clone, Copy, PartialEq)]
enum OpKind {
    Add,
    Replace,
    Remove,
}

fn expect_str(v: &serde_json::Value, attr: &str) -> Result<String, DirectoryError> {
    v.as_str()
        .map(str::to_string)
        .ok_or_else(|| invalid(&format!("{attr} : chaîne attendue")))
}

fn expect_bool(v: &serde_json::Value, attr: &str) -> Result<bool, DirectoryError> {
    v.as_bool()
        .ok_or_else(|| invalid(&format!("{attr} : booléen attendu")))
}

fn expect_uuid(v: &serde_json::Value, attr: &str) -> Result<Uuid, DirectoryError> {
    Uuid::parse_str(&expect_str(v, attr)?)
        .map_err(|_| invalid(&format!("{attr} : UUID attendu")))
}

/// `null` ≡ non assigné (RFC 7643 §2.5).
fn opt_str(v: &serde_json::Value, attr: &str) -> Result<Option<String>, DirectoryError> {
    match v {
        serde_json::Value::Null => Ok(None),
        _ => Ok(Some(expect_str(v, attr)?)),
    }
}

fn parse_name(value: &serde_json::Value) -> Result<Name, DirectoryError> {
    let mut slot: Option<Name> = None;
    merge_name(&mut slot, value)?;
    Ok(slot.unwrap_or(Name {
        formatted: None,
        family_name: None,
        given_name: None,
    }))
}

/// Fusionne les sous-attributs `name` fournis dans l'existant (sémantique
/// `add` d'un objet complexe).
fn merge_name(name: &mut Option<Name>, value: &serde_json::Value) -> Result<(), DirectoryError> {
    let serde_json::Value::Object(map) = value else {
        return Err(invalid("name : objet attendu"));
    };
    for (key, v) in map {
        let field = match key.to_ascii_lowercase().as_str() {
            "formatted" => "formatted",
            "familyname" => "familyname",
            "givenname" => "givenname",
            other => {
                return Err(invalid(&format!("name.{other} : sous-attribut inconnu")))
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

fn parse_emails(value: &serde_json::Value) -> Result<Vec<Email>, DirectoryError> {
    let items: Vec<&serde_json::Value> = match value {
        serde_json::Value::Array(items) => items.iter().collect(),
        serde_json::Value::Object(_) => vec![value],
        serde_json::Value::Null => return Ok(vec![]),
        _ => return Err(invalid("emails : tableau attendu")),
    };
    items.iter().map(|v| parse_one_email(v)).collect()
}

fn parse_one_email(value: &serde_json::Value) -> Result<Email, DirectoryError> {
    let mut email = Email {
        value: String::new(),
        email_type: None,
        primary: None,
    };
    merge_email_value(&mut email, value)?;
    if email.value.is_empty() {
        return Err(invalid("emails.value est requis"));
    }
    Ok(email)
}

fn merge_email_value(email: &mut Email, value: &serde_json::Value) -> Result<(), DirectoryError> {
    let serde_json::Value::Object(map) = value else {
        return Err(invalid("emails : objet attendu"));
    };
    for (key, v) in map {
        match key.to_ascii_lowercase().as_str() {
            "value" => email.value = expect_str(v, "emails.value")?,
            "type" => email.email_type = opt_str(v, "emails.type")?,
            "primary" => email.primary = Some(expect_bool(v, "emails.primary")?),
            other => {
                return Err(invalid(&format!("emails.{other} : sous-attribut inconnu")))
            }
        }
    }
    Ok(())
}

fn set_email_sub(email: &mut Email, sub: &str, value: &serde_json::Value) -> Result<(), DirectoryError> {
    match sub {
        "value" => email.value = expect_str(value, "emails.value")?,
        "type" => email.email_type = opt_str(value, "emails.type")?,
        "primary" => email.primary = Some(expect_bool(value, "emails.primary")?),
        other => return Err(invalid(&format!("emails.{other} : sous-attribut inconnu"))),
    }
    Ok(())
}

fn email_field(email: &Email, attr: &str) -> Option<ldap_scim_core::ScimValue> {
    use ldap_scim_core::ScimValue;
    match attr {
        "value" => Some(ScimValue::Str(email.value.clone())),
        "type" => email.email_type.clone().map(ScimValue::Str),
        "primary" => email.primary.map(ScimValue::Bool),
        _ => None,
    }
}

/// `eq` caseIgnore (RFC 7643 §2.2).
fn scim_eq(a: &ldap_scim_core::ScimValue, b: &ldap_scim_core::ScimValue) -> bool {
    use ldap_scim_core::ScimValue;
    match (a, b) {
        (ScimValue::Str(x), ScimValue::Str(y)) => x.eq_ignore_ascii_case(y),
        (ScimValue::Bool(x), ScimValue::Bool(y)) => x == y,
        (ScimValue::Number(x), ScimValue::Number(y)) => x == y,
        _ => false,
    }
}

fn scim_co(a: &ldap_scim_core::ScimValue, b: &ldap_scim_core::ScimValue) -> bool {
    match (a, b) {
        (ldap_scim_core::ScimValue::Str(x), ldap_scim_core::ScimValue::Str(y)) => {
            x.to_lowercase().contains(&y.to_lowercase())
        }
        _ => false,
    }
}

fn scim_sw(a: &ldap_scim_core::ScimValue, b: &ldap_scim_core::ScimValue) -> bool {
    match (a, b) {
        (ldap_scim_core::ScimValue::Str(x), ldap_scim_core::ScimValue::Str(y)) => {
            x.to_lowercase().starts_with(&y.to_lowercase())
        }
        _ => false,
    }
}

/// Filtre de valeur sur UN élément d'emails : toutes les conditions du
/// filtre portent sur le MÊME élément (RFC 7644 §3.5.2).
fn eval_email_filter(email: &Email, filter: &ldap_scim_core::ScimFilter) -> bool {
    use ldap_scim_core::ScimFilter;
    match filter {
        ScimFilter::Eq(p, v) => email_field(email, &p.attr).is_some_and(|f| scim_eq(&f, v)),
        ScimFilter::Co(p, v) => email_field(email, &p.attr).is_some_and(|f| scim_co(&f, v)),
        ScimFilter::Sw(p, v) => email_field(email, &p.attr).is_some_and(|f| scim_sw(&f, v)),
        ScimFilter::And(a, b) => eval_email_filter(email, a) && eval_email_filter(email, b),
        ScimFilter::Or(a, b) => eval_email_filter(email, a) || eval_email_filter(email, b),
    }
}

/// Filtre de valeur sur `members` : seul `value` (l'UUID) est filtrable.
fn eval_member_filter(member: Uuid, filter: &ldap_scim_core::ScimFilter) -> Result<bool, DirectoryError> {
    use ldap_scim_core::{AttrPath, ScimFilter, ScimValue};
    let compare = |p: &AttrPath, v: &ScimValue, f: &dyn Fn(&str, &str) -> bool| -> Result<bool, DirectoryError> {
        if p.attr != "value" || p.sub_attr.is_some() {
            return Err(invalid("seul members[value eq \"<uuid>\"] est filtrable"));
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

/// Analyse un tableau de `members` (objet unique accepté) en UUIDs ;
/// `display`/`$ref` sont ignorés à l'écriture et recalculés à la lecture.
fn parse_members(value: &serde_json::Value) -> Result<Vec<Uuid>, DirectoryError> {
    let items: Vec<&serde_json::Value> = match value {
        serde_json::Value::Array(items) => items.iter().collect(),
        serde_json::Value::Object(_) => vec![value],
        serde_json::Value::Null => return Ok(vec![]),
        _ => return Err(invalid("members : tableau attendu")),
    };
    items
        .iter()
        .map(|v| {
            let serde_json::Value::Object(map) = v else {
                return Err(invalid("members : objet {\"value\": uuid} attendu"));
            };
            let Some(val) = map.get("value") else {
                return Err(invalid("members.value est requis"));
            };
            expect_uuid(val, "members.value")
        })
        .collect()
}

/// Dédoublonne en conservant l'ordre.
fn dedup_uuids(members: Vec<Uuid>) -> Vec<Uuid> {
    let mut seen = HashSet::new();
    members.into_iter().filter(|u| seen.insert(*u)).collect()
}

fn no_sub_attr(p: &ldap_scim_core::AttrPath, attr: &str) -> Result<(), DirectoryError> {
    if p.sub_attr.is_some() {
        return Err(invalid(&format!("{attr} : sous-attribut non supporté")));
    }
    Ok(())
}

fn apply_user_op(state: &mut UserRecord, op: &ldap_scim_core::PatchOp) -> Result<(), DirectoryError> {
    use ldap_scim_core::PatchOp;
    match op {
        // Sans path : objet partiel ; `add` fusionne, `replace` remplace,
        // `remove` est invalide (RFC 7644 §3.5.2).
        PatchOp::Add { path: None, value } => merge_user_object(state, value, OpKind::Add),
        PatchOp::Replace { path: None, value } => merge_user_object(state, value, OpKind::Replace),
        PatchOp::Remove { path: None } => {
            Err(invalid("remove sans path est invalide (RFC 7644 §3.5.2)"))
        }
        PatchOp::Add { path: Some(p), value } => apply_user_path(state, p, value, OpKind::Add),
        PatchOp::Replace { path: Some(p), value } => {
            apply_user_path(state, p, value, OpKind::Replace)
        }
        PatchOp::Remove { path: Some(p) } => {
            apply_user_path(state, p, &serde_json::Value::Null, OpKind::Remove)
        }
    }
}

fn merge_user_object(
    state: &mut UserRecord,
    value: &serde_json::Value,
    mode: OpKind,
) -> Result<(), DirectoryError> {
    let serde_json::Value::Object(map) = value else {
        return Err(invalid("sans path, la valeur doit être un objet partiel"));
    };
    for (key, v) in map {
        match key.to_ascii_lowercase().as_str() {
            "schemas" | "meta" => {}
            "id" => return Err(invalid("id est immuable")),
            "groups" => return Err(invalid("User.groups est en lecture seule (invariant)")),
            "username" => state.user_name = expect_str(v, "userName")?,
            "externalid" => state.external_id = opt_str(v, "externalId")?,
            "displayname" => state.display_name = opt_str(v, "displayName")?,
            "active" => state.active = expect_bool(v, "active")?,
            // Le fake ne hache pas : stocké tel quel, jamais renvoyé.
            "password" => state.password = Some(expect_str(v, "password")?),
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

fn merge_enterprise(state: &mut UserRecord, value: &serde_json::Value) -> Result<(), DirectoryError> {
    let serde_json::Value::Object(map) = value else {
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

fn opt_manager(v: &serde_json::Value) -> Result<Option<Uuid>, DirectoryError> {
    if v.is_null() {
        return Ok(None);
    }
    Ok(Some(parse_manager(v)?))
}

fn parse_manager(v: &serde_json::Value) -> Result<Uuid, DirectoryError> {
    match v {
        serde_json::Value::String(_) => expect_uuid(v, "manager.value"),
        serde_json::Value::Object(map) => match map.get("value") {
            Some(val) => expect_uuid(val, "manager.value"),
            None => Err(invalid("manager : objet avec « value » attendu")),
        },
        _ => Err(invalid("manager : objet avec « value » attendu")),
    }
}

fn apply_user_path(
    state: &mut UserRecord,
    p: &ldap_scim_core::AttrPath,
    value: &serde_json::Value,
    kind: OpKind,
) -> Result<(), DirectoryError> {
    if p.value_filter.is_some() && p.attr != "emails" {
        return Err(invalid(&format!("filtre de valeur non supporté sur « {} »", p.attr)));
    }
    match p.attr.as_str() {
        "groups" => Err(invalid("User.groups est en lecture seule (invariant)")),
        "id" | "meta" => Err(invalid(&format!("{} est immuable", p.attr))),
        "username" => {
            no_sub_attr(p, "userName")?;
            match kind {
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
            state.password = match kind {
                OpKind::Remove => None,
                _ => Some(expect_str(value, "password")?),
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
    state: &mut UserRecord,
    p: &ldap_scim_core::AttrPath,
    value: &serde_json::Value,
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
                _ => set_name_field(&mut state.name, sub, Some(expect_str(value, "name")?)),
            }
            Ok(())
        }
        Some(other) => Err(invalid(&format!("name.{other} : sous-attribut inconnu"))),
    }
}

fn apply_manager_path(
    state: &mut UserRecord,
    p: &ldap_scim_core::AttrPath,
    value: &serde_json::Value,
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
        Some("display") => Err(invalid("manager.display est recalculé à la lecture")),
        Some(other) => Err(invalid(&format!("manager.{other} : sous-attribut inconnu"))),
    }
}

/// `emails`, `emails[...]`, `emails[...].value` : sémantique multi-valuée
/// de la RFC 7644 §3.5.2, évaluée sur les éléments matchant le filtre.
fn apply_emails_path(
    state: &mut UserRecord,
    p: &ldap_scim_core::AttrPath,
    value: &serde_json::Value,
    kind: OpKind,
) -> Result<(), DirectoryError> {
    let Some(filter) = &p.value_filter else {
        match kind {
            OpKind::Remove => state.emails.clear(),
            OpKind::Add => state.emails.extend(parse_emails(value)?),
            OpKind::Replace => state.emails = parse_emails(value)?,
        }
        return Ok(());
    };
    match kind {
        OpKind::Remove => match p.sub_attr.as_deref() {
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
                    serde_json::Value::Array(_) => {
                        let provided = parse_emails(value)?;
                        state.emails.retain(|e| !eval_email_filter(e, filter));
                        state.emails.extend(provided);
                    }
                    serde_json::Value::Object(_) => {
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

fn apply_group_op(state: &mut GroupRecord, op: &ldap_scim_core::PatchOp) -> Result<(), DirectoryError> {
    use ldap_scim_core::PatchOp;
    match op {
        PatchOp::Add { path: None, value } => merge_group_object(state, value, OpKind::Add),
        PatchOp::Replace { path: None, value } => merge_group_object(state, value, OpKind::Replace),
        PatchOp::Remove { path: None } => {
            Err(invalid("remove sans path est invalide (RFC 7644 §3.5.2)"))
        }
        PatchOp::Add { path: Some(p), value } => apply_group_path(state, p, value, OpKind::Add),
        PatchOp::Replace { path: Some(p), value } => {
            apply_group_path(state, p, value, OpKind::Replace)
        }
        PatchOp::Remove { path: Some(p) } => {
            apply_group_path(state, p, &serde_json::Value::Null, OpKind::Remove)
        }
    }
}

fn merge_group_object(
    state: &mut GroupRecord,
    value: &serde_json::Value,
    mode: OpKind,
) -> Result<(), DirectoryError> {
    let serde_json::Value::Object(map) = value else {
        return Err(invalid("sans path, la valeur doit être un objet partiel"));
    };
    for (key, v) in map {
        match key.to_ascii_lowercase().as_str() {
            "schemas" | "meta" => {}
            "id" => return Err(invalid("id est immuable")),
            "displayname" => state.display_name = expect_str(v, "displayName")?,
            "externalid" => state.external_id = opt_str(v, "externalId")?,
            "members" => {
                let values: Vec<Uuid> = state.members.iter().map(|m| m.value).collect();
                state.members = match mode {
                    OpKind::Add => {
                        let add = parse_members(v)?;
                        dedup_uuids(values.into_iter().chain(add).collect())
                    }
                    _ => dedup_uuids(parse_members(v)?),
                }
                .into_iter()
                .map(|value| MemberRef { value, display: None, ref_: None })
                .collect();
            }
            other => return Err(invalid(&format!("attribut inconnu : {other}"))),
        }
    }
    Ok(())
}

fn apply_group_path(
    state: &mut GroupRecord,
    p: &ldap_scim_core::AttrPath,
    value: &serde_json::Value,
    kind: OpKind,
) -> Result<(), DirectoryError> {
    if p.value_filter.is_some() && p.attr != "members" {
        return Err(invalid(&format!("filtre de valeur non supporté sur « {} »", p.attr)));
    }
    match p.attr.as_str() {
        "id" | "meta" => Err(invalid(&format!("{} est immuable", p.attr))),
        "displayname" => {
            no_sub_attr(p, "displayName")?;
            match kind {
                // displayName est requis : c'est le RDN LDAP (invariant).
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
    state: &mut GroupRecord,
    p: &ldap_scim_core::AttrPath,
    value: &serde_json::Value,
    kind: OpKind,
) -> Result<(), DirectoryError> {
    let set_members = |state: &mut GroupRecord, ids: Vec<Uuid>| {
        state.members = ids
            .into_iter()
            .map(|value| MemberRef { value, display: None, ref_: None })
            .collect();
    };
    match &p.value_filter {
        None => {
            let values: Vec<Uuid> = state.members.iter().map(|m| m.value).collect();
            match kind {
                OpKind::Remove => set_members(state, vec![]),
                OpKind::Add => {
                    let add = dedup_uuids(parse_members(value)?);
                    set_members(state, dedup_uuids(values.into_iter().chain(add).collect()));
                }
                OpKind::Replace => set_members(state, dedup_uuids(parse_members(value)?)),
            }
            Ok(())
        }
        Some(filter) => {
            let values: Vec<Uuid> = state.members.iter().map(|m| m.value).collect();
            let mut kept = Vec::new();
            for m in values {
                if !eval_member_filter(m, filter)? {
                    kept.push(m);
                }
            }
            match kind {
                OpKind::Remove => {
                    set_members(state, kept);
                    Ok(())
                }
                OpKind::Replace => {
                    kept.extend(parse_members(value)?);
                    set_members(state, dedup_uuids(kept));
                    Ok(())
                }
                OpKind::Add => Err(invalid("add avec filtre non supporté sur members")),
            }
        }
    }
}

/// Équivaut mémoire de la contrainte `users_user_name_ci` : unicité
/// insensible à la casse, en excluant l'id visé (PUT/PATCH).
fn check_user_name(
    users: &[UserRecord],
    user_name: &str,
    except: Option<Uuid>,
) -> Result<(), DirectoryError> {
    if users.iter().any(|u| {
        Some(u.id) != except && u.user_name.eq_ignore_ascii_case(user_name)
    }) {
        return Err(DirectoryError::Uniqueness("users_user_name_ci".into()));
    }
    Ok(())
}

/// Équivalent mémoire de la contrainte `groups_display_name_ci`.
fn check_display_name(
    groups: &[GroupRecord],
    display_name: &str,
    except: Option<Uuid>,
) -> Result<(), DirectoryError> {
    if groups.iter().any(|g| {
        Some(g.id) != except && g.display_name.eq_ignore_ascii_case(display_name)
    }) {
        return Err(DirectoryError::Uniqueness("groups_display_name_ci".into()));
    }
    Ok(())
}

/// Équivalent mémoire de la clé étrangère `manager_id`.
fn check_manager(users: &[UserRecord], manager: Option<Uuid>) -> Result<(), DirectoryError> {
    if let Some(id) = manager {
        if !users.iter().any(|u| u.id == id) {
            return Err(invalid("référence manager inexistante"));
        }
    }
    Ok(())
}

/// Équivalent mémoire de la clé étrangère `memberships.user_id` : un
/// membre inconnu invalide l'écriture entière. Dédoublonne en conservant
/// l'ordre (comme `dedup_members` du Core).
fn resolve_members(
    users: &[UserRecord],
    members: &[MemberRef],
) -> Result<Vec<MemberRef>, DirectoryError> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for m in members {
        let Some(user) = users.iter().find(|u| u.id == m.value) else {
            return Err(invalid("référence membre inexistante"));
        };
        if seen.insert(m.value) {
            out.push(MemberRef {
                value: m.value,
                display: Some(user.user_name.clone()),
                ref_: None,
            });
        }
    }
    Ok(out)
}

/// Les trois attributs scalaires d'un `UserInput.enterprise`.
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

#[async_trait]
impl Directory for InMemoryDirectory {
    async fn list_users(&self, req: PageReq) -> Result<Page<User>, DirectoryError> {
        let users = self.users.read().expect("in_memory lock poisoned").clone();
        let groups = self.groups.read().expect("in_memory lock poisoned").clone();
        let mut sorted = users.clone();
        sorted.sort_by_key(|u| u.user_name.to_lowercase());
        let items = sorted
            .iter()
            .map(|rec| user_model(rec, &groups, &users))
            .collect::<Vec<_>>();
        Ok(page(&items, req))
    }

    async fn get_user(&self, id: Uuid) -> Result<Option<User>, DirectoryError> {
        let users = self.users.read().expect("in_memory lock poisoned");
        let Some(rec) = users.iter().find(|u| u.id == id) else {
            return Ok(None);
        };
        let groups = self.groups.read().expect("in_memory lock poisoned");
        Ok(Some(user_model(rec, &groups, &users)))
    }

    async fn list_groups(&self, req: PageReq) -> Result<Page<Group>, DirectoryError> {
        let users = self.users.read().expect("in_memory lock poisoned").clone();
        let groups = self.groups.read().expect("in_memory lock poisoned").clone();
        let mut sorted = groups.clone();
        sorted.sort_by(|a, b| a.display_name.cmp(&b.display_name));
        let items = sorted
            .iter()
            .map(|rec| group_model(rec, &users))
            .collect::<Vec<_>>();
        Ok(page(&items, req))
    }

    async fn get_group(&self, id: Uuid) -> Result<Option<Group>, DirectoryError> {
        let users = self.users.read().expect("in_memory lock poisoned");
        let groups = self.groups.read().expect("in_memory lock poisoned");
        let Some(rec) = groups.iter().find(|g| g.id == id) else {
            return Ok(None);
        };
        Ok(Some(group_model(rec, &users)))
    }

    /// Liste filtrée : le filtre a été validé par `parse_filter`. Les
    /// erreurs d'évaluation (attribut inconnu, type invalide) remontent
    /// en `Invalid` — la vue les traduit en 400 invalidFilter.
    async fn list_users_filtered(
        &self,
        filter: &ScimFilter,
        req: PageReq,
    ) -> Result<Page<User>, DirectoryError> {
        let users = self.users.read().expect("in_memory lock poisoned").clone();
        let groups = self.groups.read().expect("in_memory lock poisoned").clone();
        let mut matched = Vec::new();
        for u in &users {
            if eval_user_filter(u, &groups, filter)? {
                matched.push(u.clone());
            }
        }
        matched.sort_by_key(|u| u.user_name.to_lowercase());
        let items = matched
            .iter()
            .map(|rec| user_model(rec, &groups, &users))
            .collect::<Vec<_>>();
        Ok(page(&items, req))
    }

    async fn list_groups_filtered(
        &self,
        filter: &ScimFilter,
        req: PageReq,
    ) -> Result<Page<Group>, DirectoryError> {
        let users = self.users.read().expect("in_memory lock poisoned").clone();
        let groups = self.groups.read().expect("in_memory lock poisoned").clone();
        let mut matched = Vec::new();
        for g in &groups {
            if eval_group_filter(g, filter)? {
                matched.push(g.clone());
            }
        }
        matched.sort_by(|a, b| a.display_name.cmp(&b.display_name));
        let items = matched
            .iter()
            .map(|rec| group_model(rec, &users))
            .collect::<Vec<_>>();
        Ok(page(&items, req))
    }

    // --- M2 : écritures --------------------------------------------------

    async fn create_user(&self, input: UserInput) -> Result<User, DirectoryError> {
        let mut users = self.users.write().expect("in_memory lock poisoned");
        check_user_name(&users, &input.user_name, None)?;
        let (employee_number, department, manager_id) = enterprise_parts(&input.enterprise);
        check_manager(&users, manager_id)?;
        let now = Utc::now();
        let rec = UserRecord {
            id: Uuid::new_v4(),
            external_id: input.external_id,
            user_name: input.user_name,
            name: input.name,
            display_name: input.display_name,
            emails: input.emails,
            active: input.active.unwrap_or(true),
            password: input.password,
            employee_number,
            department,
            manager_id,
            created: now,
            last_modified: now,
        };
        tracing::info!(resource = "User", id = %rec.id, source = "scim", operation = "create", "utilisateur créé");
        users.push(rec.clone());
        let groups = self.groups.read().expect("in_memory lock poisoned").clone();
        Ok(user_model(&rec, &groups, &users))
    }

    async fn create_group(&self, input: GroupInput) -> Result<Group, DirectoryError> {
        let users = self.users.read().expect("in_memory lock poisoned").clone();
        let mut groups = self.groups.write().expect("in_memory lock poisoned");
        check_display_name(&groups, &input.display_name, None)?;
        let members = resolve_members(&users, &input.members)?;
        let now = Utc::now();
        let rec = GroupRecord {
            id: Uuid::new_v4(),
            external_id: input.external_id,
            display_name: input.display_name,
            members,
            created: now,
            last_modified: now,
        };
        tracing::info!(resource = "Group", id = %rec.id, source = "scim", operation = "create", "groupe créé");
        groups.push(rec.clone());
        Ok(group_model(&rec, &users))
    }

    /// RFC 7644 §3.5.1 : remplacement. Tout attribut modifiable omis est
    /// effacé, SAUF `password` et `active` conservés quand ils valent
    /// `None` (sémantique Core/SPEC M2). `NotFound` si l'id n'existe pas.
    async fn replace_user(&self, id: Uuid, input: UserInput) -> Result<User, DirectoryError> {
        let mut users = self.users.write().expect("in_memory lock poisoned");
        let Some(existing) = users.iter().find(|u| u.id == id).cloned() else {
            return Err(DirectoryError::NotFound);
        };
        check_user_name(&users, &input.user_name, Some(id))?;
        let (employee_number, department, manager_id) = enterprise_parts(&input.enterprise);
        check_manager(&users, manager_id)?;
        let rec = UserRecord {
            id,
            external_id: input.external_id,
            user_name: input.user_name,
            name: input.name,
            display_name: input.display_name,
            emails: input.emails,
            active: input.active.unwrap_or(existing.active),
            password: input.password.or(existing.password),
            employee_number,
            department,
            manager_id,
            created: existing.created,
            last_modified: Utc::now(),
        };
        *users.iter_mut().find(|u| u.id == id).expect("déjà vérifié") = rec.clone();
        tracing::info!(resource = "User", id = %id, source = "scim", operation = "replace", "utilisateur remplacé");
        let groups = self.groups.read().expect("in_memory lock poisoned").clone();
        Ok(user_model(&rec, &groups, &users))
    }

    async fn replace_group(&self, id: Uuid, input: GroupInput) -> Result<Group, DirectoryError> {
        let users = self.users.read().expect("in_memory lock poisoned").clone();
        let mut groups = self.groups.write().expect("in_memory lock poisoned");
        let Some(existing) = groups.iter().find(|g| g.id == id).cloned() else {
            return Err(DirectoryError::NotFound);
        };
        check_display_name(&groups, &input.display_name, Some(id))?;
        let members = resolve_members(&users, &input.members)?;
        let rec = GroupRecord {
            id,
            external_id: input.external_id,
            display_name: input.display_name,
            members,
            created: existing.created,
            last_modified: Utc::now(),
        };
        *groups.iter_mut().find(|g| g.id == id).expect("déjà vérifié") = rec.clone();
        tracing::info!(resource = "Group", id = %id, source = "scim", operation = "replace", "groupe remplacé");
        Ok(group_model(&rec, &users))
    }

    /// `NotFound` si absent ; supprime aussi les appartenances (équivalent
    /// du ON DELETE CASCADE, invariant « User.groups dérive de members »).
    async fn delete_user(&self, id: Uuid) -> Result<(), DirectoryError> {
        let mut users = self.users.write().expect("in_memory lock poisoned");
        let before = users.len();
        users.retain(|u| u.id != id);
        if users.len() == before {
            return Err(DirectoryError::NotFound);
        }
        drop(users);
        let mut groups = self.groups.write().expect("in_memory lock poisoned");
        for g in groups.iter_mut() {
            g.members.retain(|m| m.value != id);
        }
        tracing::info!(resource = "User", id = %id, source = "scim", operation = "delete", "utilisateur supprimé");
        Ok(())
    }

    async fn delete_group(&self, id: Uuid) -> Result<(), DirectoryError> {
        let mut groups = self.groups.write().expect("in_memory lock poisoned");
        let before = groups.len();
        groups.retain(|g| g.id != id);
        if groups.len() == before {
            return Err(DirectoryError::NotFound);
        }
        tracing::info!(resource = "Group", id = %id, source = "scim", operation = "delete", "groupe supprimé");
        Ok(())
    }

    /// PATCH atomique : les opérations s'appliquent sur une copie de
    /// l'enregistrement, l'état n'est réécrit qu'au succès complet
    /// (équivalent de la transaction + FOR UPDATE du Core).
    async fn patch_user(&self, id: Uuid, ops: Vec<ldap_scim_core::PatchOp>) -> Result<User, DirectoryError> {
        let mut users = self.users.write().expect("in_memory lock poisoned");
        let Some(existing) = users.iter().find(|u| u.id == id).cloned() else {
            return Err(DirectoryError::NotFound);
        };
        let mut state = existing;
        for op in &ops {
            apply_user_op(&mut state, op)?;
        }
        // Contraintes vérifiées au commit, comme en base : unicité du
        // userName (insensible à la casse) et FK manager.
        check_user_name(&users, &state.user_name, Some(id))?;
        check_manager(&users, state.manager_id)?;
        state.last_modified = Utc::now();
        *users.iter_mut().find(|u| u.id == id).expect("déjà vérifié") = state.clone();
        tracing::info!(resource = "User", id = %id, source = "scim", operation = "patch", ops = ops.len(), "utilisateur patché");
        let groups = self.groups.read().expect("in_memory lock poisoned").clone();
        Ok(user_model(&state, &groups, &users))
    }

    async fn patch_group(&self, id: Uuid, ops: Vec<ldap_scim_core::PatchOp>) -> Result<Group, DirectoryError> {
        let users = self.users.read().expect("in_memory lock poisoned").clone();
        let mut groups = self.groups.write().expect("in_memory lock poisoned");
        let Some(existing) = groups.iter().find(|g| g.id == id).cloned() else {
            return Err(DirectoryError::NotFound);
        };
        let mut state = existing;
        for op in &ops {
            apply_group_op(&mut state, op)?;
        }
        // FK membres (un membre inconnif invalide le PATCH entier) et
        // display recalculé depuis le userName, comme à l'écriture.
        state.members = resolve_members(&users, &state.members)?;
        check_display_name(&groups, &state.display_name, Some(id))?;
        state.last_modified = Utc::now();
        *groups.iter_mut().find(|g| g.id == id).expect("déjà vérifié") = state.clone();
        tracing::info!(resource = "Group", id = %id, source = "scim", operation = "patch", ops = ops.len(), "groupe patché");
        Ok(group_model(&state, &users))
    }
}

// ---------------------------------------------------------------------------
// Filtrage. Évaluateur mémoire équivalent du compilateur SQL : même liste
// blanche d'attributs, mêmes types sémantiques (caseIgnore / caseExact /
// booléen / UUID), même sémantique « MÊME ÉLÉMENT » pour les filtres de
// valeur. Le fake n'essaie pas d'égaler le SQL — il reproduit les réponses
// observables par HTTP.
// ---------------------------------------------------------------------------

use ldap_scim_core::{AttrPath, ScimFilter, ScimValue};

/// Opérateur de comparaison.
#[derive(Clone, Copy, PartialEq)]
enum FOp {
    Eq,
    Co,
    Sw,
}

/// Valeur typée d'un champ de la liste blanche.
#[derive(Clone)]
enum FVal {
    /// caseIgnore (RFC 7643 §2.2) : comparaisons sans la casse.
    CiText(Option<String>),
    /// caseExact (`externalId`, `employeeNumber`) : binaire.
    ExactText(Option<String>),
    Bool(Option<bool>),
    Uuid(Option<Uuid>),
}

impl FVal {
    fn cmp(&self, op: FOp, value: &ScimValue, label: &str) -> Result<bool, DirectoryError> {
        match self {
            FVal::CiText(field) => {
                let ScimValue::Str(s) = value else {
                    return Err(invalid(&format!("valeur chaîne attendue pour {label}")));
                };
                Ok(match op {
                    FOp::Eq => field.as_deref().is_some_and(|f| f.eq_ignore_ascii_case(s)),
                    FOp::Co => field
                        .as_deref()
                        .is_some_and(|f| f.to_lowercase().contains(&s.to_lowercase())),
                    FOp::Sw => field
                        .as_deref()
                        .is_some_and(|f| f.to_lowercase().starts_with(&s.to_lowercase())),
                })
            }
            FVal::ExactText(field) => {
                let ScimValue::Str(s) = value else {
                    return Err(invalid(&format!("valeur chaîne attendue pour {label}")));
                };
                Ok(match op {
                    FOp::Eq => field.as_deref() == Some(s.as_str()),
                    // LIKE sensible à la casse pour un champ caseExact.
                    FOp::Co => field.as_deref().is_some_and(|f| f.contains(s.as_str())),
                    FOp::Sw => field.as_deref().is_some_and(|f| f.starts_with(s.as_str())),
                })
            }
            FVal::Bool(field) => {
                if op != FOp::Eq {
                    return Err(invalid(&format!("eq uniquement pour {label}")));
                }
                let ScimValue::Bool(b) = value else {
                    return Err(invalid(&format!(
                        "valeur booléenne attendue pour {label} (true/false, pas une chaîne)"
                    )));
                };
                Ok(*field == Some(*b))
            }
            FVal::Uuid(field) => {
                if op != FOp::Eq {
                    return Err(invalid(&format!("eq uniquement pour {label}")));
                }
                let ScimValue::Str(s) = value else {
                    return Err(invalid(&format!("valeur UUID (chaîne) attendue pour {label}")));
                };
                let uuid = Uuid::parse_str(s)
                    .map_err(|_| invalid(&format!("UUID invalide pour {label} : {s}")))?;
                Ok(*field == Some(uuid))
            }
        }
    }
}

fn f_label(path: &AttrPath) -> String {
    match &path.sub_attr {
        Some(sub) => format!("{}.{}", path.attr, sub),
        None => path.attr.clone(),
    }
}

/// Champ d'un enregistrement `users` (liste blanche du compilateur).
fn user_field(u: &UserRecord, path: &AttrPath) -> Result<FVal, DirectoryError> {
    let label = f_label(path);
    Ok(match (path.attr.as_str(), path.sub_attr.as_deref()) {
        ("id", None) => FVal::Uuid(Some(u.id)),
        ("externalid", None) => FVal::ExactText(u.external_id.clone()),
        ("username", None) => FVal::CiText(Some(u.user_name.clone())),
        ("active", None) => FVal::Bool(Some(u.active)),
        ("displayname", None) => FVal::CiText(u.display_name.clone()),
        ("employeenumber", None) => FVal::ExactText(u.employee_number.clone()),
        ("department", None) => FVal::CiText(u.department.clone()),
        ("name", Some("formatted")) => FVal::CiText(u.name.as_ref().and_then(|n| n.formatted.clone())),
        ("name", Some("familyname")) => {
            FVal::CiText(u.name.as_ref().and_then(|n| n.family_name.clone()))
        }
        ("name", Some("givenname")) => {
            FVal::CiText(u.name.as_ref().and_then(|n| n.given_name.clone()))
        }
        ("manager", Some("value")) => FVal::Uuid(u.manager_id),
        _ => return Err(invalid(&format!("attribut inconnu : {label}"))),
    })
}

/// Champ d'un élément `emails` (scope du filtre de valeur).
fn email_field_typed(e: &Email, attr: &str) -> Result<FVal, DirectoryError> {
    Ok(match attr {
        "value" => FVal::CiText(Some(e.value.clone())),
        "type" => FVal::CiText(e.email_type.clone()),
        "primary" => FVal::Bool(e.primary),
        other => return Err(invalid(&format!("attribut inconnu : emails.{other}"))),
    })
}

/// Filtre interne d'un valuePath, évalué sur UN élément : toutes les
/// conditions portent sur le MÊME élément (RFC 7644 §3.4.2.2).
fn eval_elem_filter<T>(
    item: &T,
    field: &dyn Fn(&T, &str) -> Result<FVal, DirectoryError>,
    filter: &ScimFilter,
) -> Result<bool, DirectoryError> {
    match filter {
        ScimFilter::And(a, b) => {
            Ok(eval_elem_filter(item, field, a)? && eval_elem_filter(item, field, b)?)
        }
        ScimFilter::Or(a, b) => {
            Ok(eval_elem_filter(item, field, a)? || eval_elem_filter(item, field, b)?)
        }
        ScimFilter::Eq(p, v) => field(item, &p.attr)?.cmp(FOp::Eq, v, &p.attr),
        ScimFilter::Co(p, v) => field(item, &p.attr)?.cmp(FOp::Co, v, &p.attr),
        ScimFilter::Sw(p, v) => field(item, &p.attr)?.cmp(FOp::Sw, v, &p.attr),
    }
}

/// Un valuePath nu (emails[type eq "work"]) est représenté par le marqueur
/// `Eq(path, Bool(true))` (contrat du parser du Core).
fn is_bare_value_path(op: FOp, value: &ScimValue) -> bool {
    op == FOp::Eq && matches!(value, ScimValue::Bool(true))
}

/// Évalue une comparaison (Eq/Co/Sw) contre un utilisateur.
fn eval_user_cmp(
    u: &UserRecord,
    groups: &[GroupRecord],
    path: &AttrPath,
    value: &ScimValue,
    op: FOp,
) -> Result<bool, DirectoryError> {
    let label = f_label(path);
    if let Some(inner) = &path.value_filter {
        // Filtre de valeur : UN élément, toutes conditions dessus.
        return match path.attr.as_str() {
            "emails" => {
                if let Some(sub) = &path.sub_attr {
                    for e in &u.emails {
                        if eval_elem_filter(e, &email_field_typed, inner)?
                            && email_field_typed(e, sub)?.cmp(op, value, &label)?
                        {
                            return Ok(true);
                        }
                    }
                    Ok(false)
                } else if is_bare_value_path(op, value) {
                    for e in &u.emails {
                        if eval_elem_filter(e, &email_field_typed, inner)? {
                            return Ok(true);
                        }
                    }
                    Ok(false)
                } else {
                    Err(invalid(&format!(
                        "valuePath nu sur {label} : existence uniquement"
                    )))
                }
            }
            "groups" => {
                let ids: Vec<Uuid> = groups
                    .iter()
                    .filter(|g| g.members.iter().any(|m| m.value == u.id))
                    .map(|g| g.id)
                    .collect();
                let group_field = |id: &Uuid, attr: &str| -> Result<FVal, DirectoryError> {
                    match attr {
                        "value" => Ok(FVal::Uuid(Some(*id))),
                        other => Err(invalid(&format!("attribut inconnu : groups.{other}"))),
                    }
                };
                if let Some(sub) = &path.sub_attr {
                    if sub != "value" {
                        return Err(invalid(&format!("attribut inconnu : groups.{sub}")));
                    }
                    for id in &ids {
                        if eval_elem_filter(id, &group_field, inner)?
                            && group_field(id, "value")?.cmp(op, value, &label)?
                        {
                            return Ok(true);
                        }
                    }
                    Ok(false)
                } else if is_bare_value_path(op, value) {
                    for id in &ids {
                        if eval_elem_filter(id, &group_field, inner)? {
                            return Ok(true);
                        }
                    }
                    Ok(false)
                } else {
                    Err(invalid(&format!(
                        "valuePath nu sur {label} : existence uniquement"
                    )))
                }
            }
            other => Err(invalid(&format!("filtre de valeur interdit sur {other}"))),
        };
    }
    match path.attr.as_str() {
        // Collections : une condition d'existence autonome (EXISTS SQL).
        "emails" => {
            let Some(sub) = path.sub_attr.as_deref() else {
                return Err(invalid(&format!("attribut inconnu : {label}")));
            };
            for e in &u.emails {
                if email_field_typed(e, sub)?.cmp(op, value, &label)? {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        "groups" => {
            if path.sub_attr.as_deref() != Some("value") {
                return Err(invalid(&format!("attribut inconnu : {label}")));
            }
            for g in groups.iter().filter(|g| g.members.iter().any(|m| m.value == u.id)) {
                if FVal::Uuid(Some(g.id)).cmp(op, value, &label)? {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        _ => user_field(u, path)?.cmp(op, value, &label),
    }
}

/// Évalue un filtre complet contre un utilisateur.
fn eval_user_filter(
    u: &UserRecord,
    groups: &[GroupRecord],
    filter: &ScimFilter,
) -> Result<bool, DirectoryError> {
    match filter {
        ScimFilter::And(a, b) => {
            Ok(eval_user_filter(u, groups, a)? && eval_user_filter(u, groups, b)?)
        }
        ScimFilter::Or(a, b) => Ok(eval_user_filter(u, groups, a)? || eval_user_filter(u, groups, b)?),
        ScimFilter::Eq(p, v) => eval_user_cmp(u, groups, p, v, FOp::Eq),
        ScimFilter::Co(p, v) => eval_user_cmp(u, groups, p, v, FOp::Co),
        ScimFilter::Sw(p, v) => eval_user_cmp(u, groups, p, v, FOp::Sw),
    }
}

/// Champ d'un enregistrement `groups`.
fn group_field(g: &GroupRecord, path: &AttrPath) -> Result<FVal, DirectoryError> {
    let label = f_label(path);
    Ok(match (path.attr.as_str(), path.sub_attr.as_deref()) {
        ("id", None) => FVal::Uuid(Some(g.id)),
        ("externalid", None) => FVal::ExactText(g.external_id.clone()),
        ("displayname", None) => FVal::CiText(Some(g.display_name.clone())),
        _ => return Err(invalid(&format!("attribut inconnu : {label}"))),
    })
}

/// Évalue une comparaison contre un groupe.
fn eval_group_cmp(
    g: &GroupRecord,
    path: &AttrPath,
    value: &ScimValue,
    op: FOp,
) -> Result<bool, DirectoryError> {
    let label = f_label(path);
    if let Some(inner) = &path.value_filter {
        if path.attr != "members" {
            return Err(invalid(&format!("filtre de valeur interdit sur {label}")));
        }
        let member_field = |id: &Uuid, attr: &str| -> Result<FVal, DirectoryError> {
            match attr {
                "value" => Ok(FVal::Uuid(Some(*id))),
                other => Err(invalid(&format!("attribut inconnu : members.{other}"))),
            }
        };
        let ids: Vec<Uuid> = g.members.iter().map(|m| m.value).collect();
        if let Some(sub) = &path.sub_attr {
            if sub != "value" {
                return Err(invalid(&format!("attribut inconnu : members.{sub}")));
            }
            for id in &ids {
                if eval_elem_filter(id, &member_field, inner)?
                    && member_field(id, "value")?.cmp(op, value, &label)?
                {
                    return Ok(true);
                }
            }
            return Ok(false);
        }
        if !is_bare_value_path(op, value) {
            return Err(invalid(&format!(
                "valuePath nu sur {label} : existence uniquement"
            )));
        }
        for id in &ids {
            if eval_elem_filter(id, &member_field, inner)? {
                return Ok(true);
            }
        }
        return Ok(false);
    }
    match path.attr.as_str() {
        "members" => {
            if path.sub_attr.as_deref() != Some("value") {
                return Err(invalid(&format!("attribut inconnu : {label}")));
            }
            for m in &g.members {
                if FVal::Uuid(Some(m.value)).cmp(op, value, &label)? {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        _ => group_field(g, path)?.cmp(op, value, &label),
    }
}

/// Évalue un filtre complet contre un groupe.
fn eval_group_filter(g: &GroupRecord, filter: &ScimFilter) -> Result<bool, DirectoryError> {
    match filter {
        ScimFilter::And(a, b) => Ok(eval_group_filter(g, a)? && eval_group_filter(g, b)?),
        ScimFilter::Or(a, b) => Ok(eval_group_filter(g, a)? || eval_group_filter(g, b)?),
        ScimFilter::Eq(p, v) => eval_group_cmp(g, p, v, FOp::Eq),
        ScimFilter::Co(p, v) => eval_group_cmp(g, p, v, FOp::Co),
        ScimFilter::Sw(p, v) => eval_group_cmp(g, p, v, FOp::Sw),
    }
}
