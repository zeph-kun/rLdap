//! Sémantique PATCH (RFC 7644 §3.5.2) : LA source de vérité unique.
//!
//! Ce module contient l'application des `PatchOp` sur un état en mémoire
//! (`UserState`/`GroupState`) : fusion sans path, add/remove/replace avec
//! ou sans path, `valuePath` (`emails[type eq "work"].value`), champs
//! protégés (`id`, `groups`), contraintes (`userName`, `active`,
//! `displayName` non supprimables), dédoublonnage des `members`. Les
//! fonctions sont PURES : état + `PatchOp` → nouvel état ou
//! [`DirectoryError::Invalid`].
//!
//! Les adapters ne font que charger l'état, appeler [`apply_user_ops`] /
//! [`apply_group_ops`], puis persister le résultat :
//! - `pg` : ligne verrouillée `FOR UPDATE` → application → réécriture en
//!   une requête dans la transaction (atomicité) ; le HACHAGE du mot de
//!   passe et le SQL restent dans `pg` ;
//! - `memory` (fake des vues) : copie de l'enregistrement → application →
//!   réécriture au succès complet.
//!
//! Le mot de passe n'est jamais haché ici : l'état porte un
//! [`PasswordChange`] et l'adapter décide de la forme persistée (hash
//! argon2id pour PostgreSQL, clair jamais renvoyé pour le fake).

use std::collections::HashSet;

use serde_json::Value;
use uuid::Uuid;

use crate::error::DirectoryError;
use crate::filter::{AttrPath, ScimFilter, ScimValue};
use crate::model::{Email, Name, PatchOp};

/// Nature d'une opération PATCH (RFC 7644 §3.5.2).
#[derive(Clone, Copy, PartialEq)]
enum OpKind {
    Add,
    Replace,
    Remove,
}

/// Effet des opérations PATCH sur le mot de passe. Le module `patch` ne
/// hache pas : l'adapter traduit [`PasswordChange::Set`] vers sa forme
/// persistée (hash argon2id dans `pg`, clair jamais exposé dans `memory`).
#[derive(Debug, Clone, PartialEq)]
pub enum PasswordChange {
    /// Aucune opération ne touche au mot de passe : conserver le persisté.
    Unchanged,
    /// `remove password` : effacer le mot de passe.
    Removed,
    /// `add`/`replace password` : valeur en clair à persister par l'adapter.
    Set(String),
}

/// État modifiable d'un utilisateur, chargé par l'adapter, modifié en
/// mémoire par [`apply_user_ops`], puis persisté par l'adapter.
#[derive(Debug, Clone)]
pub struct UserState {
    pub external_id: Option<String>,
    pub user_name: String,
    pub name: Option<Name>,
    pub display_name: Option<String>,
    pub emails: Vec<Email>,
    pub active: bool,
    pub password: PasswordChange,
    pub employee_number: Option<String>,
    pub department: Option<String>,
    pub manager_id: Option<Uuid>,
}

/// État modifiable d'un groupe + ses membres (UUIDs ; `display`/`$ref` sont
/// recalculés à la lecture).
#[derive(Debug, Clone)]
pub struct GroupState {
    pub external_id: Option<String>,
    pub display_name: String,
    pub members: Vec<Uuid>,
}

/// Clé de l'extension enterprise dans un objet PATCH, en MINUSCULES : les
/// clés d'objets entrants sont comparées sans la casse. Un `match` exige
/// un littéral : cette valeur DOIT rester égale à la forme minuscule de
/// [`crate::model::ENTERPRISE_USER_SCHEMA`] (source de vérité).
const ENTERPRISE_KEY_LC: &str = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:user";

fn invalid(msg: &str) -> DirectoryError {
    DirectoryError::Invalid(msg.into())
}

/// Applique une suite d'opérations PATCH à un état utilisateur. Pures :
/// toute erreur laisse `state` dans un état intermédiaire non persisté —
/// l'adapter ne réécrit qu'au succès complet.
pub fn apply_user_ops(state: &mut UserState, ops: &[PatchOp]) -> Result<(), DirectoryError> {
    for op in ops {
        apply_user_op(state, op)?;
    }
    Ok(())
}

/// Applique une suite d'opérations PATCH à un état groupe.
pub fn apply_group_ops(state: &mut GroupState, ops: &[PatchOp]) -> Result<(), DirectoryError> {
    for op in ops {
        apply_group_op(state, op)?;
    }
    Ok(())
}

/// Dédoublonne en conservant l'ordre.
pub fn dedup_members(members: Vec<Uuid>) -> Vec<Uuid> {
    let mut seen = HashSet::new();
    members.into_iter().filter(|u| seen.insert(*u)).collect()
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
    let compare = |p: &AttrPath,
                   v: &ScimValue,
                   f: &dyn Fn(&str, &str) -> bool|
     -> Result<bool, DirectoryError> {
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
        ScimFilter::Sw(p, v) => {
            compare(p, v, &|a, b| a.to_lowercase().starts_with(&b.to_lowercase()))
        }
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

/// Refuse un `sub_attr` là où il n'a pas de sens (`userName`, `active`...).
fn no_sub_attr(p: &AttrPath, attr: &str) -> Result<(), DirectoryError> {
    if p.sub_attr.is_some() {
        return Err(invalid(&format!("{attr} : sous-attribut non supporté")));
    }
    Ok(())
}

// --------------------------------------------------------- PATCH : utilisateur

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
            // Le module ne hache pas : l'adapter persiste la forme adaptée.
            "password" => state.password = PasswordChange::Set(expect_str(v, "password")?),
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
            ENTERPRISE_KEY_LC => merge_enterprise(state, v)?,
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
            state.password = match kind {
                OpKind::Remove => PasswordChange::Removed,
                _ => PasswordChange::Set(expect_str(value, "password")?),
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

// ------------------------------------------------------------- PATCH : groupe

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
