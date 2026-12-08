//! Évaluation en mémoire des filtres SCIM — l'équivalent EXACT du
//! compilateur SQL ([`super::compile`]) : même liste blanche
//! d'attributs, mêmes types sémantiques (caseIgnore / caseExact / booléen
//! / UUID), même sémantique « MÊME ÉLÉMENT » pour les filtres de valeur
//! (RFC 7644 §3.4.2.2). Toute divergence entre le SQL et cet évaluateur
//! est une divergence de comportement : les tests d'équivalence du Core
//! (`tests/filter_equivalence.rs`) la rendent rouge.
//!
//! L'évaluation se fait sur les modèles de sortie ([`User`], [`Group`]) :
//! c'est ce que les vues observent. Utilisé par l'adapter en mémoire
//! (`crate::memory`) et par le cache (`crate::cache`) pour
//! `list_*_filtered`.

use uuid::Uuid;

use crate::error::DirectoryError;
use crate::model::{Email, Group, User};

use super::{AttrPath, ScimFilter, ScimValue};

fn invalid(msg: &str) -> DirectoryError {
    DirectoryError::Invalid(msg.to_string())
}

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
                // `lower()` de PostgreSQL abaisse aussi l'hors-ASCII
                // (`É` → `é`) : même repli que `co` et `sw`.
                Ok(match op {
                    FOp::Eq => field
                        .as_deref()
                        .is_some_and(|f| f.to_lowercase() == s.to_lowercase()),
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
                    return Err(invalid(&format!(
                        "valeur UUID (chaîne) attendue pour {label}"
                    )));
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

/// Champ d'un [`User`] (liste blanche du compilateur).
fn user_field(u: &User, path: &AttrPath) -> Result<FVal, DirectoryError> {
    let label = f_label(path);
    Ok(match (path.attr.as_str(), path.sub_attr.as_deref()) {
        ("id", None) => FVal::Uuid(Some(u.id)),
        ("externalid", None) => FVal::ExactText(u.external_id.clone()),
        ("username", None) => FVal::CiText(Some(u.user_name.clone())),
        ("active", None) => FVal::Bool(Some(u.active)),
        ("displayname", None) => FVal::CiText(u.display_name.clone()),
        ("employeenumber", None) => FVal::ExactText(
            u.enterprise
                .as_ref()
                .and_then(|e| e.employee_number.clone()),
        ),
        ("department", None) => {
            FVal::CiText(u.enterprise.as_ref().and_then(|e| e.department.clone()))
        }
        ("name", Some("formatted")) => {
            FVal::CiText(u.name.as_ref().and_then(|n| n.formatted.clone()))
        }
        ("name", Some("familyname")) => {
            FVal::CiText(u.name.as_ref().and_then(|n| n.family_name.clone()))
        }
        ("name", Some("givenname")) => {
            FVal::CiText(u.name.as_ref().and_then(|n| n.given_name.clone()))
        }
        ("manager", Some("value")) => FVal::Uuid(
            u.enterprise
                .as_ref()
                .and_then(|e| e.manager.as_ref().map(|m| m.value)),
        ),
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
    u: &User,
    groups: &[Uuid],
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
                    for id in groups {
                        if eval_elem_filter(id, &group_field, inner)?
                            && group_field(id, "value")?.cmp(op, value, &label)?
                        {
                            return Ok(true);
                        }
                    }
                    Ok(false)
                } else if is_bare_value_path(op, value) {
                    for id in groups {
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
            for id in groups {
                if FVal::Uuid(Some(*id)).cmp(op, value, &label)? {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        _ => user_field(u, path)?.cmp(op, value, &label),
    }
}

/// Évalue un filtre complet contre un [`User`]. Pures : mêmes attributs,
/// mêmes types et mêmes erreurs que la compilation SQL.
pub fn eval_user(filter: &ScimFilter, user: &User) -> Result<bool, DirectoryError> {
    let groups: Vec<Uuid> = user.groups.iter().map(|g| g.value).collect();
    eval_user_in_groups(filter, user, &groups)
}

/// Comme [`eval_user`], les groupes de l'utilisateur étant donnés à part
/// (`groups.value`) : le cache évalue ainsi son entrée stockée, dont
/// `User.groups` est vide, sans la cloner.
pub fn eval_user_in_groups(
    filter: &ScimFilter,
    user: &User,
    groups: &[Uuid],
) -> Result<bool, DirectoryError> {
    match filter {
        ScimFilter::And(a, b) => {
            Ok(eval_user_in_groups(a, user, groups)? && eval_user_in_groups(b, user, groups)?)
        }
        ScimFilter::Or(a, b) => {
            Ok(eval_user_in_groups(a, user, groups)? || eval_user_in_groups(b, user, groups)?)
        }
        ScimFilter::Eq(p, v) => eval_user_cmp(user, groups, p, v, FOp::Eq),
        ScimFilter::Co(p, v) => eval_user_cmp(user, groups, p, v, FOp::Co),
        ScimFilter::Sw(p, v) => eval_user_cmp(user, groups, p, v, FOp::Sw),
    }
}

/// Champ d'un [`Group`].
fn group_field(g: &Group, path: &AttrPath) -> Result<FVal, DirectoryError> {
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
    g: &Group,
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

/// Évalue un filtre complet contre un [`Group`].
pub fn eval_group(filter: &ScimFilter, group: &Group) -> Result<bool, DirectoryError> {
    match filter {
        ScimFilter::And(a, b) => Ok(eval_group(a, group)? && eval_group(b, group)?),
        ScimFilter::Or(a, b) => Ok(eval_group(a, group)? || eval_group(b, group)?),
        ScimFilter::Eq(p, v) => eval_group_cmp(group, p, v, FOp::Eq),
        ScimFilter::Co(p, v) => eval_group_cmp(group, p, v, FOp::Co),
        ScimFilter::Sw(p, v) => eval_group_cmp(group, p, v, FOp::Sw),
    }
}
