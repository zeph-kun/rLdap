//! Compilation SQL des filtres SCIM. Deux invariants (SPEC.md, sécurité) :
//!
//! - **Liste blanche** : seuls les attributs connus mappent vers des
//!   littéraux SQL de colonnes ; tout le reste est `Invalid`.
//! - **Paramètres liés uniquement** : une valeur utilisateur n'apparaît
//!   JAMAIS dans la clause, uniquement dans `binds` via des placeholders
//!   `$N` (N = position 1-based dans `binds` après push).
//!
//! Sémantique des collections (cas crucial M2) : un filtre de valeur
//! `emails[...]` compile en UN SEUL `EXISTS` dont toutes les conditions
//! portent sur le même élément ; `emails.type eq ... and emails.value
//! co ...` compile en deux `EXISTS` indépendants, qui peuvent matcher
//! deux emails différents.
//!
//! Comparaisons de chaînes : insensibles à la casse via `lower()`, sauf
//! attributs caseExact (`externalId`, `employeeNumber`, RFC 7643) comparés
//! en binaire. `co`/`sw` bindent un motif LIKE pré-wrapé (`%...%` / `...%`)
//! et échappé (`%`, `_`, `\`), avec `ESCAPE '\'` : les jokers éventuels de
//! la valeur sont des littéraux, pas des wildcards.

use crate::error::DirectoryError;
use uuid::Uuid;

use super::{AttrPath, ScimFilter, ScimValue, SqlBind};

/// Opérateur de comparaison, extrait du variant de [`ScimFilter`].
#[derive(Clone, Copy, PartialEq)]
enum Op {
    Eq,
    Co,
    Sw,
}

/// Type sémantique d'un champ de la liste blanche.
#[derive(Clone, Copy)]
enum Ty {
    /// Comparaison insensible à la casse (`lower(col) = lower($N)`).
    CiText,
    /// Attribut caseExact : comparaison binaire sensible.
    ExactText,
    /// Attribut booléen : `eq` uniquement, valeur `ScimValue::Bool`.
    Bool,
    /// Attribut UUID : `eq` uniquement, valeur UUID valide.
    Uuid,
}

/// Un champ SQL concret.
struct Field {
    sql: &'static str,
    ty: Ty,
}

/// Où et comment comparer un champ.
enum Place {
    /// Colonne directe de `users`/`groups`.
    Col(Field),
    /// Condition d'existence dans une collection : jsonb (`emails`) ou
    /// table d'appartenance (`memberships`).
    Exists {
        from: &'static str,
        alias: &'static str,
        join: Option<&'static str>,
        field: Field,
    },
}

/// Contexte de résolution : filtre User/Group au premier niveau, ou
/// l'intérieur d'un filtre de valeur (les noms y désignent des
/// sous-attributs de l'élément, RFC 7644 §3.4.2.2).
#[derive(Clone, Copy)]
enum Scope {
    User,
    Group,
    EmailsElem,
    GroupsElem,
    MembersElem,
}

fn invalid(msg: impl Into<String>) -> DirectoryError {
    DirectoryError::Invalid(msg.into())
}

/// Pousse une valeur dans `binds` et retourne la position 1-based du
/// placeholder correspondant (contrat : numéro APRÈS push).
fn push(binds: &mut Vec<SqlBind>, bind: SqlBind) -> usize {
    binds.push(bind);
    binds.len()
}

/// Échappe les jokers LIKE : la valeur filtrée est un littéral.
fn escape_like(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_")
}

/// Libellé lisible d'un chemin, pour les messages d'erreur.
fn label(path: &AttrPath) -> String {
    match &path.sub_attr {
        Some(sub) => format!("{}.{}", path.attr, sub),
        None => path.attr.clone(),
    }
}

/// Résolution d'un chemin dans la liste blanche du scope courant.
/// Attribut inconnu, sous-attribut inconnu ou attribut complexe nu →
/// `Invalid`.
fn resolve(scope: Scope, path: &AttrPath) -> Result<Place, DirectoryError> {
    let attr = path.attr.as_str();
    let sub = path.sub_attr.as_deref();
    let place = match (scope, attr, sub) {
        // ---------------------------------------------------- User (u)
        (Scope::User, "id", None) => col("u.id", Ty::Uuid),
        (Scope::User, "externalid", None) => col("u.external_id", Ty::ExactText),
        (Scope::User, "username", None) => col("u.user_name", Ty::CiText),
        (Scope::User, "active", None) => col("u.active", Ty::Bool),
        (Scope::User, "displayname", None) => col("u.display_name", Ty::CiText),
        (Scope::User, "employeenumber", None) => col("u.employee_number", Ty::ExactText),
        (Scope::User, "department", None) => col("u.department", Ty::CiText),
        (Scope::User, "name", Some("formatted")) => col("u.formatted_name", Ty::CiText),
        (Scope::User, "name", Some("familyname")) => col("u.family_name", Ty::CiText),
        (Scope::User, "name", Some("givenname")) => col("u.given_name", Ty::CiText),
        (Scope::User, "manager", Some("value")) => col("u.manager_id", Ty::Uuid),
        (Scope::User, "emails", Some("value")) => exists(
            "jsonb_array_elements(u.emails)",
            "e",
            None,
            "e->>'value'",
            Ty::CiText,
        ),
        (Scope::User, "emails", Some("type")) => exists(
            "jsonb_array_elements(u.emails)",
            "e",
            None,
            "e->>'type'",
            Ty::CiText,
        ),
        (Scope::User, "emails", Some("primary")) => exists(
            "jsonb_array_elements(u.emails)",
            "e",
            None,
            "(e->>'primary')::boolean",
            Ty::Bool,
        ),
        (Scope::User, "groups", Some("value")) => exists(
            "memberships",
            "mg",
            Some("mg.user_id = u.id"),
            "mg.group_id",
            Ty::Uuid,
        ),
        // --------------------------------------------------- Group (g)
        (Scope::Group, "id", None) => col("g.id", Ty::Uuid),
        (Scope::Group, "externalid", None) => col("g.external_id", Ty::ExactText),
        (Scope::Group, "displayname", None) => col("g.display_name", Ty::CiText),
        (Scope::Group, "members", Some("value")) => exists(
            "memberships",
            "m",
            Some("m.group_id = g.id"),
            "m.user_id",
            Ty::Uuid,
        ),
        // ---------------------------------------- scopes « élément »
        // Filtrage de valeur emails[...] : sous-attributs de l'élément e.
        (Scope::EmailsElem, "value", None) => col("e->>'value'", Ty::CiText),
        (Scope::EmailsElem, "type", None) => col("e->>'type'", Ty::CiText),
        (Scope::EmailsElem, "primary", None) => col("(e->>'primary')::boolean", Ty::Bool),
        // groups[...] : sous-attributs de l'élément mg (memberships).
        (Scope::GroupsElem, "value", None) => col("mg.group_id", Ty::Uuid),
        // members[...] : sous-attributs de l'élément m (memberships).
        (Scope::MembersElem, "value", None) => col("m.user_id", Ty::Uuid),
        _ => return Err(invalid(format!("attribut inconnu : {}", label(path)))),
    };
    Ok(place)
}

fn col(sql: &'static str, ty: Ty) -> Place {
    Place::Col(Field { sql, ty })
}

fn exists(
    from: &'static str,
    alias: &'static str,
    join: Option<&'static str>,
    sql: &'static str,
    ty: Ty,
) -> Place {
    Place::Exists {
        from,
        alias,
        join,
        field: Field { sql, ty },
    }
}

/// Vérifie qu'une comparaison est possible sur ce type SANS rien lier :
/// appelée avant de compiler les conditions internes d'un filtre de
/// valeur pour qu'aucun bind ne fuit en cas d'erreur.
fn validate(op: Op, ty: Ty, value: &ScimValue, label: &str) -> Result<(), DirectoryError> {
    let ok = match ty {
        Ty::CiText | Ty::ExactText => matches!(value, ScimValue::Str(_)),
        Ty::Bool => op == Op::Eq && matches!(value, ScimValue::Bool(_)),
        Ty::Uuid => {
            op == Op::Eq && matches!(value, ScimValue::Str(s) if Uuid::parse_str(s).is_ok())
        }
    };
    if ok {
        Ok(())
    } else {
        Err(invalid(format!(
            "valeur ou opérateur invalide pour {label}"
        )))
    }
}

/// Compile une comparaison simple sur un champ, selon son type
/// sémantique. La valeur est TOUJOURS liée, jamais interpolée.
fn simple_cmp(
    op: Op,
    field: &Field,
    value: &ScimValue,
    label: &str,
    binds: &mut Vec<SqlBind>,
) -> Result<String, DirectoryError> {
    match field.ty {
        Ty::CiText | Ty::ExactText => {
            let ScimValue::Str(s) = value else {
                return Err(invalid(format!("valeur chaîne attendue pour {label}")));
            };
            let ci = matches!(field.ty, Ty::CiText);
            match op {
                Op::Eq => {
                    let n = push(binds, SqlBind::Text(s.clone()));
                    Ok(if ci {
                        format!("lower({}) = lower(${n})", field.sql)
                    } else {
                        format!("{} = ${n}", field.sql)
                    })
                }
                // co / sw : motif LIKE bindé, pré-wrapé et échappé. Pour
                // un champ caseExact, LIKE reste sensible à la casse.
                Op::Co | Op::Sw => {
                    let folded = if ci { s.to_lowercase() } else { s.clone() };
                    let needle = escape_like(&folded);
                    let pattern = if op == Op::Co {
                        format!("%{needle}%")
                    } else {
                        format!("{needle}%")
                    };
                    let n = push(binds, SqlBind::Text(pattern));
                    let column = if ci {
                        format!("lower({})", field.sql)
                    } else {
                        field.sql.to_string()
                    };
                    Ok(format!("{column} LIKE ${n} ESCAPE '\\'"))
                }
            }
        }
        Ty::Bool => {
            if op != Op::Eq {
                return Err(invalid(format!("eq uniquement pour {label}")));
            }
            let ScimValue::Bool(b) = value else {
                return Err(invalid(format!(
                    "valeur booléenne attendue pour {label} (true/false, pas une chaîne)"
                )));
            };
            let n = push(binds, SqlBind::Bool(*b));
            Ok(format!("{} = ${n}", field.sql))
        }
        Ty::Uuid => {
            if op != Op::Eq {
                return Err(invalid(format!("eq uniquement pour {label}")));
            }
            let ScimValue::Str(s) = value else {
                return Err(invalid(format!(
                    "valeur UUID (chaîne) attendue pour {label}"
                )));
            };
            let uuid = Uuid::parse_str(s)
                .map_err(|_| invalid(format!("UUID invalide pour {label} : {s}")))?;
            let n = push(binds, SqlBind::Text(uuid.to_string()));
            Ok(format!("{} = ${n}::uuid", field.sql))
        }
    }
}

/// Compile un nœud de l'AST dans le scope donné.
fn compile_expr(
    f: &ScimFilter,
    scope: Scope,
    binds: &mut Vec<SqlBind>,
) -> Result<String, DirectoryError> {
    match f {
        ScimFilter::And(l, r) => {
            let left = compile_expr(l, scope, binds)?;
            let right = compile_expr(r, scope, binds)?;
            Ok(format!("({left} AND {right})"))
        }
        ScimFilter::Or(l, r) => {
            let left = compile_expr(l, scope, binds)?;
            let right = compile_expr(r, scope, binds)?;
            Ok(format!("({left} OR {right})"))
        }
        ScimFilter::Eq(p, v) => compile_cmp(Op::Eq, p, v, scope, binds),
        ScimFilter::Co(p, v) => compile_cmp(Op::Co, p, v, scope, binds),
        ScimFilter::Sw(p, v) => compile_cmp(Op::Sw, p, v, scope, binds),
    }
}

/// Compile une comparaison (Eq/Co/Sw) sur un chemin.
fn compile_cmp(
    op: Op,
    path: &AttrPath,
    value: &ScimValue,
    scope: Scope,
    binds: &mut Vec<SqlBind>,
) -> Result<String, DirectoryError> {
    let label = label(path);

    if let Some(inner) = &path.value_filter {
        // Filtre de valeur : UN SEUL EXISTS, toutes les conditions
        // portent sur le MÊME élément de la collection.
        let (elem_scope, from, alias, join) = match (scope, path.attr.as_str()) {
            (Scope::User, "emails") => (
                Scope::EmailsElem,
                "jsonb_array_elements(u.emails)",
                "e",
                None,
            ),
            (Scope::User, "groups") => (
                Scope::GroupsElem,
                "memberships",
                "mg",
                Some("mg.user_id = u.id"),
            ),
            (Scope::Group, "members") => (
                Scope::MembersElem,
                "memberships",
                "m",
                Some("m.group_id = g.id"),
            ),
            _ => return Err(invalid(format!("filtre de valeur interdit sur {label}"))),
        };
        // Toute erreur sur la comparaison externe (marqueur invalide,
        // valeur mal typée) est détectée AVANT de lier les conditions
        // internes : aucun bind ne fuit en cas d'erreur.
        let outer: Option<(Field, String)> = match &path.sub_attr {
            Some(sub) => {
                let sub_path = AttrPath {
                    attr: sub.clone(),
                    sub_attr: None,
                    value_filter: None,
                };
                match resolve(elem_scope, &sub_path)? {
                    Place::Col(field) => {
                        let sub_label = format!("{label}.{sub}");
                        validate(op, field.ty, value, &sub_label)?;
                        Some((field, sub_label))
                    }
                    Place::Exists { .. } => {
                        return Err(invalid(format!(
                            "sous-attribut de collection inattendu : {sub}"
                        )));
                    }
                }
            }
            None => match (op, value) {
                (Op::Eq, ScimValue::Bool(true)) => None, // valuePath nu
                _ => {
                    return Err(invalid(format!(
                        "valuePath nu sur {label} : Eq(Bool(true)) uniquement"
                    )));
                }
            },
        };

        // Les conditions de l'élément sont liées en premier : elles
        // apparaissent avant la comparaison externe dans le texte source.
        let inner_sql = compile_expr(inner, elem_scope, binds)?;

        let mut conds = Vec::with_capacity(3);
        if let Some(join) = join {
            conds.push(join.to_string());
        }
        conds.push(inner_sql);
        if let Some((field, sub_label)) = outer {
            conds.push(simple_cmp(op, &field, value, &sub_label, binds)?);
        }
        return Ok(format!(
            "EXISTS (SELECT 1 FROM {from} {alias} WHERE {})",
            conds.join(" AND ")
        ));
    }

    // Chemin simple : colonne ou condition d'existence autonome.
    match resolve(scope, path)? {
        Place::Col(field) => simple_cmp(op, &field, value, &label, binds),
        Place::Exists {
            from,
            alias,
            join,
            field,
        } => {
            let cond = simple_cmp(op, &field, value, &label, binds)?;
            Ok(match join {
                Some(join) => {
                    format!("EXISTS (SELECT 1 FROM {from} {alias} WHERE {join} AND {cond})")
                }
                None => format!("EXISTS (SELECT 1 FROM {from} {alias} WHERE {cond})"),
            })
        }
    }
}

/// Compile un filtre `User` en clause SQL sur l'alias `u`.
pub(super) fn compile_user(
    filter: &ScimFilter,
    binds: &mut Vec<SqlBind>,
) -> Result<String, DirectoryError> {
    compile_expr(filter, Scope::User, binds)
}

/// Compile un filtre `Group` en clause SQL sur l'alias `g`.
pub(super) fn compile_group(
    filter: &ScimFilter,
    binds: &mut Vec<SqlBind>,
) -> Result<String, DirectoryError> {
    compile_expr(filter, Scope::Group, binds)
}
