//! Filtres SCIM (RFC 7644 §3.4.2) : AST typé, parser (pest) et compilation
//! SQL paramétrée. Le même parser sert aux `path` de PATCH (RFC 7644 §3.5.2).
//!
//! Invariants SPEC.md M2 :
//! - opérateurs `eq`, `co`, `sw`, `and`, `or`, parenthèses ; tout autre
//!   opérateur (`ne`, `gt`, `pr`, ...) est refusé (→ 400 `invalidFilter`) ;
//! - noms d'attributs et opérateurs insensibles à la casse ;
//! - sous-attributs (`emails.type`) et filtres de valeur
//!   (`emails[type eq "work"]`) ;
//! - la compilation SQL n'utilise QUE des paramètres liés et une liste
//!   blanche d'attributs : l'injection SQL est impossible par construction.

use crate::error::DirectoryError;

/// Valeur littérale d'une comparaison de filtre.
#[derive(Debug, Clone, PartialEq)]
pub enum ScimValue {
    Str(String),
    Bool(bool),
    Number(f64),
}

/// Chemin d'attribut canonique (noms et sous-attributs en minuscules).
///
/// - `emails.type` → `attr = "emails"`, `sub_attr = Some("type")` ;
/// - `emails[type eq "work"].value` → `attr = "emails"`,
///   `value_filter = Some(...)` (le filtre s'applique à l'élément de la
///   collection), `sub_attr = Some("value")` ;
/// - `userName` → `attr = "username"`.
#[derive(Debug, Clone, PartialEq)]
pub struct AttrPath {
    pub attr: String,
    pub sub_attr: Option<String>,
    pub value_filter: Option<Box<ScimFilter>>,
}

/// AST typé d'un filtre SCIM. La priorité est explicite dans l'arbre
/// (`and` plus prioritaire que `or`, RFC 7644 §3.4.2.3).
#[derive(Debug, Clone, PartialEq)]
pub enum ScimFilter {
    Eq(AttrPath, ScimValue),
    Co(AttrPath, ScimValue),
    Sw(AttrPath, ScimValue),
    And(Box<ScimFilter>, Box<ScimFilter>),
    Or(Box<ScimFilter>, Box<ScimFilter>),
}

/// Parse un filtre SCIM complet (`userName eq "alice" and active eq true`).
///
/// Refuse tout opérateur hors {eq, co, sw, and, or}, toute valeur non
/// littérale et toute expression mal parenthésée, avec
/// [`DirectoryError::Invalid`]. Les noms d'attributs sont canonisés en
/// minuscules.
pub fn parse_filter(_input: &str) -> Result<ScimFilter, DirectoryError> {
    Err(DirectoryError::Invalid("parse_filter: pas encore implémenté (M2)".into()))
}

/// Parse un `path` de PATCH (RFC 7644 §3.5.2), même grammaire que les
/// filtres restreinte à un chemin d'attribut :
/// `emails[type eq "work"].value`, `name.givenName`, `members`.
pub fn parse_path(_input: &str) -> Result<AttrPath, DirectoryError> {
    Err(DirectoryError::Invalid("parse_path: pas encore implémenté (M2)".into()))
}

/// Valeur à lier à un placeholder de la clause compilée.
#[derive(Debug, Clone)]
pub enum SqlBind {
    Text(String),
    Bool(bool),
}

/// Compile un filtre `User` en condition SQL sur l'alias `u`.
///
/// `binds` reçoit les valeurs dans l'ordre ; la clause référence les
/// placeholders à partir de `binds.len() + 1`. Attributs autorisés (liste
/// blanche) : id, externalid, username, active, displayname,
/// name.formatted/familyname/givenname, emails.value/type/primary,
/// groups.value, employeenumber, department, manager.value.
/// Les filtres de valeur sur `emails` exigent que TOUTES les conditions
/// portent sur le MÊME élément du tableau jsonb (sémantique RFC).
pub fn compile_user_filter(
    _filter: &ScimFilter,
    _binds: &mut Vec<SqlBind>,
) -> Result<String, DirectoryError> {
    Err(DirectoryError::Invalid("compile_user_filter: pas encore implémenté (M2)".into()))
}

/// Compile un filtre `Group` en condition SQL sur l'alias `g`.
///
/// Attributs autorisés : id, externalid, displayname, members.value.
pub fn compile_group_filter(
    _filter: &ScimFilter,
    _binds: &mut Vec<SqlBind>,
) -> Result<String, DirectoryError> {
    Err(DirectoryError::Invalid("compile_group_filter: pas encore implémenté (M2)".into()))
}
