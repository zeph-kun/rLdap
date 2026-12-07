//! Parser pest des filtres SCIM et des `path` de PATCH : la grammaire est
//! dans [`scim.pest`](self), ce module construit l'AST typé
//! ([`ScimFilter`] / [`AttrPath`]) depuis les paires.
//!
//! Choix de représentation : un valuePath NU (`emails[type eq "work"]`,
//! forme `FILTER = ... / valuePath` de la RFC 7644 §3.4.2.2) est un
//! prédicat d'existence sur un élément du tableau. Le contrat AST n'a pas
//! de nœud dédié : il est représenté par `ScimFilter::Eq(path, Bool(true))`,
//! la valeur booléenne étant un marqueur ignoré par la compilation (qui
//! produit alors un EXISTS unique sur l'élément). La grammaire ne peut
//! pas produire ce marqueur autrement : un valuePath nu n'admet ni
//! sous-attribut ni comparaison externe.

use pest::Parser as _;
use pest::iterators::Pair;
use pest_derive::Parser;

use crate::error::DirectoryError;

use super::{AttrPath, ScimFilter, ScimValue};

#[derive(Parser)]
#[grammar = "filter/scim.pest"]
struct ScimParser;

/// Parse un filtre complet en AST (`filter_input`).
pub(super) fn parse_filter_ast(input: &str) -> Result<ScimFilter, DirectoryError> {
    let mut pairs = ScimParser::parse(Rule::filter_input, input)
        .map_err(|e| DirectoryError::Invalid(format!("filtre invalide : {e}")))?;
    let root = pairs
        .next()
        .ok_or_else(|| DirectoryError::Invalid("filtre vide".into()))?;
    // filter_input = SOI ~ or_expr ~ EOI : or_expr est son unique enfant.
    let or_expr = root.into_inner().next().ok_or_else(invalid)?;
    build_or(or_expr)
}

/// Parse un `path` de PATCH (`path_input`, RFC 7644 §3.5.2) : un seul
/// chemin d'attribut, sans and/or ni comparaison au premier niveau.
pub(super) fn parse_path_ast(input: &str) -> Result<AttrPath, DirectoryError> {
    let mut pairs = ScimParser::parse(Rule::path_input, input)
        .map_err(|e| DirectoryError::Invalid(format!("path invalide : {e}")))?;
    let root = pairs
        .next()
        .ok_or_else(|| DirectoryError::Invalid("path vide".into()))?;
    let attr_path = root.into_inner().next().ok_or_else(invalid)?;
    build_attr_path(attr_path)
}

fn invalid() -> DirectoryError {
    DirectoryError::Invalid("expression vide".into())
}

// ------------------------------------------------------------- construction

/// `or_expr = and_expr ~ (kw_or ~ and_expr)*` : plié à gauche en
/// `Or(...)` imbriqués.
fn build_or(pair: Pair<Rule>) -> Result<ScimFilter, DirectoryError> {
    let mut acc: Option<ScimFilter> = None;
    for child in pair.into_inner() {
        if child.as_rule() == Rule::and_expr {
            let next = build_and(child)?;
            acc = Some(match acc {
                Some(left) => ScimFilter::Or(Box::new(left), Box::new(next)),
                None => next,
            });
        }
    }
    acc.ok_or_else(invalid)
}

/// `and_expr = operand ~ (kw_and ~ operand)*` : plié à gauche en `And(...)`.
fn build_and(pair: Pair<Rule>) -> Result<ScimFilter, DirectoryError> {
    let mut acc: Option<ScimFilter> = None;
    for child in pair.into_inner() {
        if child.as_rule() == Rule::operand {
            let next = build_operand(child)?;
            acc = Some(match acc {
                Some(left) => ScimFilter::And(Box::new(left), Box::new(next)),
                None => next,
            });
        }
    }
    acc.ok_or_else(invalid)
}

/// `operand = "(" or_expr ")" / comparison / value_path`.
fn build_operand(pair: Pair<Rule>) -> Result<ScimFilter, DirectoryError> {
    let child = pair.into_inner().next().ok_or_else(invalid)?;
    match child.as_rule() {
        Rule::or_expr => build_or(child), // groupe parenthésé
        Rule::comparison => build_comparison(child),
        Rule::value_path => build_value_path(child),
        other => Err(DirectoryError::Invalid(format!(
            "règle inattendue : {other:?}"
        ))),
    }
}

/// `comparison = attr_path ~ compare_op ~ comp_value`.
fn build_comparison(pair: Pair<Rule>) -> Result<ScimFilter, DirectoryError> {
    let mut path: Option<AttrPath> = None;
    let mut op: Option<Rule> = None;
    let mut value: Option<ScimValue> = None;
    for child in pair.into_inner() {
        match child.as_rule() {
            Rule::attr_path => path = Some(build_attr_path(child)?),
            Rule::kw_eq | Rule::kw_co | Rule::kw_sw => op = Some(child.as_rule()),
            Rule::string | Rule::boolean | Rule::number => value = Some(build_value(child)?),
            _ => {}
        }
    }
    let path = path.ok_or_else(invalid)?;
    let value = value.ok_or_else(invalid)?;
    match op.ok_or_else(invalid)? {
        Rule::kw_eq => Ok(ScimFilter::Eq(path, value)),
        Rule::kw_co => Ok(ScimFilter::Co(path, value)),
        Rule::kw_sw => Ok(ScimFilter::Sw(path, value)),
        other => Err(DirectoryError::Invalid(format!(
            "opérateur inattendu : {other:?}"
        ))),
    }
}

/// `value_path = attr_name ~ val_filter` : valuePath nu, prédicat
/// d'existence (voir la doc du module).
fn build_value_path(pair: Pair<Rule>) -> Result<ScimFilter, DirectoryError> {
    let mut attr: Option<String> = None;
    let mut value_filter: Option<Box<ScimFilter>> = None;
    for child in pair.into_inner() {
        match child.as_rule() {
            Rule::attr_name => attr = Some(child.as_str().to_ascii_lowercase()),
            Rule::val_filter => {
                let inner = child.into_inner().next().ok_or_else(invalid)?;
                value_filter = Some(Box::new(build_or(inner)?));
            }
            _ => {}
        }
    }
    Ok(ScimFilter::Eq(
        AttrPath {
            attr: attr.ok_or_else(invalid)?,
            sub_attr: None,
            value_filter,
        },
        ScimValue::Bool(true),
    ))
}

/// `attr_path = attr_name ~ val_filter? ~ sub_attr?` : noms canonisés en
/// minuscules (attributs insensibles à la casse, RFC 7643 §2.2).
fn build_attr_path(pair: Pair<Rule>) -> Result<AttrPath, DirectoryError> {
    let mut attr: Option<String> = None;
    let mut sub_attr: Option<String> = None;
    let mut value_filter: Option<Box<ScimFilter>> = None;
    for child in pair.into_inner() {
        match child.as_rule() {
            Rule::attr_name => attr = Some(child.as_str().to_ascii_lowercase()),
            Rule::sub_attr => {
                let name = child
                    .into_inner()
                    .next()
                    .ok_or_else(invalid)?
                    .as_str()
                    .to_ascii_lowercase();
                sub_attr = Some(name);
            }
            Rule::val_filter => {
                let inner = child.into_inner().next().ok_or_else(invalid)?;
                value_filter = Some(Box::new(build_or(inner)?));
            }
            _ => {}
        }
    }
    Ok(AttrPath {
        attr: attr.ok_or_else(invalid)?,
        sub_attr,
        value_filter,
    })
}

/// `comp_value = string / boolean / number`.
fn build_value(pair: Pair<Rule>) -> Result<ScimValue, DirectoryError> {
    match pair.as_rule() {
        Rule::string => {
            // Le span couvre les guillemets ; on retire et on déséchappe.
            let raw = pair.as_str();
            let inner = &raw[1..raw.len() - 1];
            Ok(ScimValue::Str(unescape(inner)))
        }
        Rule::boolean => Ok(ScimValue::Bool(pair.as_str().eq_ignore_ascii_case("true"))),
        Rule::number => pair
            .as_str()
            .parse::<f64>()
            .map(ScimValue::Number)
            .map_err(|_| DirectoryError::Invalid("nombre invalide".into())),
        other => Err(DirectoryError::Invalid(format!(
            "valeur inattendue : {other:?}"
        ))),
    }
}

/// Les seuls échappements admis par la grammaire sont `\"` et `\\`.
fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            out.push(
                chars
                    .next()
                    .expect("échappement complet garanti par la grammaire"),
            );
        } else {
            out.push(c);
        }
    }
    out
}
