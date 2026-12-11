//! Comparaison caseIgnore (RFC 7643 §2.2) côté RAM : LA règle unique.
//!
//! `lower()` de PostgreSQL abaisse aussi l'hors-ASCII (`É` → `é`) ; le
//! côté Rust fait de même par `to_lowercase`. Tout ce qui compare ou
//! indexe un texte caseIgnore en mémoire passe par ici : l'évaluateur de
//! filtres ([`super::eval`]), les valuePath de PATCH (`crate::patch`) et
//! les clés d'index du cache (`crate::cache`). Changer la règle se fait
//! donc en un seul lieu, et PATCH et lecture ne peuvent plus diverger.
//!
//! Le SQL ([`super::compile`]) garde `lower()` : c'est l'autre adapter du
//! même seam, tenu d'accord par `tests/filter_equivalence.rs`. Limite
//! connue (SPEC.md) : `lower()` et `to_lowercase` divergent sur le sigma
//! final grec.

/// Forme repliée d'un texte caseIgnore : clé d'index et opérande de
/// comparaison.
pub(crate) fn fold(s: &str) -> String {
    s.to_lowercase()
}

/// `eq` caseIgnore.
pub(crate) fn ci_eq(field: &str, value: &str) -> bool {
    fold(field) == fold(value)
}

/// `co` caseIgnore.
pub(crate) fn ci_co(field: &str, value: &str) -> bool {
    fold(field).contains(&fold(value))
}

/// `sw` caseIgnore.
pub(crate) fn ci_sw(field: &str, value: &str) -> bool {
    fold(field).starts_with(&fold(value))
}
