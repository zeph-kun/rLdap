//! Évaluation des filtres LDAP (RFC 4515) contre une [`LdapEntry`], plus
//! les contrôles de profondeur et de types supportés.
//!
//! M4 supporte : égalité, présence, sous-chaîne, `&`, `|`, `!`. Les types
//! `>=`, `<=`, `~=` (approx) et extensible sont refusés par le serveur
//! (`unwillingToPerform`) : aucun schéma ne justifie de matching par
//! ordre dans l'annuaire exposé.
//!
//! M7 (chemins chauds) : deux optimisations SANS aucun changement de
//! sémantique caseIgnore (épinglée par les tests de caractérisation
//! ci-dessous, y compris les cas spéciaux Unicode : İ → i+U+0307, sigma
//! final ΣΙΓΜΑΣ → σιγμας, pas de case folding ß↔ss) :
//!
//! 1. [`prepare`] construit une [`PreparedFilter`] UNE FOIS par
//!    recherche : les clés de filtre (valeur d'égalité, fragments de
//!    sous-chaîne) sont mises en minuscules UNE FOIS au lieu d'une fois
//!    PAR ENTRÉE PAR ATTRIBUT PAR VALEUR. Les parcours paginés du
//!    serveur matchent ensuite entrée par entrée sans re-travailler le
//!    filtre.
//! 2. sur le chemin ASCII pur (données d'annuaire courantes : uid, cn,
//!    mail...), le matching n'alloue PLUS RIEN : sur l'ASCII,
//!    `str::to_lowercase` ≡ `to_ascii_lowercase` (aucun cas spécial
//!    Unicode ne s'applique), la comparaison se fait donc octet par
//!    octet sans la casse. Le chemin général (non-ASCII) garde
//!    l'algorithme historique sur chaîne minusculeée — positions de
//!    coupe intra-groupe comprises.

use crate::entry::LdapEntry;
use ldap3_proto::proto::LdapFilter;

/// Profondeur d'imbrication d'un filtre : feuille = 0, chaque `&`/`|`/`!`
/// ajoute 1. Le serveur compare à `LdapConfig::max_filter_depth`.
pub fn depth(filter: &LdapFilter) -> usize {
    match filter {
        LdapFilter::And(v) | LdapFilter::Or(v) => 1 + v.iter().map(depth).max().unwrap_or(0),
        LdapFilter::Not(inner) => 1 + depth(inner),
        _ => 0,
    }
}

/// Le filtre contient-il un type non supporté (>=, <=, ~=, extensible) ?
pub fn has_unsupported(filter: &LdapFilter) -> bool {
    match filter {
        LdapFilter::And(v) | LdapFilter::Or(v) => v.iter().any(has_unsupported),
        LdapFilter::Not(inner) => has_unsupported(inner),
        LdapFilter::GreaterOrEqual(_, _)
        | LdapFilter::LessOrEqual(_, _)
        | LdapFilter::Approx(_, _)
        | LdapFilter::Extensible(_) => true,
        LdapFilter::Equality(_, _) | LdapFilter::Substring(_, _) | LdapFilter::Present(_) => false,
    }
}

// ------------------------------------------------------------- matching

/// Égalité `caseIgnoreMatch` (RFC 4517 §4.2) : la quasi-totalité des
/// attributs exposés (uid, cn, objectClass...) est comparée sans la casse.
/// Écart documenté : `entryUUID` aussi — les UUID n'ont pas de casse.
///
/// `want` est la clé de filtre DÉJÀ minusculeée (une fois par recherche,
/// par [`prepare`]). Chemin ASCII : zéro allocation.
fn eq_ci(val: &[u8], want_lower: &str) -> bool {
    // Chemin rapide ASCII : to_lowercase ≡ to_ascii_lowercase sur
    // l'ASCII pur, la comparaison octet à octet sans la casse est donc
    // exactement l'égalité des formes minusculeées.
    if val.is_ascii() && want_lower.is_ascii() {
        return val.eq_ignore_ascii_case(want_lower.as_bytes());
    }
    // Chemin général : sémantique Unicode exacte de `to_lowercase`
    // (expansions İ → i+U+0307, sigma final selon le contexte...).
    String::from_utf8_lossy(val).to_lowercase() == want_lower
}

/// Sous-chaînes ASCII sans allocation : préfixe / intérieur / suffixe.
fn starts_with_ci(hay: &[u8], needle: &[u8]) -> bool {
    hay.len() >= needle.len() && hay[..needle.len()].eq_ignore_ascii_case(needle)
}

fn ends_with_ci(hay: &[u8], needle: &[u8]) -> bool {
    hay.len() >= needle.len() && hay[hay.len() - needle.len()..].eq_ignore_ascii_case(needle)
}

fn find_ci(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    if hay.len() < needle.len() {
        return None;
    }
    (0..=hay.len() - needle.len()).find(|&i| hay[i..i + needle.len()].eq_ignore_ascii_case(needle))
}

/// Sous-chaîne RFC 4515 : `initial`, `any*`, `final`, toutes sans la
/// casse. Les fragments sont DÉJÀ minusculeés (une fois par recherche,
/// par [`prepare`]).
///
/// Chemin ASCII (valeur + fragments) : zéro allocation, positions
/// identiques à l'algorithme historique (l'ASCII minusculeé a la même
/// longueur d'octets). Chemin général : algorithme historique sur la
/// chaîne minusculeée — une allocation par valeur, positions de coupe
/// intra-groupe (İ → i+U+0307) comprises.
fn substring_ci(val: &[u8], initial: Option<&str>, any: &[String], final_: Option<&str>) -> bool {
    let frags_ascii = initial.is_none_or(|f| f.is_ascii()) && final_.is_none_or(|f| f.is_ascii());
    if val.is_ascii() && frags_ascii && any.iter().all(|f| f.is_ascii()) {
        let mut rest = val;
        if let Some(init) = initial {
            if !starts_with_ci(rest, init.as_bytes()) {
                return false;
            }
            rest = &rest[init.len()..];
        }
        for needle in any {
            match find_ci(rest, needle.as_bytes()) {
                Some(pos) => rest = &rest[pos + needle.len()..],
                None => return false,
            }
        }
        return final_.is_none_or(|fin| ends_with_ci(rest, fin.as_bytes()));
    }
    let lowered = String::from_utf8_lossy(val).to_lowercase();
    let mut rest: &str = &lowered;
    if let Some(init) = initial {
        if !rest.starts_with(init) {
            return false;
        }
        rest = &rest[init.len()..];
    }
    for needle in any {
        match rest.find(needle.as_str()) {
            Some(pos) => rest = &rest[pos + needle.len()..],
            None => return false,
        }
    }
    final_.is_none_or(|fin| rest.ends_with(fin))
}

// -------------------------------------------------------- filtre préparé

/// Filtre prêt à l'évaluation répétée (parcours) : les feuilles portent
/// leurs clés de filtre pré-minusculeées une bonne fois pour toutes.
/// Construit UNE FOIS par recherche via [`prepare`].
pub struct PreparedFilter {
    pub(crate) node: Node,
}

pub(crate) enum Node {
    And(Vec<PreparedFilter>),
    Or(Vec<PreparedFilter>),
    Not(Box<PreparedFilter>),
    Present(String),
    /// Égalité caseIgnore : attribut + clé de filtre pré-minusculeée.
    Equality(String, String),
    /// Sous-chaîne : fragments pré-minusculeés.
    Substring {
        attr: String,
        initial: Option<String>,
        any: Vec<String>,
        final_: Option<String>,
    },
    /// Types non supportés (>=, <=, ~=, extensible) : jamais de match,
    /// comme l'ancien `_ => false` (le serveur les refuse avant).
    Unsupported,
}

/// Prépare un filtre pour une évaluation répétée : minuscule les clés
/// (valeur d'égalité, fragments de sous-chaîne) UNE FOIS avec la
/// sémantique Unicode complète de `str::to_lowercase`.
pub fn prepare(filter: &LdapFilter) -> PreparedFilter {
    let node = match filter {
        LdapFilter::And(v) => Node::And(v.iter().map(prepare).collect()),
        LdapFilter::Or(v) => Node::Or(v.iter().map(prepare).collect()),
        LdapFilter::Not(inner) => Node::Not(Box::new(prepare(inner))),
        LdapFilter::Present(attr) => Node::Present(attr.clone()),
        LdapFilter::Equality(attr, want) => Node::Equality(attr.clone(), want.to_lowercase()),
        LdapFilter::Substring(attr, sub) => Node::Substring {
            attr: attr.clone(),
            initial: sub.initial.as_deref().map(str::to_lowercase),
            any: sub.any.iter().map(|f| f.to_lowercase()).collect(),
            final_: sub.final_.as_deref().map(str::to_lowercase),
        },
        _ => Node::Unsupported,
    };
    PreparedFilter { node }
}

impl PreparedFilter {
    /// Le filtre préparé matche-t-il l'entrée ? Sémantique identique à
    /// [`matches`] (même code : `matches` délègue ici).
    pub fn matches(&self, entry: &LdapEntry) -> bool {
        match &self.node {
            Node::And(v) => v.iter().all(|n| n.matches(entry)),
            Node::Or(v) => v.iter().any(|n| n.matches(entry)),
            Node::Not(inner) => !inner.matches(entry),
            Node::Present(attr) => entry.get(attr).is_some(),
            Node::Equality(attr, want) => entry
                .get(attr)
                .is_some_and(|a| a.vals.iter().any(|v| eq_ci(v, want))),
            Node::Substring {
                attr,
                initial,
                any,
                final_,
            } => entry.get(attr).is_some_and(|a| {
                a.vals
                    .iter()
                    .any(|v| substring_ci(v, initial.as_deref(), any, final_.as_deref()))
            }),
            Node::Unsupported => false,
        }
    }
}

/// Le filtre matche-t-il l'entrée ? (Les types non supportés ne matchent
/// jamais : le serveur les refuse avant d'évaluer.)
///
/// Évaluation one-shot (compare, entrée unique) : délègue à
/// [`prepare`] + [`PreparedFilter::matches`] — un seul code de matching,
/// aucune dérive possible. Les parcours paginés du serveur appellent
/// [`prepare`] une fois par recherche puis [`PreparedFilter::matches`]
/// par entrée.
pub fn matches(filter: &LdapFilter, entry: &LdapEntry) -> bool {
    prepare(filter).matches(entry)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entry::LdapAttr;
    use ldap3_proto::proto::LdapSubstringFilter;

    fn entry(attrs: Vec<(&'static str, Vec<Vec<u8>>)>) -> LdapEntry {
        LdapEntry {
            dn: crate::dn::Dn::parse("uid=alice,ou=people,dc=example,dc=org")
                .expect("DN de test valide"),
            attrs: attrs
                .into_iter()
                .map(|(name, vals)| LdapAttr {
                    name,
                    vals,
                    operational: false,
                })
                .collect(),
        }
    }

    #[test]
    fn profondeur_et_feuilles() {
        use LdapFilter::{And, Equality, Not};
        let leaf = Equality("uid".into(), "a".into());
        assert_eq!(depth(&leaf), 0);
        assert_eq!(depth(&Not(Box::new(leaf.clone()))), 1);
        assert_eq!(depth(&And(vec![leaf.clone()])), 1);
        assert_eq!(depth(&And(vec![Not(Box::new(leaf.clone()))])), 2);
        assert_eq!(depth(&And(vec![Not(Box::new(And(vec![leaf])))])), 3);
    }

    #[test]
    fn egalite_presence_negation() {
        let e = entry(vec![
            ("uid", vec![b"alice".to_vec()]),
            (
                "objectClass",
                vec![b"inetOrgPerson".to_vec(), b"posixAccount".to_vec()],
            ),
        ]);
        assert!(
            matches(&LdapFilter::Equality("uid".into(), "Alice".into()), &e),
            "caseIgnore"
        );
        assert!(
            matches(
                &LdapFilter::Equality("objectclass".into(), "posixAccount".into()),
                &e
            ),
            "multi-valué, attr sans casse"
        );
        assert!(!matches(
            &LdapFilter::Equality("uid".into(), "bob".into()),
            &e
        ));
        assert!(matches(&LdapFilter::Present("uid".into()), &e));
        assert!(!matches(&LdapFilter::Present("mail".into()), &e));
        assert!(matches(
            &LdapFilter::Not(Box::new(LdapFilter::Equality("uid".into(), "bob".into()))),
            &e
        ));
    }

    #[test]
    fn sous_chaines() {
        let e = entry(vec![("cn", vec![b"Alice Test".to_vec()])]);
        let sub = |s: &str| LdapFilter::Substring("cn".into(), s.into());
        assert!(matches(&sub("Ali*"), &e));
        assert!(matches(&sub("alice test"), &e), "sans * : égalité");
        assert!(matches(&sub("A*Test"), &e));
        assert!(matches(&sub("*Test"), &e));
        assert!(matches(&sub("Alice*"), &e));
        assert!(!matches(&sub("Bob*"), &e));
        assert!(!matches(&sub("Alic*Zorg"), &e));
    }

    // -------------------------------------- sémantique caseIgnore EXACTE
    // Tests de caractérisation : ils épinglent la sémantique de
    // `to_lowercase` (Unicode, PAS de case folding) que les optimisations
    // d'allocation (M7) doivent préserver au caractère près. Toute
    // divergence (eq_ignore_ascii_case, folding ß↔ss...) casse ces tests.

    #[test]
    fn egalite_unicode_to_lowercase_pas_de_folding() {
        // ß : to_lowercase("STRASSE") = "strasse" ≠ "straße" — la vue
        // minuscule, elle ne replie PAS les cas (pas de case folding).
        let e = entry(vec![("sn", vec!["STRAßE".as_bytes().to_vec()])]);
        assert!(matches(
            &LdapFilter::Equality("sn".into(), "straße".into()),
            &e
        ));
        assert!(
            !matches(&LdapFilter::Equality("sn".into(), "STRASSE".into()), &e),
            "pas de folding ß↔ss"
        );
        assert!(
            matches(&LdapFilter::Equality("SN".into(), "STRAßE".into()), &e),
            "attribut sans casse"
        );
    }

    #[test]
    fn egalite_expansion_multi_caracteres() {
        // İ (U+0130) se minuscule en DEUX caractères : i + U+0307.
        let e = entry(vec![("cn", vec!["İstanbul".as_bytes().to_vec()])]);
        assert!(
            matches(
                &LdapFilter::Equality("cn".into(), "i\u{307}stanbul".into()),
                &e
            ),
            "İ → i+U+0307"
        );
        assert!(
            !matches(&LdapFilter::Equality("cn".into(), "istanbul".into()), &e),
            "İ ≠ i seul"
        );
        assert!(matches(
            &LdapFilter::Equality("cn".into(), "İSTANBUL".into()),
            &e
        ));
    }

    #[test]
    fn egalite_utf8_invalide_valeurs_de_remplacement() {
        // Octets non UTF-8 : U+FFFD par octet invalide (from_utf8_lossy).
        let e = entry(vec![("uid", vec![vec![0xff, 0xfe, b'a']])]);
        assert!(matches(
            &LdapFilter::Equality("uid".into(), "\u{FFFD}\u{FFFD}a".into()),
            &e
        ));
        assert!(!matches(
            &LdapFilter::Equality("uid".into(), "\u{FFFD}a".into()),
            &e
        ));
    }

    #[test]
    fn to_lowercase_avec_sigma_final_pas_le_flux_de_chars() {
        // La sémantique caseIgnore de la vue est `str::to_lowercase`
        // COMPLET — qui n'est PAS la concaténation des
        // char::to_lowercase : le sigma final grec casse l'égalité
        // (ΣΙΓΜΑΣ → σιγμας, pas σιγμασ). Une comparaison en flux
        // caractères serait donc un changement de sémantique : on
        // l'épingle pour l'interdire.
        assert_eq!("ΣΙΓΜΑΣ".to_lowercase(), "σιγμας");
        assert_ne!(
            "ΣΙΓΜΑΣ"
                .chars()
                .flat_map(char::to_lowercase)
                .collect::<String>(),
            "σιγμας"
        );
        let e = entry(vec![("sn", vec!["ΣΙΓΜΑΣ".as_bytes().to_vec()])]);
        assert!(matches(
            &LdapFilter::Equality("sn".into(), "ΣΙΓΜΑΣ".into()),
            &e
        ));
        assert!(
            !matches(&LdapFilter::Equality("sn".into(), "σιγμασ".into()), &e),
            "sigma final : ς pas σ"
        );
        // ...et le chemin général la respecte (non-ASCII => pas de
        // raccourci ASCII).
        assert!(matches(
            &LdapFilter::Equality("sn".into(), "σΙγΜΑΣ".into()),
            &e
        ));
    }

    #[test]
    fn sous_chaines_unicode_positions_intra_groupe() {
        // Sous-chaînes : la valeur est minusculeée EN CHAÎNE, les positions
        // de découpe vivent dans la chaîne minusculeée — elles peuvent
        // tomber AU MILIEU d'un groupe d'expansion (İ → i+U+0307).
        let e = entry(vec![("cn", vec!["İSTANBUL".as_bytes().to_vec()])]);
        let sub = |init: Option<&str>, any: Vec<&str>, fin: Option<&str>| {
            LdapFilter::Substring(
                "cn".into(),
                LdapSubstringFilter {
                    initial: init.map(Into::into),
                    any: any.into_iter().map(Into::into).collect(),
                    final_: fin.map(Into::into),
                },
            )
        };
        // initial "İST" → minuscule "i\u{307}st" : préfixe exact de
        // "i\u{307}stanbul".
        assert!(matches(&sub(Some("İST"), vec![], None), &e));
        // "ist" ne matche PAS : le point combinant suit le i minuscule.
        assert!(!matches(&sub(Some("ist"), vec![], None), &e));
        // final "BUL" : suffixe de la forme minusculeée.
        assert!(matches(&sub(None, vec![], Some("BUL")), &e));
        assert!(!matches(&sub(None, vec![], Some("bulx")), &e));
        // Coupe INTRA-GROUPE : initial "xİ" → minuscule "xi\u{307}" (3
        // chars) mais initial "xi" ne consomme que 2 chars, laissant le
        // point combinant en tête du reste ; le any "abc" doit alors
        // matcher APRÈS le reste du groupe éclaté. Valeur "Xİabc" :
        // lower = "xi\u{307}abc", initial "xi" coupe dans le groupe,
        // any "abc" suit le U+0307 — sémantique en chaîne minusculeée,
        // à préserver à l'identique.
        let e2 = entry(vec![("cn", vec!["Xİabc".as_bytes().to_vec()])]);
        assert!(matches(&sub(Some("xİ"), vec!["abc"], None), &e2));
        assert!(
            matches(&sub(Some("xi"), vec!["abc"], None), &e2),
            "coupe intra-groupe + any"
        );
        assert!(
            matches(
                &sub(Some("xi"), vec![/* any vide */], Some("\u{307}abc")),
                &e2
            ),
            "final reprend le morceau de groupe"
        );
        assert!(!matches(&sub(Some("xi"), vec!["zorg"], None), &e2));
        // any sur un mot interne.
        assert!(matches(&sub(Some("İ"), vec!["TAN"], Some("bul")), &e));
        assert!(!matches(&sub(Some("İ"), vec!["ZOR"], None), &e));
    }
}
