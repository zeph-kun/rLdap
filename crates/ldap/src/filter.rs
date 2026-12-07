//! Évaluation des filtres LDAP (RFC 4515) contre une [`LdapEntry`], plus
//! les contrôles de profondeur et de types supportés.
//!
//! M4 supporte : égalité, présence, sous-chaîne, `&`, `|`, `!`. Les types
//! `>=`, `<=`, `~=` (approx) et extensible sont refusés par le serveur
//! (`unwillingToPerform`) : aucun schéma ne justifie de matching par
//! ordre dans l'annuaire exposé.

use crate::entry::LdapEntry;
use ldap3_proto::proto::{LdapFilter, LdapSubstringFilter};

/// Profondeur d'imbrication d'un filtre : feuille = 0, chaque `&`/`|`/`!`
/// ajoute 1. Le serveur compare à `LdapConfig::max_filter_depth`.
pub fn depth(filter: &LdapFilter) -> usize {
    match filter {
        LdapFilter::And(v) | LdapFilter::Or(v) => {
            1 + v.iter().map(depth).max().unwrap_or(0)
        }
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

fn as_string(val: &[u8]) -> String {
    String::from_utf8_lossy(val).to_lowercase()
}

/// Égalité `caseIgnoreMatch` (RFC 4517 §4.2) : la quasi-totalité des
/// attributs exposés (uid, cn, objectClass...) est comparée sans la casse.
/// Écart documenté : `entryUUID` aussi — les UUID n'ont pas de casse.
fn eq_ci(val: &[u8], want: &str) -> bool {
    as_string(val) == want.to_lowercase()
}

/// Sous-chaîne RFC 4515 : `initial`, `any*`, `final`, toutes sans la casse.
fn substring_match(val: &[u8], sub: &LdapSubstringFilter) -> bool {
    let mut rest = as_string(val);
    if let Some(initial) = &sub.initial {
        let prefix = initial.to_lowercase();
        if !rest.starts_with(&prefix) {
            return false;
        }
        rest = rest[prefix.len()..].to_string();
    }
    for any in &sub.any {
        let needle = any.to_lowercase();
        let Some(pos) = rest.find(&needle) else {
            return false;
        };
        rest = rest[pos + needle.len()..].to_string();
    }
    if let Some(final_) = &sub.final_ {
        return rest.ends_with(&final_.to_lowercase());
    }
    true
}

/// Le filtre matche-t-il l'entrée ? (Les types non supportés ne matchent
/// jamais : le serveur les refuse avant d'évaluer.)
pub fn matches(filter: &LdapFilter, entry: &LdapEntry) -> bool {
    match filter {
        LdapFilter::And(v) => v.iter().all(|f| matches(f, entry)),
        LdapFilter::Or(v) => v.iter().any(|f| matches(f, entry)),
        LdapFilter::Not(inner) => !matches(inner, entry),
        LdapFilter::Present(attr) => entry.get(attr).is_some(),
        LdapFilter::Equality(attr, want) => entry
            .get(attr)
            .is_some_and(|a| a.vals.iter().any(|v| eq_ci(v, want))),
        LdapFilter::Substring(attr, sub) => entry
            .get(attr)
            .is_some_and(|a| a.vals.iter().any(|v| substring_match(v, sub))),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entry::LdapAttr;

    fn entry(attrs: Vec<(&'static str, Vec<Vec<u8>>)>) -> LdapEntry {
        LdapEntry {
            dn: crate::dn::Dn::parse("uid=alice,ou=people,dc=example,dc=org")
                .expect("DN de test valide"),
            attrs: attrs
                .into_iter()
                .map(|(name, vals)| LdapAttr { name, vals, operational: false })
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
        assert_eq!(
            depth(&And(vec![Not(Box::new(And(vec![leaf])))])),
            3
        );
    }

    #[test]
    fn egalite_presence_negation() {
        let e = entry(vec![
            ("uid", vec![b"alice".to_vec()]),
            ("objectClass", vec![b"inetOrgPerson".to_vec(), b"posixAccount".to_vec()]),
        ]);
        assert!(matches(&LdapFilter::Equality("uid".into(), "Alice".into()), &e), "caseIgnore");
        assert!(matches(&LdapFilter::Equality("objectclass".into(), "posixAccount".into()), &e), "multi-valué, attr sans casse");
        assert!(!matches(&LdapFilter::Equality("uid".into(), "bob".into()), &e));
        assert!(matches(&LdapFilter::Present("uid".into()), &e));
        assert!(!matches(&LdapFilter::Present("mail".into()), &e));
        assert!(matches(&LdapFilter::Not(Box::new(LdapFilter::Equality("uid".into(), "bob".into()))), &e));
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
}
