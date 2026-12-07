//! DN LDAP : analyse (RFC 4514) et échappement à la construction.
//!
//! Règle M4 : les noms d'attributs des DN sont comparés sans la casse, les
//! valeurs sont exactes. Les valeurs construites (RDN `uid`, `cn`) sont
//! échappées selon RFC 4514 §2.4 : `,` `+` `"` `\` `<` `>` `;`, `#` initial
//! et espaces initiales/finales.

/// Un RDN analysé : nom d'attribut en minuscules, valeur déséchappée.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rdn {
    pub attr: String,
    pub value: String,
}

/// Échappe une valeur de RDN (RFC 4514 §2.4).
pub fn escape_rdn_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for (i, ch) in value.chars().enumerate() {
        let last = i + ch.len_utf8() == value.len();
        match ch {
            ',' | '+' | '"' | '\\' | '<' | '>' | ';' => {
                out.push('\\');
                out.push(ch);
            }
            '#' if i == 0 => {
                out.push_str("\\#");
            }
            ' ' if i == 0 || last => {
                out.push_str("\\ ");
            }
            _ => out.push(ch),
        }
    }
    out
}

/// Analyse un DN en composants (gauche → droite). `None` si la syntaxe est
/// invalide (composant sans `=`, nom d'attribut vide...). Gère les
/// séquences d'échappement `\X`, les séparateurs `,`/`;` et les RDN
/// multi-valués (`cn=x+uid=y`) — un séparateur échappé reste une valeur.
pub fn parse_dn(dn: &str) -> Option<Vec<Rdn>> {
    // Passe 1 : caractères avec marque d'échappement.
    let mut chars: Vec<(char, bool)> = Vec::with_capacity(dn.len());
    let mut escaped = false;
    for ch in dn.chars() {
        if escaped {
            chars.push((ch, true));
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else {
            chars.push((ch, false));
        }
    }
    if escaped {
        return None; // antislash final isolé
    }

    // Passe 2 : découpe en composants (`,` `;`) puis en RDN (`+` non
    // échappés), chaque partie en `attr = value`.
    let mut rdns: Vec<Rdn> = Vec::new();
    let mut comp: Vec<(char, bool)> = Vec::new();
    let mut part: Vec<(char, bool)> = Vec::new();

    fn flush_part(part: &mut Vec<(char, bool)>, rdns: &mut Vec<Rdn>) -> Option<()> {
        let text: String = part.iter().map(|(c, _)| *c).collect();
        let text = text.trim();
        if !text.is_empty() {
            let (attr, value) = text.split_once('=')?;
            if attr.trim().is_empty() {
                return None;
            }
            rdns.push(Rdn {
                attr: attr.trim().to_ascii_lowercase(),
                value: value.trim().to_string(),
            });
        }
        part.clear();
        Some(())
    }

    fn flush_comp(
        part: &mut Vec<(char, bool)>,
        comp: &mut Vec<(char, bool)>,
        rdns: &mut Vec<Rdn>,
    ) -> Option<()> {
        for (ch, esc) in comp.drain(..) {
            if !esc && ch == '+' {
                flush_part(part, rdns)?;
            } else {
                part.push((ch, esc));
            }
        }
        flush_part(part, rdns)
    }

    for (ch, esc) in chars {
        if !esc && (ch == ',' || ch == ';') {
            flush_comp(&mut part, &mut comp, &mut rdns)?;
        } else {
            comp.push((ch, esc));
        }
    }
    flush_comp(&mut part, &mut comp, &mut rdns)?;
    Some(rdns)
}

/// `dn` se termine-t-il exactement par les composants de `suffix` ?
/// Attributs insensibles à la casse, valeurs exactes (règle M4).
pub fn ends_with_suffix(dn: &[Rdn], suffix: &[Rdn]) -> bool {
    if suffix.len() > dn.len() {
        return false;
    }
    dn[dn.len() - suffix.len()..]
        .iter()
        .zip(suffix)
        .all(|(a, b)| a.attr == b.attr && a.value == b.value)
}

/// DN cible d'une requête, résolu contre la base configurée.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// Base vide : root DSE (RFC 4511 §5.1) ou suffixe implicite.
    RootDse,
    /// Le DN de base lui-même (`dc=example,dc=org`).
    Base,
    /// `ou=people,<base>`.
    PeopleOu,
    /// `ou=groups,<base>`.
    GroupsOu,
    /// `uid=<userName>,ou=people,<base>` (D4 : DN calculé depuis userName).
    User(String),
    /// `cn=<displayName>,ou=groups,<base>`.
    Group(String),
    /// Aucune des ci-dessus.
    Unknown,
}

/// Classe un DN de requête. Attrs insensibles à la casse, valeurs exactes.
pub fn classify(dn: &str, base_dn: &str) -> Target {
    if dn.trim().is_empty() {
        return Target::RootDse;
    }
    let Some(dn) = parse_dn(dn) else {
        return Target::Unknown;
    };
    let Some(suffix) = parse_dn(base_dn) else {
        return Target::Unknown;
    };
    if !ends_with_suffix(&dn, &suffix) {
        return Target::Unknown;
    }
    let depth = dn.len() - suffix.len();
    match depth {
        0 => Target::Base,
        1 if dn[0].attr == "ou" && dn[0].value == "people" => Target::PeopleOu,
        1 if dn[0].attr == "ou" && dn[0].value == "groups" => Target::GroupsOu,
        2 if dn[0].attr == "uid" && dn[1].attr == "ou" && dn[1].value == "people" => {
            Target::User(dn[0].value.clone())
        }
        2 if dn[0].attr == "cn" && dn[1].attr == "ou" && dn[1].value == "groups" => {
            Target::Group(dn[0].value.clone())
        }
        _ => Target::Unknown,
    }
}

/// DN d'un utilisateur : `uid=<userName>,ou=people,<base>` (RDN échappé).
pub fn user_dn(user_name: &str, base_dn: &str) -> String {
    format!("uid={},ou=people,{}", escape_rdn_value(user_name), base_dn)
}

/// DN d'un groupe : `cn=<displayName>,ou=groups,<base>` (RDN échappé).
pub fn group_dn(display_name: &str, base_dn: &str) -> String {
    format!("cn={},ou=groups,{}", escape_rdn_value(display_name), base_dn)
}

/// Égalité de deux DN : mêmes composants (attrs sans casse, valeurs exactes).
pub fn dn_equal(a: &str, b: &str) -> bool {
    match (parse_dn(a), parse_dn(b)) {
        (Some(x), Some(y)) => x == y,
        _ => false,
    }
}

/// Comparaison en temps constant de deux secrets (mot de passe du compte
/// de service). La longueur fuit (elle est publique via le réseau de toute
/// façon), le contenu jamais.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape_les_caracteres_speciaux() {
        assert_eq!(escape_rdn_value("simple"), "simple");
        assert_eq!(escape_rdn_value("a,b"), "a\\,b");
        assert_eq!(escape_rdn_value("a+b"), "a\\+b");
        assert_eq!(escape_rdn_value("a\"b"), "a\\\"b");
        assert_eq!(escape_rdn_value("a\\b"), "a\\\\b");
        assert_eq!(escape_rdn_value("a<b>c"), "a\\<b\\>c");
        assert_eq!(escape_rdn_value("a;b"), "a\\;b");
        assert_eq!(escape_rdn_value(" x "), "\\ x\\ ");
        assert_eq!(escape_rdn_value("#x"), "\\#x");
    }

    #[test]
    fn parse_et_reparse_sont_inverses() {
        let escaped = escape_rdn_value("Doe, John \"JD\" <boss>");
        let dn = format!("cn={escaped},ou=people,dc=example,dc=org");
        let parsed = parse_dn(&dn).unwrap();
        assert_eq!(parsed[0].attr, "cn");
        assert_eq!(parsed[0].value, "Doe, John \"JD\" <boss>");
        assert_eq!(parsed[1].value, "people");
    }

    #[test]
    fn classify_les_bases_connues() {
        let base = "dc=example,dc=org";
        assert_eq!(classify("", base), Target::RootDse);
        assert_eq!(classify("dc=example,dc=org", base), Target::Base);
        assert_eq!(classify("ou=people,dc=example,dc=org", base), Target::PeopleOu);
        assert_eq!(classify("ou=groups,dc=example,dc=org", base), Target::GroupsOu);
        assert_eq!(
            classify("uid=alice,ou=people,dc=example,dc=org", base),
            Target::User("alice".into())
        );
        assert_eq!(
            classify("cn=dev,ou=groups,dc=example,dc=org", base),
            Target::Group("dev".into())
        );
        // Attrs insensibles à la casse, valeurs exactes.
        assert_eq!(classify("UID=alice,OU=people,DC=example,DC=org", base), Target::User("alice".into()));
        assert_eq!(classify("uid=alice,ou=People,dc=example,dc=org", base), Target::Unknown);
        assert_eq!(classify("ou=autres,dc=example,dc=org", base), Target::Unknown);
        assert_eq!(classify("dc=autre,dc=org", base), Target::Unknown);
    }

    #[test]
    fn temps_constant() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"abcd"));
        assert!(constant_time_eq(b"", b""));
    }
}
