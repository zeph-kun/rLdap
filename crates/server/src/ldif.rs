//! Lecteur LDIF (RFC 2849) pour `import-ldif`.
//!
//! Accepte : `version: 1`, commentaires, lignes pliées (suite = une
//! espace en tête), valeurs en base64 (`attr:: …`), enregistrements de
//! contenu et `changetype: add`. Refuse, avec le numéro de ligne : les
//! valeurs par URL (`attr:< file://…`), les autres `changetype`
//! (`modify`, `delete`, `moddn`), les contrôles et toute ligne qui n'est
//! pas `nom: valeur`. Le fichier est lu en entier avant la moindre
//! écriture : une erreur de syntaxe n'importe rien.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

/// Un enregistrement : le DN et ses attributs, dans l'ordre du fichier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// Numéro (base 1) de la ligne du `dn:`.
    pub line: usize,
    pub dn: String,
    pub attrs: Vec<(String, Vec<u8>)>,
}

impl Record {
    /// Valeurs d'un attribut (nom insensible à la casse).
    pub fn values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a [u8]> + 'a {
        self.attrs
            .iter()
            .filter(move |(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_slice())
    }

    /// Première valeur d'un attribut, en texte (UTF-8 au mieux).
    pub fn first(&self, name: &str) -> Option<String> {
        self.values(name)
            .next()
            .map(|v| String::from_utf8_lossy(v).into_owned())
    }

    /// Valeurs d'un attribut, en texte.
    pub fn strings(&self, name: &str) -> Vec<String> {
        self.values(name)
            .map(|v| String::from_utf8_lossy(v).into_owned())
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LdifError {
    pub line: usize,
    pub message: String,
}

impl std::fmt::Display for LdifError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ligne {} : {}", self.line, self.message)
    }
}

impl std::error::Error for LdifError {}

fn error(line: usize, message: impl Into<String>) -> LdifError {
    LdifError {
        line,
        message: message.into(),
    }
}

/// Une ligne logique (suites repliées jointes) et son numéro de départ.
struct Logical {
    line: usize,
    text: Vec<u8>,
}

/// Déplie les lignes. `None` marque une ligne vide (fin d'enregistrement) ;
/// les commentaires et leurs suites disparaissent.
fn unfold(input: &[u8]) -> Vec<Option<Logical>> {
    let mut out: Vec<Option<Logical>> = Vec::new();
    let mut in_comment = false;
    for (index, raw) in input.split(|&b| b == b'\n').enumerate() {
        let raw = raw.strip_suffix(b"\r").unwrap_or(raw);
        let line = index + 1;
        if let Some(rest) = raw.strip_prefix(b" ") {
            // Suite de la ligne précédente (ou de son commentaire).
            if !in_comment && let Some(Some(previous)) = out.last_mut() {
                previous.text.extend_from_slice(rest);
            }
            continue;
        }
        in_comment = raw.starts_with(b"#");
        if in_comment {
            continue;
        }
        out.push(if raw.is_empty() {
            None
        } else {
            Some(Logical {
                line,
                text: raw.to_vec(),
            })
        });
    }
    out
}

/// `nom: valeur`, `nom:: base64` ou `nom:< url` (refusé).
fn split_attr(line: &Logical) -> Result<(String, Vec<u8>), LdifError> {
    let at = |message: &str| error(line.line, message);
    let colon = line
        .text
        .iter()
        .position(|&b| b == b':')
        .ok_or_else(|| at("attendu « nom: valeur »"))?;
    let name = std::str::from_utf8(&line.text[..colon])
        .map_err(|_| at("nom d'attribut illisible"))?
        .trim()
        .to_string();
    if name.is_empty() {
        return Err(at("nom d'attribut vide"));
    }
    let rest = &line.text[colon + 1..];
    let trim = |v: &[u8]| {
        let start = v.iter().position(|&b| b != b' ').unwrap_or(v.len());
        v[start..].to_vec()
    };
    match rest.first() {
        Some(b':') => {
            let encoded = trim(&rest[1..]);
            let decoded = STANDARD
                .decode(encoded.trim_ascii_end())
                .map_err(|_| at(&format!("base64 invalide pour {name}")))?;
            Ok((name, decoded))
        }
        Some(b'<') => Err(at(&format!(
            "valeur par URL non prise en charge pour {name}"
        ))),
        _ => Ok((name, trim(rest))),
    }
}

/// Lit tout le fichier. Les enregistrements sans `dn:` en tête sont une
/// erreur ; un fichier vide donne zéro enregistrement.
pub fn parse(input: &[u8]) -> Result<Vec<Record>, LdifError> {
    let input = input.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(input);
    let lines = unfold(input);
    let mut records = Vec::new();
    let mut current: Vec<&Logical> = Vec::new();
    let mut first_record = true;
    // Un `None` final referme le dernier enregistrement.
    for entry in lines.iter().map(Option::as_ref).chain([None]) {
        match entry {
            Some(line) => current.push(line),
            None => {
                if !current.is_empty() {
                    if let Some(record) = record_of(&current, first_record)? {
                        records.push(record);
                    }
                    first_record = false;
                    current.clear();
                }
            }
        }
    }
    Ok(records)
}

/// Un enregistrement ; `None` pour le bloc `version: 1` seul.
fn record_of(lines: &[&Logical], first: bool) -> Result<Option<Record>, LdifError> {
    let (name, value) = split_attr(lines[0])?;
    if name.eq_ignore_ascii_case("version") {
        if !first {
            return Err(error(lines[0].line, "« version » hors de l'en-tête"));
        }
        if String::from_utf8_lossy(&value).trim() != "1" {
            return Err(error(lines[0].line, "seule la version 1 est connue"));
        }
        // Le même bloc peut enchaîner l'enregistrement suivant sans
        // ligne vide : on le traite comme un enregistrement ordinaire.
        return if lines.len() == 1 {
            Ok(None)
        } else {
            record_of(&lines[1..], false)
        };
    }
    if !name.eq_ignore_ascii_case("dn") {
        return Err(error(
            lines[0].line,
            "un enregistrement commence par « dn: »",
        ));
    }
    let dn = String::from_utf8(value)
        .map_err(|_| error(lines[0].line, "DN qui n'est pas de l'UTF-8"))?;
    let mut attrs = Vec::new();
    for (index, line) in lines[1..].iter().enumerate() {
        let (name, value) = split_attr(line)?;
        if name.eq_ignore_ascii_case("changetype") {
            let kind = String::from_utf8_lossy(&value).trim().to_ascii_lowercase();
            // Seulement en tête, et seulement l'ajout.
            if index != 0 || kind != "add" {
                return Err(error(
                    line.line,
                    format!("changetype « {kind} » non pris en charge (contenu et add seulement)"),
                ));
            }
            continue;
        }
        if name.eq_ignore_ascii_case("control") {
            return Err(error(line.line, "les contrôles ne sont pas pris en charge"));
        }
        attrs.push((name, value));
    }
    Ok(Some(Record {
        line: lines[0].line,
        dn,
        attrs,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_str(text: &str) -> Result<Vec<Record>, LdifError> {
        parse(text.as_bytes())
    }

    #[test]
    fn enregistrements_commentaires_et_lignes_pliees() {
        let records = parse_str(
            "version: 1\n\
             # un commentaire\n  pris en suite\n\
             \n\
             dn: uid=alice,ou=people,dc=example,dc=org\n\
             objectClass: inetOrgPerson\n\
             cn: Alice\n  Martin\n\
             mail:alice@example.org\n\
             \n\
             \n\
             dn: cn=eng,ou=groups,dc=example,dc=org\n\
             member: uid=alice,ou=people,dc=example,dc=org\n",
        )
        .unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].dn, "uid=alice,ou=people,dc=example,dc=org");
        assert_eq!(records[0].line, 5);
        assert_eq!(records[0].first("CN").as_deref(), Some("Alice Martin"));
        assert_eq!(
            records[0].first("mail").as_deref(),
            Some("alice@example.org")
        );
        assert_eq!(records[1].strings("member").len(), 1);
    }

    #[test]
    fn valeurs_en_base64_et_fins_de_ligne_windows() {
        // « Éloïse » et un mot de passe {SSHA}, comme slapcat les écrit.
        let records =
            parse(b"dn: uid=e,dc=x\r\ncn:: w4lsb8Ovc2U=\r\nuserPassword:: e1NTSEF9YWJj\r\n")
                .unwrap();
        assert_eq!(records[0].first("cn").as_deref(), Some("Éloïse"));
        assert_eq!(
            records[0].first("userPassword").as_deref(),
            Some("{SSHA}abc")
        );
        // DN en base64.
        let records = parse(b"dn:: dWlkPWUsZGM9eA==\ncn: e\n").unwrap();
        assert_eq!(records[0].dn, "uid=e,dc=x");
    }

    #[test]
    fn changetype_add_accepte_le_reste_refuse() {
        let records = parse_str("dn: uid=a,dc=x\nchangetype: add\ncn: a\n").unwrap();
        assert_eq!(records[0].attrs.len(), 1);
        for bad in [
            "dn: uid=a,dc=x\nchangetype: delete\n",
            "dn: uid=a,dc=x\nchangetype: modify\nadd: cn\ncn: a\n-\n",
            "dn: uid=a,dc=x\ncn: a\nchangetype: add\n",
        ] {
            assert!(parse_str(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn erreurs_avec_numero_de_ligne() {
        let err =
            parse_str("dn: uid=a,dc=x\ncn: a\n\ndn: uid=b,dc=x\nsans deux points\n").unwrap_err();
        assert_eq!(err.line, 5);
        let err = parse_str("cn: a\n").unwrap_err();
        assert_eq!(err.line, 1);
        let err = parse_str("dn: uid=a,dc=x\njpegPhoto:< file:///tmp/a.jpg\n").unwrap_err();
        assert_eq!(err.line, 2);
        assert!(err.message.contains("URL"));
        let err = parse_str("dn: uid=a,dc=x\ncn:: !!!\n").unwrap_err();
        assert!(err.message.contains("base64"));
        assert!(parse_str("version: 2\n\ndn: a=b\n").is_err());
        assert!(parse_str("dn: a=b\ncontrol: 1.2.3\n").is_err());
    }

    #[test]
    fn fichier_vide_ou_sans_dernier_saut_de_ligne() {
        assert!(parse_str("").unwrap().is_empty());
        assert!(parse_str("# rien\n\n\n").unwrap().is_empty());
        assert_eq!(parse_str("dn: a=b\ncn: x").unwrap().len(), 1);
        assert_eq!(parse_str("version: 1\ndn: a=b\ncn: x\n").unwrap().len(), 1);
    }
}
