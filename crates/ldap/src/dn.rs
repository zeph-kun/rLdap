//! DN LDAP : newtype [`Dn`] (RFC 4514) — analyse, échappement, comparaison.
//!
//! Règle M4 : les noms d'attributs des DN sont comparés sans la casse, les
//! valeurs sont exactes. Les valeurs sont stockées déséchappées et
//! rendues échappées selon RFC 4514 §2.4 : `,` `+` `"` `\` `<` `>` `;`,
//! `#` initial et espaces initiales/finales.
//!
//! Invariant du newtype : les noms d'attributs sont TOUJOURS en
//! minuscules (normalisés au parsing comme à la construction) — l'égalité
//! dérivée (`PartialEq`) implémente alors exactement la règle M4. Les RDN
//! multi-valués (`cn=x+uid=y`) sont aplatis en composants successifs,
//! comme dans l'analyse historique : `cn=x+uid=y,dc=org` et
//! `cn=x,uid=y,dc=org` restent égaux (sémantique existante préservée).

/// Un RDN analysé : nom d'attribut en minuscules, valeur déséchappée.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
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

/// Un DN LDAP : composants canoniques (gauche → droite), du RDN de
/// l'entrée vers la base. Le DN vide (composants vides) est le root DSE
/// (RFC 4511 §5.1).
///
/// - **Construction** : [`Dn::child`] préfixe un RDN (valeur stockée
///   déséchappée, échappée au rendu), [`Dn::user`] / [`Dn::group`]
///   reprennent les DN calculés de la vue ;
/// - **Parsing** : [`Dn::parse`] (`None` si syntaxe invalide) ;
/// - **Rendu** : `Display` échappe les valeurs (RFC 4514 §2.4) et joint
///   les composants par `,` ;
/// - **Égalité** : composants identiques, attributs sans la casse
///   (normalisés en minuscules), valeurs exactes (règle M4) ;
/// - **Arbre** : [`Dn::ancestors`] itère les ancêtres, [`Dn::ends_with`]
///   teste un suffixe, [`Dn::classify`] classe une cible de requête.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Dn {
    rdns: Vec<Rdn>,
}

impl Dn {
    /// Le DN vide : root DSE (RFC 4511 §5.1) ou suffixe implicite.
    pub const fn root() -> Self {
        Dn { rdns: Vec::new() }
    }

    /// Analyse un DN (RFC 4514). `None` si la syntaxe est invalide ;
    /// une chaîne vide (ou blanche) donne le DN vide.
    pub fn parse(dn: &str) -> Option<Self> {
        parse_dn(dn).map(Dn::from_rdns)
    }

    /// Assemble un DN depuis ses composants (gauche → droite). Les noms
    /// d'attributs sont normalisés en minuscules (invariant M4).
    pub fn from_rdns(mut rdns: Vec<Rdn>) -> Self {
        for rdn in &mut rdns {
            rdn.attr = rdn.attr.to_ascii_lowercase();
        }
        Dn { rdns }
    }

    /// Les composants, du RDN de l'entrée vers la base.
    pub fn rdns(&self) -> &[Rdn] {
        &self.rdns
    }

    /// L'enfant direct : `(<attr>=<value>, self...)`. La valeur est
    /// stockée brute ; l'échappement RFC 4514 §2.4 se fait au rendu
    /// (`Display`), pas au stockage — pas de double échappement possible.
    pub fn child(&self, attr: &str, value: &str) -> Self {
        let mut rdns = Vec::with_capacity(self.rdns.len() + 1);
        rdns.push(Rdn {
            attr: attr.to_ascii_lowercase(),
            value: value.to_string(),
        });
        rdns.extend(self.rdns.iter().cloned());
        Dn { rdns }
    }

    /// DN d'un utilisateur : `uid=<userName>,ou=people,<base>` (D4 : DN
    /// calculé depuis userName).
    pub fn user(user_name: &str, base: &Dn) -> Self {
        base.child("ou", "people").child("uid", user_name)
    }

    /// DN d'un groupe : `cn=<displayName>,ou=groups,<base>`.
    pub fn group(display_name: &str, base: &Dn) -> Self {
        base.child("ou", "groups").child("cn", display_name)
    }

    /// DN de l'entrée de schéma : `cn=Subschema,<base>` (RFC 4512 §4.2).
    /// La valeur est celle publiée dans `subschemaSubentry` du root DSE.
    pub fn subschema(base: &Dn) -> Self {
        base.child("cn", "Subschema")
    }

    /// Ce DN se termine-t-il exactement par les composants de `suffix` ?
    /// Attributs insensibles à la casse, valeurs exactes (règle M4).
    pub fn ends_with(&self, suffix: &Dn) -> bool {
        if suffix.rdns.len() > self.rdns.len() {
            return false;
        }
        self.rdns[self.rdns.len() - suffix.rdns.len()..]
            .iter()
            .zip(&suffix.rdns)
            .all(|(a, b)| a.attr == b.attr && a.value == b.value)
    }

    /// Les ancêtres stricts (parent d'abord), jusqu'au dernier composant :
    /// `uid=a,ou=people,dc=x` → `ou=people,dc=x`, `dc=x`. Le DN vide
    /// n'itère rien ; le root DSE n'est pas un ancêtre.
    pub fn ancestors(&self) -> impl Iterator<Item = Dn> + '_ {
        (1..self.rdns.len()).map(|i| Dn {
            rdns: self.rdns[i..].to_vec(),
        })
    }

    /// Classe ce DN de requête, résolu contre la base configurée.
    /// Attributs insensibles à la casse, valeurs exactes (règle M4).
    /// Le DN vide est le root DSE (RFC 4511 §5.1).
    pub fn classify(&self, base: &Dn) -> Target {
        if self.rdns.is_empty() {
            return Target::RootDse;
        }
        if !self.ends_with(base) {
            return Target::Unknown;
        }
        let depth = self.rdns.len() - base.rdns.len();
        match depth {
            0 => Target::Base,
            1 if self.rdns[0].attr == "ou" && self.rdns[0].value == "people" => Target::PeopleOu,
            1 if self.rdns[0].attr == "ou" && self.rdns[0].value == "groups" => Target::GroupsOu,
            // Entrée de schéma (RFC 4512 §4.2) : la valeur exacte
            // publiée dans `subschemaSubentry` du root DSE.
            1 if self.rdns[0].attr == "cn" && self.rdns[0].value == "Subschema" => {
                Target::Subschema
            }
            2 if self.rdns[0].attr == "uid"
                && self.rdns[1].attr == "ou"
                && self.rdns[1].value == "people" =>
            {
                Target::User(self.rdns[0].value.clone())
            }
            2 if self.rdns[0].attr == "cn"
                && self.rdns[1].attr == "ou"
                && self.rdns[1].value == "groups" =>
            {
                Target::Group(self.rdns[0].value.clone())
            }
            _ => Target::Unknown,
        }
    }
}

impl Dn {
    /// Forme normalisée du DN pour une comparaison **insensible à la
    /// casse des valeurs** (règle `caseIgnoreMatch`, RFC 4517 §4.2.11) :
    /// le rendu RFC 4514 entièrement en minuscules (noms d'attributs,
    /// déjà normalisés, ET valeurs). `uid=Alice,…` et `uid=alice,…`
    /// donnent la même clé.
    ///
    /// Sert de clé de compte au verrouillage du bind (P1) : le bind
    /// compare `lower(userName)`, le compteur d'échecs doit donc
    /// confondre les variantes de casse. Ne remplace PAS l'égalité de
    /// [`Dn`] (règle M4 : valeurs exactes) pour la résolution des
    /// cibles. L'échappement est fait AVANT la mise en minuscules : les
    /// caractères spéciaux (`,` `+` `"` `\` `<` `>` `;` `#` espace) n'ont
    /// pas de casse, la clé reste donc non ambiguë.
    pub fn normalized(&self) -> String {
        self.to_string().to_lowercase()
    }
}

impl std::fmt::Display for Dn {
    /// Rendu RFC 4514 : composants joints par `,`, valeurs échappées
    /// (§2.4). Forme canonique — les séparateurs `;` et les RDN
    /// multi-valués `+` analysés sont rendus par `,`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (i, rdn) in self.rdns.iter().enumerate() {
            if i > 0 {
                f.write_str(",")?;
            }
            write!(f, "{}={}", rdn.attr, escape_rdn_value(&rdn.value))?;
        }
        Ok(())
    }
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
    /// `cn=Subschema,<base>` : les définitions de schéma (RFC 4512).
    Subschema,
    /// Aucune des ci-dessus.
    Unknown,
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
        let base = Dn::parse("dc=example,dc=org").unwrap();
        assert_eq!(Dn::root().classify(&base), Target::RootDse);
        assert_eq!(
            Dn::parse("dc=example,dc=org").unwrap().classify(&base),
            Target::Base
        );
        assert_eq!(
            Dn::parse("ou=people,dc=example,dc=org")
                .unwrap()
                .classify(&base),
            Target::PeopleOu
        );
        assert_eq!(
            Dn::parse("ou=groups,dc=example,dc=org")
                .unwrap()
                .classify(&base),
            Target::GroupsOu
        );
        assert_eq!(
            Dn::parse("uid=alice,ou=people,dc=example,dc=org")
                .unwrap()
                .classify(&base),
            Target::User("alice".into())
        );
        assert_eq!(
            Dn::parse("cn=dev,ou=groups,dc=example,dc=org")
                .unwrap()
                .classify(&base),
            Target::Group("dev".into())
        );
        // Attrs insensibles à la casse, valeurs exactes.
        assert_eq!(
            Dn::parse("UID=alice,OU=people,DC=example,DC=org")
                .unwrap()
                .classify(&base),
            Target::User("alice".into())
        );
        assert_eq!(
            Dn::parse("uid=alice,ou=People,dc=example,dc=org")
                .unwrap()
                .classify(&base),
            Target::Unknown
        );
        assert_eq!(
            Dn::parse("ou=autres,dc=example,dc=org")
                .unwrap()
                .classify(&base),
            Target::Unknown
        );
        assert_eq!(
            Dn::parse("dc=autre,dc=org").unwrap().classify(&base),
            Target::Unknown
        );
        // DN invalide (jamais un Dn) : Unknown au niveau serveur.
        assert!(Dn::parse("pas-un-dn").is_none());
    }

    #[test]
    fn temps_constant() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"abcd"));
        assert!(constant_time_eq(b"", b""));
    }

    // ------------------------------------------------ tests du newtype Dn

    #[test]
    fn dn_round_trip_construction_affichage_parse() {
        let base = Dn::parse("dc=example,dc=org").unwrap();
        // Valeur avec caractères spéciaux : échappée au rendu, intacte
        // après re-parsing (round-trip complet).
        let value = "Doe, John \"JD\" <boss>";
        let dn = Dn::user(value, &base);
        let expected = format!(
            "uid={},ou=people,dc=example,dc=org",
            escape_rdn_value(value)
        );
        assert_eq!(dn.to_string(), expected);
        let re = Dn::parse(&dn.to_string()).unwrap();
        assert_eq!(re, dn, "parse ∘ display = identité");
        assert_eq!(
            re.to_string(),
            dn.to_string(),
            "display ∘ parse ∘ display = idempotent"
        );
        assert_eq!(
            re.rdns()[0].value,
            value,
            "la valeur stockée est déséchappée"
        );

        // Même chose côté groupes.
        let g = Dn::group("dev ops", &base);
        assert_eq!(g.to_string(), "cn=dev ops,ou=groups,dc=example,dc=org");
        assert_eq!(Dn::parse(&g.to_string()).unwrap(), g);

        // Le DN vide s'affiche vide et se re-parse en lui-même.
        assert_eq!(Dn::root().to_string(), "");
        assert_eq!(Dn::parse("").unwrap(), Dn::root());
        assert_eq!(Dn::parse("  ").unwrap(), Dn::root());
    }

    #[test]
    fn dn_egalite_attributs_sans_casse_valeurs_exactes() {
        let base = Dn::parse("dc=example,dc=org").unwrap();
        // Attributs insensibles à la casse (règle M4)...
        assert_eq!(
            Dn::parse("UID=alice,OU=people,DC=example,DC=org").unwrap(),
            Dn::parse("uid=alice,ou=people,dc=example,dc=org").unwrap()
        );
        // ...valeurs exactes.
        assert_ne!(
            Dn::parse("uid=alice,ou=people,dc=example,dc=org").unwrap(),
            Dn::parse("uid=Alice,ou=people,dc=example,dc=org").unwrap()
        );
        // Un DN construit (Dn::user) est égal à sa forme parsée.
        assert_eq!(
            Dn::user("alice", &base),
            Dn::parse("uid=alice,ou=people,dc=example,dc=org").unwrap()
        );
        // Séparateur `;` accepté en entrée (RFC 4514), rendu `,`.
        assert_eq!(
            Dn::parse("uid=alice;ou=people;dc=example;dc=org").unwrap(),
            Dn::user("alice", &base)
        );
    }

    #[test]
    fn dn_suffixes_et_ancetres() {
        let base = Dn::parse("dc=example,dc=org").unwrap();
        let dn = Dn::parse("uid=alice,ou=people,dc=example,dc=org").unwrap();

        // Suffixe : attributs sans casse, valeurs exactes.
        assert!(dn.ends_with(&base));
        assert!(dn.ends_with(&Dn::parse("ou=people,DC=example,DC=org").unwrap()));
        assert!(!dn.ends_with(&Dn::parse("dc=example,dc=com").unwrap()));
        assert!(
            !dn.ends_with(&Dn::parse("uid=alice,ou=people,dc=example,dc=org,dc=plus").unwrap())
        );
        // Tout DN se termine par le DN vide (suffixe implicite).
        assert!(dn.ends_with(&Dn::root()));

        // Ancêtres stricts, du plus proche au plus lointain.
        let ancestors: Vec<String> = dn.ancestors().map(|a| a.to_string()).collect();
        assert_eq!(
            ancestors,
            ["ou=people,dc=example,dc=org", "dc=example,dc=org", "dc=org",]
        );
        // Le DN vide n'a pas d'ancêtre.
        assert_eq!(Dn::root().ancestors().count(), 0);
    }
}
