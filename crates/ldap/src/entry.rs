//! Construction des entrées LDAP depuis le modèle du Core (mapping
//! SPEC.md « SCIM ↔ LDAP »), et sélection des attributs demandés.
//!
//! Aucun secret ne sort jamais : ni `userPassword`, ni un hash, ni rien
//! qui ne figure dans le mapping (invariant sécurité SPEC.md).

use crate::catalog::{self, Kind};
use crate::dn::{Dn, escape_rdn_value};
use ldap_scim_core::model::{Group, PosixAccount, User};
use ldap3_proto::proto::LdapPartialAttribute;

/// Attribut d'une entrée, avec son statut opérationnel (RFC 4511 §4.5.1 :
/// `*` = attributs utilisateur, `+` = opérationnels).
#[derive(Clone)]
pub struct LdapAttr {
    pub name: &'static str,
    pub vals: Vec<Vec<u8>>,
    pub operational: bool,
}

/// Entrée LDAP complète, prête à être filtrée puis projetée. Le DN est
/// typé ([`Dn`]) ; la sérialisation en chaîne RFC 4514 se fait au moment
/// de l'émettre sur le fil.
///
/// `Clone` (M7) : les entrées immuables de l'annuaire (root DSE, base,
/// OU) sont pré-construites au démarrage du serveur et servies par
/// clone — le matching filtre sur la référence et seul un match clone.
#[derive(Clone)]
pub struct LdapEntry {
    pub dn: Dn,
    pub attrs: Vec<LdapAttr>,
}

impl LdapEntry {
    /// Attribut par nom (insensible à la casse), s'il a des valeurs.
    pub fn get(&self, name: &str) -> Option<&LdapAttr> {
        self.attrs
            .iter()
            .find(|a| a.name.eq_ignore_ascii_case(name) && !a.vals.is_empty())
    }

    /// Valeurs textuelles d'un attribut (UTF-8 au mieux, tel quel sinon).
    pub fn strings_of(&self, name: &str) -> Vec<String> {
        self.get(name)
            .map(|a| {
                a.vals
                    .iter()
                    .map(|v| String::from_utf8_lossy(v).into_owned())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Projette l'entrée selon la liste d'attributs demandée :
    /// - vide ou `*` : tous les attributs utilisateur ;
    /// - `+` : tous les opérationnels ;
    /// - `1.1` : aucun attribut (RFC 4511 §4.5.1.8) ;
    /// - noms explicites : exactement ceux-là (opérationnels compris) ;
    /// - `typesOnly` : noms sans valeurs (RFC 4511 §4.5.1.3).
    ///
    /// M7 : plus AUCUNE allocation de minuscule par attribut (l'ancien
    /// `to_ascii_lowercase()` par attribut par entrée) — la comparaison
    /// `eq_ignore_ascii_case` est équivalente et sans allocation. Le
    /// `trim` historique est conservé.
    pub fn select(&self, requested: &[String], types_only: bool) -> Vec<LdapPartialAttribute> {
        let is_1_1 = requested.iter().any(|r| r.trim() == "1.1");
        if is_1_1 {
            return vec![];
        }
        let star = requested.is_empty() || requested.iter().any(|r| r.trim() == "*");
        let plus = requested.iter().any(|r| r.trim() == "+");
        self.attrs
            .iter()
            .filter(|a| {
                (star && !a.operational)
                    || (plus && a.operational)
                    || requested
                        .iter()
                        .any(|r| r.trim().eq_ignore_ascii_case(a.name))
            })
            .map(|a| LdapPartialAttribute {
                atype: a.name.to_string(),
                vals: if types_only { vec![] } else { a.vals.clone() },
            })
            .collect()
    }
}

// ------------------------------------------------------------- helpers

fn bytes(vals: impl IntoIterator<Item = impl Into<String>>) -> Vec<Vec<u8>> {
    vals.into_iter().map(|v| v.into().into_bytes()).collect()
}

fn user_attr(name: &'static str, vals: impl IntoIterator<Item = impl Into<String>>) -> LdapAttr {
    LdapAttr {
        name,
        vals: bytes(vals),
        operational: false,
    }
}

fn op_attr(name: &'static str, vals: impl IntoIterator<Item = impl Into<String>>) -> LdapAttr {
    LdapAttr {
        name,
        vals: bytes(vals),
        operational: true,
    }
}

/// Marqueur `pwdAccountLockedTime` d'un compte désactivé (SPEC.md : mapping
/// de `active: false`, attribut opérationnel, valeur sentinelle du draft
/// ppolicy « début de l'ère chrétienne »).
pub const LOCKED_TIME: &str = "000001010000Z";

/// OID du contrôle Simple Paged Results (RFC 2696) — le seul contrôle
/// supporté par la vue, annoncé dans `supportedControl` du root DSE.
pub const OID_PAGED_RESULTS: &str = "1.2.840.113556.1.4.319";

// ------------------------------------------------------- entrées structure

/// Root DSE (RFC 4511 §5.1), uniquement en scope base.
pub fn root_dse(base: &Dn) -> LdapEntry {
    LdapEntry {
        dn: Dn::root(),
        attrs: vec![
            user_attr("objectClass", ["top"]),
            op_attr("namingContexts", [base.to_string()]),
            op_attr("supportedLDAPVersion", ["3"]),
            // RFC 4512 §4.2 : découverte des capacités et du schéma.
            op_attr("supportedControl", [OID_PAGED_RESULTS]),
            op_attr("subschemaSubentry", [Dn::subschema(base).to_string()]),
        ],
    }
}

/// Entrée de la base `dc=example,dc=org` (objet `domain`, RFC 4519).
pub fn base_entry(base: &Dn) -> LdapEntry {
    let dc = base
        .rdns()
        .iter()
        .find(|r| r.attr == "dc")
        .map(|r| r.value.clone())
        .unwrap_or_default();
    LdapEntry {
        dn: base.clone(),
        attrs: vec![
            user_attr("objectClass", ["top", "domain"]),
            user_attr("dc", [dc]),
        ],
    }
}

/// Entrée `ou=people,<base>` ou `ou=groups,<base>`.
pub fn ou_entry(ou: &str, base: &Dn) -> LdapEntry {
    LdapEntry {
        dn: base.child("ou", ou),
        attrs: vec![
            user_attr("objectClass", ["top", "organizationalUnit"]),
            user_attr("ou", [ou]),
        ],
    }
}

// -------------------------------------------------- schéma (RFC 4512 §7.2)

/// Entrée `cn=Subschema,<base>` (RFC 4512 §4.2, désignée par
/// `subschemaSubentry` du root DSE) : les définitions `attributeTypes`
/// et `objectClasses` du [`catalog`], en attributs opérationnels (comme
/// OpenDJ : servis sur demande explicite ou `+`).
pub fn subschema_entry(base: &Dn) -> LdapEntry {
    LdapEntry {
        dn: Dn::subschema(base),
        attrs: vec![
            user_attr("objectClass", ["top", "subschema"]),
            user_attr("cn", ["Subschema"]),
            op_attr(
                "attributeTypes",
                catalog::ATTRIBUTE_TYPES.iter().map(|t| t.definition),
            ),
            op_attr("objectClasses", catalog::OBJECT_CLASSES.iter().copied()),
        ],
    }
}

// ------------------------------------------------------ entrées annuaire

/// DN rendus des enfants d'une OU : le suffixe n'est rendu qu'une fois
/// pour les milliers de `member` / `memberOf` d'une entrée.
fn child_dns<'a>(
    base: &Dn,
    ou: &str,
    attr: &str,
    names: impl Iterator<Item = &'a str>,
) -> Vec<String> {
    let suffix = base.child("ou", ou).to_string();
    names
        .map(|name| format!("{attr}={},{suffix}", escape_rdn_value(name)))
        .collect()
}

/// Mapping SPEC.md d'un utilisateur, tout étant déjà résolu : les noms de
/// ses groupes (dans l'ordre de `memberOf`) et celui de son manager
/// (`None` s'il n'existe pas). `user.groups` n'est pas lu.
pub(crate) fn build_user_entry(
    base: &Dn,
    user: &User,
    posix: Option<&PosixAccount>,
    group_names: &[&str],
    manager_name: Option<&str>,
) -> LdapEntry {
    let mut attrs = vec![
        user_attr(
            "objectClass",
            catalog::object_classes(Kind::User).iter().copied(),
        ),
        user_attr("uid", [user.user_name.clone()]),
    ];

    // cn = name.formatted, sinon displayName, sinon userName.
    let cn = user
        .name
        .as_ref()
        .and_then(|n| n.formatted.clone())
        .or_else(|| user.display_name.clone())
        .unwrap_or_else(|| user.user_name.clone());
    // sn = name.familyName, sinon userName.
    let sn = user
        .name
        .as_ref()
        .and_then(|n| n.family_name.clone())
        .unwrap_or_else(|| user.user_name.clone());
    attrs.push(user_attr("cn", [cn]));
    attrs.push(user_attr("sn", [sn]));
    if let Some(given) = user.name.as_ref().and_then(|n| n.given_name.clone()) {
        attrs.push(user_attr("givenName", [given]));
    }
    if let Some(display) = &user.display_name {
        attrs.push(user_attr("displayName", [display.clone()]));
    }
    if !user.emails.is_empty() {
        attrs.push(user_attr(
            "mail",
            user.emails.iter().map(|e| e.value.clone()),
        ));
    }

    if let Some(enterprise) = &user.enterprise {
        if let Some(number) = &enterprise.employee_number {
            attrs.push(user_attr("employeeNumber", [number.clone()]));
        }
        if let Some(department) = &enterprise.department {
            attrs.push(user_attr("departmentNumber", [department.clone()]));
        }
        if let Some(manager) = manager_name {
            attrs.push(user_attr("manager", [Dn::user(manager, base).to_string()]));
        }
    }

    // memberOf : DN des groupes (affiliation dérivée, lecture seule).
    if !group_names.is_empty() {
        let dns = child_dns(base, "groups", "cn", group_names.iter().copied());
        attrs.push(user_attr("memberOf", dns));
    }

    // Attributs POSIX persistés (attribués par le Core, stables).
    if let Some(posix) = posix {
        attrs.push(user_attr("uidNumber", [posix.uid_number.to_string()]));
        attrs.push(user_attr("gidNumber", [posix.gid_number.to_string()]));
        if let Some(home) = &posix.home_directory {
            attrs.push(user_attr("homeDirectory", [home.clone()]));
        }
    }

    // Opérationnels : entryUUID = id (identité stable, D4) ; verrou si
    // le compte est désactivé.
    attrs.push(op_attr("entryUUID", [user.id.to_string()]));
    if !user.active {
        attrs.push(op_attr("pwdAccountLockedTime", [LOCKED_TIME]));
    }

    LdapEntry {
        dn: Dn::user(&user.user_name, base),
        attrs,
    }
}

/// Entrée d'un groupe : `groupOfNames` + `posixGroup` auxiliaire (D3,
/// rfc2307bis). Un groupe vide OMET `member` (D3) : un `groupOfNames`
/// strict l'exigerait, l'omission est l'écart assumé.
/// Les `userName` des membres sont déjà résolus.
pub(crate) fn build_group_entry<'a>(
    base: &Dn,
    group: &Group,
    gid: Option<i64>,
    member_names: impl Iterator<Item = &'a str>,
) -> LdapEntry {
    let mut attrs = vec![
        user_attr(
            "objectClass",
            catalog::object_classes(Kind::Group).iter().copied(),
        ),
        user_attr("cn", [group.display_name.clone()]),
    ];
    if let Some(gid) = gid {
        attrs.push(user_attr("gidNumber", [gid.to_string()]));
    }

    // member = DN complets des membres.
    let members = child_dns(
        base,
        "people",
        "uid",
        member_names.filter(|n| !n.is_empty()),
    );
    if !members.is_empty() {
        attrs.push(user_attr("member", members));
    }

    attrs.push(op_attr("entryUUID", [group.id.to_string()]));

    LdapEntry {
        dn: Dn::group(&group.display_name, base),
        attrs,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry() -> LdapEntry {
        LdapEntry {
            dn: Dn::parse("uid=alice,ou=people,dc=example,dc=org").unwrap(),
            attrs: vec![
                user_attr(
                    "objectClass",
                    catalog::object_classes(Kind::User).iter().copied(),
                ),
                user_attr("uid", ["alice"]),
                op_attr("entryUUID", ["00000000-0000-0000-0000-000000000000"]),
            ],
        }
    }

    fn names(attrs: &[LdapPartialAttribute]) -> Vec<String> {
        attrs.iter().map(|a| a.atype.clone()).collect()
    }

    /// Les DN rendus en lot sont ceux du newtype [`Dn`], échappements
    /// compris.
    #[test]
    fn child_dns_rend_comme_dn() {
        let base = Dn::parse("dc=example,dc=org").unwrap();
        for name in [
            "alice",
            "a,b+c",
            " espace ",
            "#diese",
            "q\"uote\\",
            "<x>;",
            "é",
        ] {
            assert_eq!(
                child_dns(&base, "people", "uid", [name].into_iter()),
                [Dn::user(name, &base).to_string()]
            );
            assert_eq!(
                child_dns(&base, "groups", "cn", [name].into_iter()),
                [Dn::group(name, &base).to_string()]
            );
        }
    }

    /// Sélection d'attributs : sémantique épinglée (la réécriture sans
    /// allocation de M7 doit la préserver au détail près : trim des
    /// noms demandés, casse ignorée, `*`/`+`/`1.1`, typesOnly).
    #[test]
    fn select_epingle_la_semantique() {
        let e = entry();
        let req = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();

        // Vide : tous les attributs utilisateur (pas les opérationnels).
        assert_eq!(names(&e.select(&[], false)), ["objectClass", "uid"]);
        // `*` : idem, `+` ajoute les opérationnels.
        assert_eq!(
            names(&e.select(&req(&["*"]), false)),
            ["objectClass", "uid"]
        );
        assert_eq!(
            names(&e.select(&req(&["+", "*"]), false)),
            ["objectClass", "uid", "entryUUID"]
        );
        // `1.1` : rien, même combiné.
        assert!(e.select(&req(&["1.1"]), false).is_empty());
        assert!(e.select(&req(&["1.1", "*"]), false).is_empty());
        // Noms explicites SANS LA CASSE + espaces trimés.
        assert_eq!(names(&e.select(&req(&["UID"]), false)), ["uid"]);
        assert_eq!(names(&e.select(&req(&["  uid  "]), false)), ["uid"]);
        assert_eq!(names(&e.select(&req(&["entryuuid"]), false)), ["entryUUID"]);
        assert_eq!(
            names(&e.select(&req(&["uid", "CN"]), false)),
            ["uid"],
            "cn absent : exactement les demandés présents"
        );
        // typesOnly : noms sans valeurs.
        let types_only = e.select(&req(&["uid"]), true);
        assert_eq!(names(&types_only), ["uid"]);
        assert!(types_only[0].vals.is_empty());
        // Valeurs recopiées à l'identique.
        let sel = e.select(&req(&["uid"]), false);
        assert_eq!(sel[0].vals, vec![b"alice".to_vec()]);
    }
}
