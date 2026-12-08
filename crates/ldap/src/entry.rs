//! Construction des entrées LDAP depuis le modèle du Core (mapping
//! SPEC.md « SCIM ↔ LDAP »), et sélection des attributs demandés.
//!
//! Aucun secret ne sort jamais : ni `userPassword`, ni un hash, ni rien
//! qui ne figure dans le mapping (invariant sécurité SPEC.md).

use crate::dn::{Dn, escape_rdn_value};
use ldap_scim_core::directory::Directory;
use ldap_scim_core::error::DirectoryError;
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

/// `attributeTypes` publiés : EXACTEMENT les attributs servis par cette
/// vue (entrées statiques, utilisateurs, groupes, root DSE, schéma),
/// avec leurs OIDs et syntaxes canoniques (RFC 4519/4512/2307/2798/4530).
/// La cohérence est épinglée par un test au seam public : tout attribut
/// servi doit être déclaré ici.
const ATTRIBUTE_TYPES: &[&str] = &[
    "( 2.5.4.0 NAME 'objectClass' DESC 'RFC 4512' EQUALITY objectIdentifierMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.38 )",
    "( 2.5.4.41 NAME 'name' DESC 'RFC 4519' EQUALITY caseIgnoreMatch SUBSTR caseIgnoreSubstringsMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15{32768} )",
    "( 2.5.4.3 NAME ( 'cn' 'commonName' ) DESC 'RFC 4519' SUP name )",
    "( 2.5.4.4 NAME ( 'sn' 'surname' ) DESC 'RFC 4519' SUP name )",
    "( 2.5.4.42 NAME ( 'givenName' 'gn' ) DESC 'RFC 4519' SUP name )",
    "( 2.16.840.1.113730.3.1.2411 NAME 'displayName' DESC 'RFC 2798' EQUALITY caseIgnoreMatch SUBSTR caseIgnoreSubstringsMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )",
    "( 0.9.2342.19200300.100.1.1 NAME ( 'uid' 'userId' ) DESC 'RFC 4519' EQUALITY caseIgnoreMatch SUBSTR caseIgnoreSubstringsMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15{256} )",
    "( 0.9.2342.19200300.100.1.3 NAME 'mail' DESC 'RFC 4519' EQUALITY caseIgnoreMatch SUBSTR caseIgnoreSubstringsMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15{256} )",
    "( 0.9.2342.19200300.100.1.12 NAME 'manager' DESC 'RFC 2798' EQUALITY distinguishedNameMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.12 )",
    "( 2.5.4.31 NAME 'member' DESC 'RFC 4519' EQUALITY distinguishedNameMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.12 )",
    "( 1.2.840.113556.1.4.1 NAME 'memberOf' DESC 'appartenance aux groupes (AD-style, lecture seule)' EQUALITY distinguishedNameMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.12 )",
    "( 2.16.840.1.113730.3.1.3 NAME 'employeeNumber' DESC 'RFC 2798' EQUALITY caseIgnoreMatch SUBSTR caseIgnoreSubstringsMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )",
    "( 2.16.840.1.113730.3.1.2 NAME 'departmentNumber' DESC 'RFC 2798' EQUALITY caseIgnoreMatch SUBSTR caseIgnoreSubstringsMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15{256} )",
    "( 1.3.6.1.1.1.1.0 NAME 'uidNumber' DESC 'RFC 2307' EQUALITY integerMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.27 )",
    "( 1.3.6.1.1.1.1.1 NAME 'gidNumber' DESC 'RFC 2307' EQUALITY integerMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.27 )",
    "( 1.3.6.1.1.1.1.3 NAME 'homeDirectory' DESC 'RFC 2307' EQUALITY caseExactMatch SUBSTR caseExactSubstringsMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )",
    "( 0.9.2342.19200300.100.1.25 NAME ( 'dc' 'domainComponent' ) DESC 'RFC 4519' EQUALITY caseIgnoreIA5Match SUBSTR caseIgnoreIA5SubstringsMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.26 SINGLE-VALUE )",
    "( 2.5.4.11 NAME ( 'ou' 'organizationalUnitName' ) DESC 'RFC 2256' SUP name )",
    "( 1.3.6.1.1.16.1 NAME 'entryUUID' DESC 'RFC 4530' EQUALITY UUIDMatch ORDERING UUIDOrderingMatch SYNTAX 1.3.6.1.1.16.1 SINGLE-VALUE NO-USER-MODIFICATION )",
    "( 1.3.6.1.4.1.42.2.27.8.1.17 NAME 'pwdAccountLockedTime' DESC 'draft-behera-ldap-password-policy (compte désactivé, mapping SPEC.md active=false)' EQUALITY generalizedTimeMatch ORDERING generalizedTimeOrderingMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.24 SINGLE-VALUE NO-USER-MODIFICATION )",
    "( 1.3.6.1.4.1.1466.101.120.5 NAME 'namingContexts' DESC 'RFC 4512' EQUALITY distinguishedNameMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.12 NO-USER-MODIFICATION )",
    "( 1.3.6.1.4.1.1466.101.120.15 NAME 'supportedLDAPVersion' DESC 'RFC 4512' EQUALITY integerMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.27 NO-USER-MODIFICATION )",
    "( 1.3.6.1.4.1.1466.101.120.13 NAME 'supportedControl' DESC 'RFC 4512' EQUALITY objectIdentifierMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.38 NO-USER-MODIFICATION )",
    "( 2.5.18.10 NAME 'subschemaSubentry' DESC 'RFC 4512' EQUALITY distinguishedNameMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.12 SINGLE-VALUE NO-USER-MODIFICATION )",
    "( 2.5.21.5 NAME 'attributeTypes' DESC 'RFC 4512' EQUALITY objectIdentifierFirstComponentMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.3 NO-USER-MODIFICATION )",
    "( 2.5.21.6 NAME 'objectClasses' DESC 'RFC 4512' EQUALITY objectIdentifierFirstComponentMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.3 NO-USER-MODIFICATION )",
];

/// `objectClasses` publiées : les classes servies par la vue — les
/// entrées statiques (`top`, `domain`, `organizationalUnit`), les
/// utilisateurs (`inetOrgPerson` + `posixAccount`, chaîne SUP complète
/// `person`/`organizationalPerson`), les groupes (`groupOfNames` +
/// `posixGroup` RFC 2307) et le schéma lui-même (`subschema`).
const OBJECT_CLASSES: &[&str] = &[
    "( 2.5.6.0 NAME 'top' DESC 'RFC 4512' ABSTRACT MUST objectClass )",
    "( 2.5.20.1 NAME 'subschema' DESC 'RFC 4512' AUXILIARY MAY ( attributeTypes $ objectClasses ) )",
    "( 0.9.2342.19200300.100.4.13 NAME 'domain' DESC 'RFC 4519' SUP top AUXILIARY MAY dc )",
    "( 2.5.6.5 NAME 'organizationalUnit' DESC 'RFC 4519' SUP top STRUCTURAL MUST ou )",
    "( 2.5.6.6 NAME 'person' DESC 'RFC 4519' SUP top STRUCTURAL MUST ( sn $ cn ) )",
    "( 2.5.6.7 NAME 'organizationalPerson' DESC 'RFC 4519' SUP person STRUCTURAL )",
    "( 2.16.840.1.113730.3.2.2 NAME 'inetOrgPerson' DESC 'RFC 2798' SUP organizationalPerson STRUCTURAL MAY ( departmentNumber $ displayName $ employeeNumber $ givenName $ mail $ manager $ uid ) )",
    "( 1.3.6.1.1.1.2.0 NAME 'posixAccount' DESC 'RFC 2307' SUP top AUXILIARY MUST ( cn $ uid $ uidNumber $ gidNumber $ homeDirectory ) MAY ( userPassword $ loginShell $ gecos $ description ) )",
    "( 2.5.6.9 NAME 'groupOfNames' DESC 'RFC 4519' SUP top STRUCTURAL MUST member MAY ( businessCategory $ seeAlso $ owner $ ou $ cn $ description ) )",
    "( 1.3.6.1.1.1.2.2 NAME 'posixGroup' DESC 'RFC 2307' SUP top STRUCTURAL MUST ( cn $ gidNumber ) MAY ( userPassword $ memberUid $ description ) )",
];

/// Entrée `cn=Subschema,<base>` (RFC 4512 §4.2, désignée par
/// `subschemaSubentry` du root DSE) : les définitions `attributeTypes`
/// et `objectClasses` ci-dessus, en attributs opérationnels (comme
/// OpenDJ : servis sur demande explicite ou `+`).
pub fn subschema_entry(base: &Dn) -> LdapEntry {
    LdapEntry {
        dn: Dn::subschema(base),
        attrs: vec![
            user_attr("objectClass", ["top", "subschema"]),
            user_attr("cn", ["Subschema"]),
            op_attr("attributeTypes", ATTRIBUTE_TYPES.iter().copied()),
            op_attr("objectClasses", OBJECT_CLASSES.iter().copied()),
        ],
    }
}

// ------------------------------------------------------ entrées annuaire

/// Entrée d'un utilisateur : `inetOrgPerson` + `posixAccount` (mapping
/// SPEC.md). Le `manager` est résolu en DN ; `memberOf` en DN de groupes ;
/// `uidNumber`/`gidNumber`/`homeDirectory` viennent du Core (stables).
pub async fn user_entry(
    dir: &dyn Directory,
    base: &Dn,
    user: &User,
) -> Result<LdapEntry, DirectoryError> {
    let posix = dir.get_posix_account(user.id).await?;
    user_entry_with_posix(dir, base, user, posix).await
}

/// Comme [`user_entry`], mais les attributs POSIX sont fournis par
/// l'appelant : les parcours paginés de la vue les chargent par lot
/// (une requête par page, pas une par utilisateur).
pub async fn user_entry_with_posix(
    dir: &dyn Directory,
    base: &Dn,
    user: &User,
    posix: Option<PosixAccount>,
) -> Result<LdapEntry, DirectoryError> {
    // manager = DN de l'utilisateur référencé (résolu via le Core).
    let manager = match user.enterprise.as_ref().and_then(|e| e.manager.as_ref()) {
        Some(manager) => dir.get_user(manager.value).await?.map(|m| m.user_name),
        None => None,
    };
    let groups: Vec<&str> = user
        .groups
        .iter()
        .filter_map(|g| g.display.as_deref())
        .collect();
    Ok(build_user_entry(
        base,
        user,
        posix.as_ref(),
        &groups,
        manager.as_deref(),
    ))
}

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
        user_attr("objectClass", ["inetOrgPerson", "posixAccount"]),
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
pub async fn group_entry(
    dir: &dyn Directory,
    base: &Dn,
    group: &Group,
) -> Result<LdapEntry, DirectoryError> {
    let gid = dir.get_group_gid_number(group.id).await?;
    group_entry_with_gid(dir, base, group, gid).await
}

/// Comme [`group_entry`], mais le `gidNumber` est fourni par l'appelant
/// (chargement par lot côté vue).
pub async fn group_entry_with_gid(
    dir: &dyn Directory,
    base: &Dn,
    group: &Group,
    gid: Option<i64>,
) -> Result<LdapEntry, DirectoryError> {
    // Group.members[].display porte le userName attribué par le Core ;
    // résolution par id en secours.
    let mut names: Vec<String> = Vec::with_capacity(group.members.len());
    for member in &group.members {
        match &member.display {
            Some(name) => names.push(name.clone()),
            None => {
                if let Some(user) = dir.get_user(member.value).await? {
                    names.push(user.user_name);
                }
            }
        }
    }
    Ok(build_group_entry(
        base,
        group,
        gid,
        names.iter().map(String::as_str),
    ))
}

/// Mapping SPEC.md d'un groupe, les `userName` des membres étant résolus.
pub(crate) fn build_group_entry<'a>(
    base: &Dn,
    group: &Group,
    gid: Option<i64>,
    member_names: impl Iterator<Item = &'a str>,
) -> LdapEntry {
    let mut attrs = vec![
        user_attr("objectClass", ["groupOfNames", "posixGroup"]),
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
                user_attr("objectClass", ["inetOrgPerson", "posixAccount"]),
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
