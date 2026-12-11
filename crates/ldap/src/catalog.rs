//! Le catalogue des attributs et des classes que la vue sert : UNE seule
//! déclaration, lue par ses trois consommateurs.
//!
//! - le schéma publié (`cn=Subschema`, [`entry::subschema_entry`]) en tire
//!   ses `attributeTypes` et ses `objectClasses` ;
//! - le planificateur de l'index ([`crate::index`]) y lit ce que les
//!   entrées d'une branche peuvent contenir : un attribut absent d'une
//!   branche écarte la branche entière sans lire une entrée ;
//! - les constructeurs d'entrées ([`entry::build_user_entry`],
//!   [`entry::build_group_entry`]) y prennent leurs `objectClass`.
//!
//! Oublier un attribut ici retirerait en silence une branche des
//! recherches qui le visent : l'invariant « tout attribut construit figure
//! au catalogue, et réciproquement » est donc épinglé par un test (fin de
//! module), non par un commentaire.

/// Une branche de l'annuaire servie depuis l'index : les utilisateurs
/// (`ou=people`) ou les groupes (`ou=groups`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    User,
    Group,
}

/// Un attribut publié dans `attributeTypes`.
pub(crate) struct AttrType {
    /// Nom canonique (la casse du fil).
    pub name: &'static str,
    /// Branches dont les entrées portent cet attribut. Vide : il n'est
    /// servi que par les entrées statiques (root DSE, base, OU, schéma)
    /// ou n'est qu'un supertype (`name`).
    pub on: &'static [Kind],
    /// Définition RFC 4512 §4.1.2 : EXACTEMENT les attributs servis par
    /// cette vue, avec leurs OIDs et syntaxes canoniques (RFC
    /// 4519/4512/2307/2798/4530).
    pub definition: &'static str,
}

const BOTH: &[Kind] = &[Kind::User, Kind::Group];
const USERS: &[Kind] = &[Kind::User];
const GROUPS: &[Kind] = &[Kind::Group];
const NONE: &[Kind] = &[];

/// Les attributs servis, dans l'ordre où le schéma les publie.
pub(crate) const ATTRIBUTE_TYPES: &[AttrType] = &[
    AttrType {
        name: "objectClass",
        on: BOTH,
        definition: "( 2.5.4.0 NAME 'objectClass' DESC 'RFC 4512' EQUALITY objectIdentifierMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.38 )",
    },
    AttrType {
        name: "name",
        on: NONE,
        definition: "( 2.5.4.41 NAME 'name' DESC 'RFC 4519' EQUALITY caseIgnoreMatch SUBSTR caseIgnoreSubstringsMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15{32768} )",
    },
    AttrType {
        name: "cn",
        on: BOTH,
        definition: "( 2.5.4.3 NAME ( 'cn' 'commonName' ) DESC 'RFC 4519' SUP name )",
    },
    AttrType {
        name: "sn",
        on: USERS,
        definition: "( 2.5.4.4 NAME ( 'sn' 'surname' ) DESC 'RFC 4519' SUP name )",
    },
    AttrType {
        name: "givenName",
        on: USERS,
        definition: "( 2.5.4.42 NAME ( 'givenName' 'gn' ) DESC 'RFC 4519' SUP name )",
    },
    AttrType {
        name: "displayName",
        on: USERS,
        definition: "( 2.16.840.1.113730.3.1.2411 NAME 'displayName' DESC 'RFC 2798' EQUALITY caseIgnoreMatch SUBSTR caseIgnoreSubstringsMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )",
    },
    AttrType {
        name: "uid",
        on: USERS,
        definition: "( 0.9.2342.19200300.100.1.1 NAME ( 'uid' 'userId' ) DESC 'RFC 4519' EQUALITY caseIgnoreMatch SUBSTR caseIgnoreSubstringsMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15{256} )",
    },
    AttrType {
        name: "mail",
        on: USERS,
        definition: "( 0.9.2342.19200300.100.1.3 NAME 'mail' DESC 'RFC 4519' EQUALITY caseIgnoreMatch SUBSTR caseIgnoreSubstringsMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15{256} )",
    },
    AttrType {
        name: "manager",
        on: USERS,
        definition: "( 0.9.2342.19200300.100.1.12 NAME 'manager' DESC 'RFC 2798' EQUALITY distinguishedNameMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.12 )",
    },
    AttrType {
        name: "member",
        on: GROUPS,
        definition: "( 2.5.4.31 NAME 'member' DESC 'RFC 4519' EQUALITY distinguishedNameMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.12 )",
    },
    AttrType {
        name: "memberOf",
        on: USERS,
        definition: "( 1.2.840.113556.1.4.1 NAME 'memberOf' DESC 'appartenance aux groupes (AD-style, lecture seule)' EQUALITY distinguishedNameMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.12 )",
    },
    AttrType {
        name: "employeeNumber",
        on: USERS,
        definition: "( 2.16.840.1.113730.3.1.3 NAME 'employeeNumber' DESC 'RFC 2798' EQUALITY caseIgnoreMatch SUBSTR caseIgnoreSubstringsMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )",
    },
    AttrType {
        name: "departmentNumber",
        on: USERS,
        definition: "( 2.16.840.1.113730.3.1.2 NAME 'departmentNumber' DESC 'RFC 2798' EQUALITY caseIgnoreMatch SUBSTR caseIgnoreSubstringsMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15{256} )",
    },
    AttrType {
        name: "uidNumber",
        on: USERS,
        definition: "( 1.3.6.1.1.1.1.0 NAME 'uidNumber' DESC 'RFC 2307' EQUALITY integerMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.27 )",
    },
    AttrType {
        name: "gidNumber",
        on: BOTH,
        definition: "( 1.3.6.1.1.1.1.1 NAME 'gidNumber' DESC 'RFC 2307' EQUALITY integerMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.27 )",
    },
    AttrType {
        name: "homeDirectory",
        on: USERS,
        definition: "( 1.3.6.1.1.1.1.3 NAME 'homeDirectory' DESC 'RFC 2307' EQUALITY caseExactMatch SUBSTR caseExactSubstringsMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )",
    },
    AttrType {
        name: "dc",
        on: NONE,
        definition: "( 0.9.2342.19200300.100.1.25 NAME ( 'dc' 'domainComponent' ) DESC 'RFC 4519' EQUALITY caseIgnoreIA5Match SUBSTR caseIgnoreIA5SubstringsMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.26 SINGLE-VALUE )",
    },
    AttrType {
        name: "ou",
        on: NONE,
        definition: "( 2.5.4.11 NAME ( 'ou' 'organizationalUnitName' ) DESC 'RFC 2256' SUP name )",
    },
    AttrType {
        name: "entryUUID",
        on: BOTH,
        definition: "( 1.3.6.1.1.16.1 NAME 'entryUUID' DESC 'RFC 4530' EQUALITY UUIDMatch ORDERING UUIDOrderingMatch SYNTAX 1.3.6.1.1.16.1 SINGLE-VALUE NO-USER-MODIFICATION )",
    },
    AttrType {
        name: "pwdAccountLockedTime",
        on: USERS,
        definition: "( 1.3.6.1.4.1.42.2.27.8.1.17 NAME 'pwdAccountLockedTime' DESC 'draft-behera-ldap-password-policy (compte désactivé, mapping SPEC.md active=false)' EQUALITY generalizedTimeMatch ORDERING generalizedTimeOrderingMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.24 SINGLE-VALUE NO-USER-MODIFICATION )",
    },
    AttrType {
        name: "namingContexts",
        on: NONE,
        definition: "( 1.3.6.1.4.1.1466.101.120.5 NAME 'namingContexts' DESC 'RFC 4512' EQUALITY distinguishedNameMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.12 NO-USER-MODIFICATION )",
    },
    AttrType {
        name: "supportedLDAPVersion",
        on: NONE,
        definition: "( 1.3.6.1.4.1.1466.101.120.15 NAME 'supportedLDAPVersion' DESC 'RFC 4512' EQUALITY integerMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.27 NO-USER-MODIFICATION )",
    },
    AttrType {
        name: "supportedControl",
        on: NONE,
        definition: "( 1.3.6.1.4.1.1466.101.120.13 NAME 'supportedControl' DESC 'RFC 4512' EQUALITY objectIdentifierMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.38 NO-USER-MODIFICATION )",
    },
    AttrType {
        name: "subschemaSubentry",
        on: NONE,
        definition: "( 2.5.18.10 NAME 'subschemaSubentry' DESC 'RFC 4512' EQUALITY distinguishedNameMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.12 SINGLE-VALUE NO-USER-MODIFICATION )",
    },
    AttrType {
        name: "attributeTypes",
        on: NONE,
        definition: "( 2.5.21.5 NAME 'attributeTypes' DESC 'RFC 4512' EQUALITY objectIdentifierFirstComponentMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.3 NO-USER-MODIFICATION )",
    },
    AttrType {
        name: "objectClasses",
        on: NONE,
        definition: "( 2.5.21.6 NAME 'objectClasses' DESC 'RFC 4512' EQUALITY objectIdentifierFirstComponentMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.3 NO-USER-MODIFICATION )",
    },
];

/// `objectClasses` publiées : les classes servies par la vue — les
/// entrées statiques (`top`, `domain`, `organizationalUnit`), les
/// utilisateurs (`inetOrgPerson` + `posixAccount`, chaîne SUP complète
/// `person`/`organizationalPerson`), les groupes (`groupOfNames` +
/// `posixGroup` RFC 2307) et le schéma lui-même (`subschema`).
pub(crate) const OBJECT_CLASSES: &[&str] = &[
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

/// Les classes que portent les entrées d'une branche, dans l'ordre où
/// elles sont servies : toute la chaîne SUP, superclasses comprises
/// (RFC 4512 §2.4.1). Les clients filtrent souvent sur une superclasse :
/// `(objectClass=person)` est le défaut de la fédération LDAP de Keycloak.
pub(crate) fn object_classes(kind: Kind) -> &'static [&'static str] {
    match kind {
        Kind::User => &[
            "top",
            "person",
            "organizationalPerson",
            "inetOrgPerson",
            "posixAccount",
        ],
        Kind::Group => &["top", "groupOfNames", "posixGroup"],
    }
}

/// Les entrées de cette branche peuvent-elles porter cet attribut
/// (comparé sans la casse) ?
pub(crate) fn holds(kind: Kind, attr: &str) -> bool {
    ATTRIBUTE_TYPES
        .iter()
        .any(|t| t.on.contains(&kind) && t.name.eq_ignore_ascii_case(attr))
}

/// Les entrées de cette branche portent-elles cette classe ? `class` est
/// comparée sans la casse.
pub(crate) fn has_class(kind: Kind, class: &str) -> bool {
    object_classes(kind)
        .iter()
        .any(|c| c.eq_ignore_ascii_case(class))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dn::Dn;
    use crate::entry::{build_group_entry, build_user_entry};
    use chrono::Utc;
    use ldap_scim_core::model::{
        Email, EnterpriseUser, Group, ManagerRef, Meta, Name, PosixAccount, User,
    };
    use uuid::Uuid;

    fn meta(resource_type: &str) -> Meta {
        Meta {
            resource_type: resource_type.into(),
            created: Utc::now(),
            last_modified: Utc::now(),
            location: None,
            version: 1,
        }
    }

    /// Les noms d'attributs que porte une entrée, en minuscules et triés.
    fn names(entry: &crate::entry::LdapEntry) -> Vec<String> {
        let mut names: Vec<String> = entry
            .attrs
            .iter()
            .map(|a| a.name.to_ascii_lowercase())
            .collect();
        names.sort();
        names
    }

    /// Les attributs du catalogue pour une branche, en minuscules et triés.
    fn declared(kind: Kind) -> Vec<String> {
        let mut names: Vec<String> = ATTRIBUTE_TYPES
            .iter()
            .filter(|t| t.on.contains(&kind))
            .map(|t| t.name.to_ascii_lowercase())
            .collect();
        names.sort();
        names
    }

    /// Un utilisateur dont TOUS les champs mappés sont renseignés, compte
    /// désactivé compris (`pwdAccountLockedTime`).
    fn full_user() -> crate::entry::LdapEntry {
        let base = Dn::parse("dc=example,dc=org").expect("base");
        let user = User {
            id: Uuid::new_v4(),
            external_id: None,
            user_name: "alice".into(),
            name: Some(Name {
                formatted: Some("Alice Martin".into()),
                family_name: Some("Martin".into()),
                given_name: Some("Alice".into()),
            }),
            display_name: Some("Alice".into()),
            emails: vec![Email {
                value: "alice@example.org".into(),
                email_type: None,
                primary: None,
            }],
            active: false,
            groups: vec![],
            enterprise: Some(EnterpriseUser {
                employee_number: Some("42".into()),
                department: Some("R&D".into()),
                manager: Some(ManagerRef {
                    value: Uuid::new_v4(),
                    display: None,
                }),
            }),
            meta: meta("User"),
        };
        let posix = PosixAccount {
            uid_number: 1000,
            gid_number: 1000,
            home_directory: Some("/home/alice".into()),
        };
        build_user_entry(&base, &user, Some(&posix), &["devs"], Some("bob"))
    }

    fn full_group() -> crate::entry::LdapEntry {
        let base = Dn::parse("dc=example,dc=org").expect("base");
        let group = Group {
            id: Uuid::new_v4(),
            external_id: None,
            display_name: "devs".into(),
            members: vec![],
            meta: meta("Group"),
        };
        build_group_entry(&base, &group, Some(2000), ["alice"].into_iter())
    }

    /// L'invariant du module : ce que les constructeurs servent est
    /// exactement ce que le catalogue déclare pour la branche. Un attribut
    /// servi mais non déclaré serait invisible des filtres (la branche
    /// est écartée) ; un attribut déclaré mais jamais servi ferait lire
    /// des entrées pour rien.
    #[test]
    fn les_entrees_construites_sont_exactement_le_catalogue() {
        assert_eq!(names(&full_user()), declared(Kind::User), "utilisateurs");
        assert_eq!(names(&full_group()), declared(Kind::Group), "groupes");
    }

    #[test]
    fn les_branches_servent_les_classes_du_catalogue() {
        for (kind, entry) in [(Kind::User, full_user()), (Kind::Group, full_group())] {
            assert_eq!(
                entry.strings_of("objectClass"),
                object_classes(kind),
                "{kind:?}"
            );
        }
    }

    /// Le nom du catalogue est bien un nom de sa définition publiée, et
    /// chaque classe de branche a sa définition.
    #[test]
    fn le_catalogue_et_ses_definitions_concordent() {
        for t in ATTRIBUTE_TYPES {
            assert!(
                t.definition.contains(&format!("'{}'", t.name)),
                "{} : absent de sa définition",
                t.name
            );
        }
        for kind in [Kind::User, Kind::Group] {
            for class in object_classes(kind) {
                assert!(
                    OBJECT_CLASSES
                        .iter()
                        .any(|d| d.contains(&format!("NAME '{class}'"))),
                    "{class} : pas d'objectClass publiée"
                );
            }
        }
    }

    #[test]
    fn holds_et_has_class_ignorent_la_casse() {
        assert!(holds(Kind::User, "GIVENNAME"));
        assert!(!holds(Kind::Group, "givenName"));
        assert!(!holds(Kind::User, "member"));
        assert!(holds(Kind::Group, "Member"));
        assert!(!holds(Kind::User, "name"), "supertype, jamais servi");
        assert!(has_class(Kind::User, "inetorgperson"));
        assert!(has_class(Kind::User, "PERSON"), "superclasse servie");
        assert!(has_class(Kind::Group, "top"), "superclasse servie");
        assert!(!has_class(Kind::Group, "person"));
        assert!(!has_class(Kind::Group, "posixaccount"));
    }
}
