//! `import-ldif` : de l'annuaire LDAP existant (OpenLDAP, OpenDJ, IBM SDS)
//! vers le Core.
//!
//! Deux temps. [`plan`] traduit les enregistrements LDIF en entrées du
//! modèle, sans accès à la base : c'est ce que montre `--dry-run`.
//! [`apply`] écrit : les utilisateurs, puis leurs managers (qui peuvent
//! se référencer en cycle), puis les groupes et leurs membres. Chaque
//! entrée est indépendante : une erreur est notée au rapport et l'import
//! continue. Relancer le même fichier est sans danger (un compte ou un
//! groupe déjà présent est laissé tel quel).
//!
//! Traduction (SPEC.md, mapping SCIM ↔ LDAP, à l'envers) :
//! - utilisateur = `inetOrgPerson`, `person`, `organizationalPerson` ou
//!   `posixAccount` ; `uid` donne `userName` ;
//! - groupe = `groupOfNames`, `groupOfUniqueNames` ou `posixGroup` ; `cn`
//!   donne `displayName`, `member`/`uniqueMember` (DN) et `memberUid`
//!   les membres ;
//! - `uidNumber`, `gidNumber` et `homeDirectory` sont repris tels quels
//!   (les fichiers appartiennent à ces numéros) ; absents, le Core les
//!   attribue ;
//! - `userPassword` : un hash d'un schéma connu est gardé et re-haché au
//!   premier bind réussi ; `{CLEARTEXT}` et une valeur sans schéma sont
//!   hachés en argon2id ; un schéma inconnu laisse le compte sans mot de
//!   passe, avec un avertissement ;
//! - `pwdAccountLockedTime` donne `active: false` ;
//! - le reste (`entryUUID`, `loginShell`…) est ignoré, avec le compte des
//!   attributs ignorés au rapport. Les identifiants `id` sont nouveaux.

use crate::ldif::Record;
use ldap_scim_core::kdf::Kdf;
use ldap_scim_core::model::{
    Email, EnterpriseUser, GroupInput, ManagerRef, MemberRef, Name, PosixInput, UserInput,
};
use ldap_scim_core::{Directory, DirectoryError, PageReq};
use ldap_scim_ldap::dn::Dn;
use std::collections::{BTreeMap, HashMap};
use uuid::Uuid;

const USER_CLASSES: [&str; 4] = [
    "inetorgperson",
    "person",
    "organizationalperson",
    "posixaccount",
];
const GROUP_CLASSES: [&str; 3] = ["groupofnames", "groupofuniquenames", "posixgroup"];

/// Attributs lus, ou sans objet pour le Core : pas de compte « ignoré ».
const KNOWN: [&str; 21] = [
    "objectclass",
    "uid",
    "cn",
    "sn",
    "givenname",
    "displayname",
    "mail",
    "employeenumber",
    "departmentnumber",
    "manager",
    "uidnumber",
    "gidnumber",
    "homedirectory",
    "userpassword",
    "pwdaccountlockedtime",
    "member",
    "uniquemember",
    "memberuid",
    // Dérivés ou propres au serveur d'origine.
    "memberof",
    "entryuuid",
    "entrycsn",
];
const OPERATIONAL: [&str; 6] = [
    "creatorsname",
    "createtimestamp",
    "modifiersname",
    "modifytimestamp",
    "structuralobjectclass",
    "hassubordinates",
];

pub struct UserEntry {
    pub line: usize,
    pub dn: String,
    pub input: UserInput,
    /// DN du manager, résolu une fois tous les comptes connus.
    pub manager_dn: Option<String>,
}

pub struct GroupEntry {
    pub line: usize,
    pub dn: String,
    pub input: GroupInput,
    pub member_dns: Vec<String>,
    pub member_uids: Vec<String>,
}

/// Ce que le fichier demande, avant toute écriture.
#[derive(Default)]
pub struct Plan {
    pub users: Vec<UserEntry>,
    pub groups: Vec<GroupEntry>,
    /// Entrées qui ne sont ni un utilisateur ni un groupe (`ou=…`, `dc=…`).
    pub skipped: usize,
    /// Entrées inutilisables : (ligne, DN, raison).
    pub errors: Vec<(usize, String, String)>,
    pub warnings: Vec<String>,
    /// Attributs sans équivalent : nom → nombre d'entrées.
    pub ignored: BTreeMap<String, usize>,
}

fn has_class(record: &Record, classes: &[&str]) -> bool {
    record
        .values("objectClass")
        .any(|v| classes.contains(&String::from_utf8_lossy(v).to_ascii_lowercase().as_str()))
}

/// Première valeur non vide d'un attribut.
fn text(record: &Record, name: &str) -> Option<String> {
    record
        .strings(name)
        .into_iter()
        .map(|v| v.trim().to_string())
        .find(|v| !v.is_empty())
}

/// Valeur de l'attribut du premier RDN d'un DN (`uid=alice,…` → `alice`).
fn rdn_value(dn: &str, attr: &str) -> Option<String> {
    let dn = Dn::parse(dn)?;
    let rdn = dn.rdns().first()?;
    rdn.attr
        .eq_ignore_ascii_case(attr)
        .then(|| rdn.value.clone())
}

fn number(record: &Record, name: &str) -> Result<Option<i32>, String> {
    match text(record, name) {
        None => Ok(None),
        Some(raw) => raw
            .parse::<i32>()
            .ok()
            .filter(|n| *n >= 0)
            .map(Some)
            .ok_or_else(|| format!("{name} n'est pas un entier valide")),
    }
}

/// Traduit `userPassword` : (clair, hash à garder, avertissement).
fn password_of(record: &Record) -> (Option<String>, Option<String>, Option<String>) {
    let Some(raw) = record.first("userPassword") else {
        return (None, None, None);
    };
    let raw = raw.trim().to_string();
    if raw.is_empty() {
        return (None, None, None);
    }
    if let Some(rest) = raw.strip_prefix('{')
        && let Some((scheme, body)) = rest.split_once('}')
    {
        if scheme.eq_ignore_ascii_case("cleartext") {
            return (Some(body.to_string()), None, None);
        }
        if Kdf::accepts_stored(&raw) {
            return (None, Some(raw), None);
        }
        // Le secret ne figure jamais dans le message.
        return (
            None,
            None,
            Some(format!(
                "mot de passe non importé : schéma {{{}}} non pris en charge",
                scheme.to_ascii_uppercase()
            )),
        );
    }
    if raw.starts_with('$') {
        return if Kdf::accepts_stored(&raw) {
            (None, Some(raw), None)
        } else {
            (
                None,
                None,
                Some("mot de passe non importé : hash crypt non pris en charge".into()),
            )
        };
    }
    // Sans schéma : valeur en clair, comme chez OpenLDAP.
    (Some(raw), None, None)
}

fn user_of(record: &Record) -> Result<(UserEntry, Option<String>), String> {
    let user_name = text(record, "uid")
        .or_else(|| rdn_value(&record.dn, "uid"))
        .ok_or("pas de uid")?;
    let name = {
        let formatted = text(record, "cn");
        let family_name = text(record, "sn");
        let given_name = text(record, "givenName");
        (formatted.is_some() || family_name.is_some() || given_name.is_some()).then_some(Name {
            formatted,
            family_name,
            given_name,
        })
    };
    let emails = record
        .strings("mail")
        .into_iter()
        .map(|m| m.trim().to_string())
        .filter(|m| !m.is_empty())
        .enumerate()
        .map(|(i, value)| Email {
            value,
            email_type: None,
            primary: (i == 0).then_some(true),
        })
        .collect();
    let manager_dn = text(record, "manager");
    let employee_number = text(record, "employeeNumber");
    let department = text(record, "departmentNumber");
    let enterprise = (employee_number.is_some() || department.is_some() || manager_dn.is_some())
        .then_some(EnterpriseUser {
            employee_number,
            department,
            manager: None,
        });
    let posix = number(record, "uidNumber")?.map(|uid_number| PosixInput {
        uid_number,
        gid_number: number(record, "gidNumber").ok().flatten(),
        home_directory: text(record, "homeDirectory"),
    });
    if posix.is_none() {
        number(record, "gidNumber")?;
    }
    let (password, imported_hash, warning) = password_of(record);
    let input = UserInput {
        user_name,
        name,
        display_name: text(record, "displayName"),
        emails,
        active: Some(record.first("pwdAccountLockedTime").is_none()),
        password,
        imported_hash,
        posix,
        enterprise,
        ..Default::default()
    };
    Ok((
        UserEntry {
            line: record.line,
            dn: record.dn.clone(),
            input,
            manager_dn,
        },
        warning,
    ))
}

fn group_of(record: &Record) -> Result<GroupEntry, String> {
    let display_name = text(record, "cn")
        .or_else(|| rdn_value(&record.dn, "cn"))
        .ok_or("pas de cn")?;
    let mut member_dns = record.strings("member");
    member_dns.extend(record.strings("uniqueMember"));
    Ok(GroupEntry {
        line: record.line,
        dn: record.dn.clone(),
        input: GroupInput {
            display_name,
            gid_number: number(record, "gidNumber")?,
            ..Default::default()
        },
        member_dns,
        member_uids: record
            .strings("memberUid")
            .into_iter()
            .map(|u| u.trim().to_string())
            .filter(|u| !u.is_empty())
            .collect(),
    })
}

/// Traduit les enregistrements, sans rien écrire.
pub fn plan(records: &[Record]) -> Plan {
    let mut plan = Plan::default();
    for record in records {
        let is_user = has_class(record, &USER_CLASSES);
        let is_group = has_class(record, &GROUP_CLASSES);
        let result = match (is_user, is_group) {
            (true, false) => user_of(record).map(|(entry, warning)| {
                plan.warnings.extend(
                    warning
                        .into_iter()
                        .map(|w| format!("ligne {}, {} : {w}", record.line, record.dn)),
                );
                plan.users.push(entry);
            }),
            (false, true) => group_of(record).map(|entry| plan.groups.push(entry)),
            (true, true) => Err("à la fois utilisateur et groupe".to_string()),
            (false, false) => {
                plan.skipped += 1;
                continue;
            }
        };
        match result {
            Ok(()) => count_ignored(record, &mut plan.ignored),
            Err(why) => plan.errors.push((record.line, record.dn.clone(), why)),
        }
    }
    plan
}

/// Compte les attributs sans équivalent, une fois par entrée.
fn count_ignored(record: &Record, ignored: &mut BTreeMap<String, usize>) {
    let mut seen: Vec<String> = Vec::new();
    for (name, _) in &record.attrs {
        let lower = name.to_ascii_lowercase();
        if !KNOWN.contains(&lower.as_str())
            && !OPERATIONAL.contains(&lower.as_str())
            && !seen.contains(&lower)
        {
            seen.push(lower);
            *ignored.entry(name.clone()).or_default() += 1;
        }
    }
}

/// Bilan d'une écriture.
#[derive(Default)]
pub struct Report {
    pub users_created: usize,
    pub users_existing: usize,
    pub groups_created: usize,
    pub groups_existing: usize,
    pub managers_set: usize,
    pub members_added: usize,
    pub errors: Vec<(usize, String, String)>,
    pub warnings: Vec<String>,
    /// Noms des comptes et groupes déjà présents, laissés tels quels (le
    /// jeu de démonstration des migrations en fait partie).
    pub existing: Vec<String>,
}

fn is_duplicate(err: &DirectoryError, constraint: &str) -> bool {
    matches!(err, DirectoryError::Uniqueness(c) if c.contains(constraint))
}

/// Un groupe de ce nom (insensible à la casse) existe-t-il ?
async fn group_exists(directory: &dyn Directory, display_name: &str) -> bool {
    let quoted = display_name.replace('\\', "\\\\").replace('"', "\\\"");
    let Ok(filter) = ldap_scim_core::filter::parse_filter(&format!("displayName eq \"{quoted}\""))
    else {
        return false;
    };
    directory
        .list_groups_filtered(&filter, PageReq::new(1, 1))
        .await
        .is_ok_and(|page| page.total_results > 0)
}

fn explain(err: &DirectoryError) -> String {
    match err {
        DirectoryError::Uniqueness(c) if c.contains("uid_number") => {
            "uidNumber déjà pris par un autre compte".into()
        }
        DirectoryError::Uniqueness(c) if c.contains("gid_number") => "gidNumber déjà pris".into(),
        other => other.to_string(),
    }
}

/// Écrit le plan dans l'annuaire. `directory` est un `PgDirectory` : les
/// instances qui servent déjà reçoivent chaque écriture par NOTIFY.
pub async fn apply(directory: &dyn Directory, plan: &Plan) -> Report {
    let mut report = Report::default();
    // userName (minuscules) → id, pour les comptes créés ou déjà là.
    let mut ids: HashMap<String, Uuid> = HashMap::new();
    // DN normalisé → userName, pour résoudre manager et membres.
    let mut names: HashMap<String, String> = HashMap::new();
    let mut created: Vec<(&UserEntry, Uuid)> = Vec::new();

    for entry in &plan.users {
        let key = entry.input.user_name.to_lowercase();
        if let Some(dn) = Dn::parse(&entry.dn) {
            names.insert(dn.normalized(), key.clone());
        }
        // Le compte existe-t-il déjà ? Question posée AVANT l'écriture : si
        // son uidNumber est aussi repris, PostgreSQL signalerait la
        // collision d'uidNumber plutôt que celle du nom.
        if let Ok(Some(user)) = directory
            .get_user_by_user_name(&entry.input.user_name)
            .await
        {
            report.users_existing += 1;
            report.existing.push(entry.input.user_name.clone());
            ids.insert(key, user.id);
            continue;
        }
        match directory.create_user(entry.input.clone()).await {
            Ok(user) => {
                report.users_created += 1;
                ids.insert(key, user.id);
                created.push((entry, user.id));
            }
            Err(err) if is_duplicate(&err, "user_name") => {
                report.users_existing += 1;
                report.existing.push(entry.input.user_name.clone());
                if let Ok(Some(user)) = directory
                    .get_user_by_user_name(&entry.input.user_name)
                    .await
                {
                    ids.insert(key, user.id);
                }
            }
            Err(err) => report
                .errors
                .push((entry.line, entry.dn.clone(), explain(&err))),
        }
    }

    let resolve = |dn: &str, names: &HashMap<String, String>| -> Option<String> {
        let parsed = Dn::parse(dn)?;
        names
            .get(&parsed.normalized())
            .cloned()
            .or_else(|| rdn_value(dn, "uid").map(|u| u.to_lowercase()))
    };

    // Managers : après tous les comptes, les cycles sont donc possibles.
    for (entry, id) in created {
        let Some(manager_dn) = &entry.manager_dn else {
            continue;
        };
        let manager = resolve(manager_dn, &names).and_then(|name| ids.get(&name).copied());
        let Some(manager) = manager else {
            report.warnings.push(format!(
                "ligne {}, {} : manager {manager_dn} introuvable, ignoré",
                entry.line, entry.dn
            ));
            continue;
        };
        let mut input = entry.input.clone();
        // PUT : ni le mot de passe ni les identifiants POSIX ne bougent.
        input.password = None;
        input.imported_hash = None;
        input.posix = None;
        if let Some(enterprise) = input.enterprise.as_mut() {
            enterprise.manager = Some(ManagerRef {
                value: manager,
                display: None,
            });
        }
        match directory.replace_user(id, input).await {
            Ok(_) => report.managers_set += 1,
            Err(err) => report.errors.push((
                entry.line,
                entry.dn.clone(),
                format!("manager non posé : {}", explain(&err)),
            )),
        }
    }

    for entry in &plan.groups {
        let mut members: Vec<Uuid> = Vec::new();
        let mut unresolved: Vec<&str> = Vec::new();
        // (forme d'origine, nom de compte déduit s'il y en a un).
        let candidates = entry
            .member_dns
            .iter()
            .map(|dn| (dn.as_str(), resolve(dn, &names)))
            .chain(
                entry
                    .member_uids
                    .iter()
                    .map(|uid| (uid.as_str(), Some(uid.to_lowercase()))),
            );
        for (label, name) in candidates {
            let id = match name {
                None => None,
                Some(name) => match ids.get(&name) {
                    Some(id) => Some(*id),
                    // Compte créé avant ce fichier.
                    None => directory
                        .get_user_by_user_name(&name)
                        .await
                        .ok()
                        .flatten()
                        .map(|u| u.id),
                },
            };
            match id {
                Some(id) if !members.contains(&id) => members.push(id),
                Some(_) => {}
                None => unresolved.push(label),
            }
        }
        if !unresolved.is_empty() {
            report.warnings.push(format!(
                "ligne {}, {} : membre(s) introuvable(s) ou hors utilisateurs, ignoré(s) : {}",
                entry.line,
                entry.dn,
                unresolved.join(" ; ")
            ));
        }
        let mut input = entry.input.clone();
        input.members = members
            .iter()
            .map(|&value| MemberRef {
                value,
                display: None,
                ref_: None,
            })
            .collect();
        let count = input.members.len();
        if group_exists(directory, &input.display_name).await {
            report.groups_existing += 1;
            report.existing.push(input.display_name.clone());
            continue;
        }
        match directory.create_group(input).await {
            Ok(_) => {
                report.groups_created += 1;
                report.members_added += count;
            }
            Err(err) if is_duplicate(&err, "display_name") => {
                report.groups_existing += 1;
                report.existing.push(entry.input.display_name.clone());
            }
            Err(err) => report
                .errors
                .push((entry.line, entry.dn.clone(), explain(&err))),
        }
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ldif;

    fn plan_of(text: &str) -> Plan {
        plan(&ldif::parse(text.as_bytes()).unwrap())
    }

    const FILE: &str = "\
dn: dc=example,dc=org
objectClass: dcObject

dn: uid=alice,ou=people,dc=example,dc=org
objectClass: inetOrgPerson
objectClass: posixAccount
uid: alice
cn: Alice Martin
sn: Martin
givenName: Alice
mail: alice@example.org
mail: a.martin@example.org
employeeNumber: E-1
departmentNumber: R&D
manager: uid=bob,ou=people,dc=example,dc=org
uidNumber: 2001
gidNumber: 2001
homeDirectory: /home/alice
userPassword: {SSHA}1mcrTIeiooqjJJnSYqjw68wxNeOFnhYw
loginShell: /bin/bash
entryUUID: 11111111-1111-1111-1111-111111111111

dn: uid=bob,ou=people,dc=example,dc=org
objectClass: inetOrgPerson
cn: Bob
sn: Bob
userPassword: {CLEARTEXT}secret-bob
pwdAccountLockedTime: 000001010000Z
loginShell: /bin/sh

dn: uid=carl,ou=people,dc=example,dc=org
objectClass: inetOrgPerson
cn: Carl
sn: Carl
userPassword: {MD5}Xr4ilOzQ4PCOq3aQ0qbuaQ==

dn: cn=eng,ou=groups,dc=example,dc=org
objectClass: posixGroup
cn: eng
gidNumber: 3001
memberUid: alice

dn: cn=staff,ou=groups,dc=example,dc=org
objectClass: groupOfNames
cn: staff
member: uid=alice,ou=people,dc=example,dc=org
member: uid=bob,ou=people,dc=example,dc=org
";

    #[test]
    fn le_plan_traduit_utilisateurs_groupes_et_mots_de_passe() {
        let plan = plan_of(FILE);
        assert_eq!(
            (plan.users.len(), plan.groups.len(), plan.skipped),
            (3, 2, 1)
        );
        assert!(plan.errors.is_empty(), "{:?}", plan.errors);

        let alice = &plan.users[0].input;
        assert_eq!(alice.user_name, "alice");
        assert_eq!(
            alice.name.as_ref().unwrap().formatted.as_deref(),
            Some("Alice Martin")
        );
        assert_eq!(alice.emails.len(), 2);
        assert_eq!(alice.emails[0].primary, Some(true));
        assert_eq!(alice.emails[1].primary, None);
        let enterprise = alice.enterprise.as_ref().unwrap();
        assert_eq!(enterprise.department.as_deref(), Some("R&D"));
        assert_eq!(
            alice.posix,
            Some(PosixInput {
                uid_number: 2001,
                gid_number: Some(2001),
                home_directory: Some("/home/alice".into())
            })
        );
        assert!(
            alice
                .imported_hash
                .as_deref()
                .unwrap()
                .starts_with("{SSHA}")
        );
        assert!(alice.password.is_none());
        assert_eq!(alice.active, Some(true));
        assert_eq!(
            plan.users[0].manager_dn.as_deref(),
            Some("uid=bob,ou=people,dc=example,dc=org")
        );

        let bob = &plan.users[1].input;
        assert_eq!(bob.password.as_deref(), Some("secret-bob"));
        assert_eq!(bob.active, Some(false));
        assert!(bob.posix.is_none());

        // {MD5} : compte créé sans mot de passe, avertissement sans secret.
        let carl = &plan.users[2].input;
        assert!(carl.password.is_none() && carl.imported_hash.is_none());
        assert_eq!(plan.warnings.len(), 1);
        assert!(plan.warnings[0].contains("{MD5}") && !plan.warnings[0].contains("Xr4"));

        assert_eq!(plan.groups[0].input.gid_number, Some(3001));
        assert_eq!(plan.groups[0].member_uids, ["alice"]);
        assert_eq!(plan.groups[1].member_dns.len(), 2);

        // Un attribut ignoré est compté une fois par entrée.
        assert_eq!(plan.ignored.get("loginShell"), Some(&2));
        assert!(!plan.ignored.contains_key("entryUUID"));
    }

    #[test]
    fn entrees_inutilisables_signalees_sans_arreter_le_plan() {
        let plan = plan_of(
            "dn: cn=x,dc=e\nobjectClass: person\ncn: x\n\n\
             dn: uid=ok,dc=e\nobjectClass: person\nuid: ok\nuidNumber: abc\n\n\
             dn: uid=fine,dc=e\nobjectClass: person\n",
        );
        // `cn=x` n'a pas de uid ; `ok` a un uidNumber invalide ; `fine`
        // prend son uid dans le DN.
        assert_eq!(plan.users.len(), 1);
        assert_eq!(plan.errors.len(), 2);
        assert_eq!(plan.users[0].input.user_name, "fine");
    }
}
