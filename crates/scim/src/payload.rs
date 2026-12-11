//! Corps d'entrée de la vue (POST/PUT/PATCH) : normalisation des clés JSON
//! puis désérialisation vers les entrées du Core.
//!
//! RFC 7643 §2.1 : les noms d'attributs sont insensibles à la casse. Les
//! clients envoient `userName` (camelCase, Entra) ou `USERNAME` : on
//! normalise donc récursivement les clés d'ATTRIBUTS en minuscules avant
//! désérialisation. Les URN de schéma (`urn:...`, contenant `:`), elles,
//! sont des identifiants et NON des noms d'attributs : leur casse est
//! préservée telle quelle et la correspondance de l'extension
//! enterprise se fait en comparant la clé à l'URN canonique
//! (`ldap_scim_core::model::ENTERPRISE_USER_SCHEMA`) sans la casse —
//! robustesse contre les clients qui déforment l'URN. Les valeurs de
//! chaînes restent intactes.
//!
//! Attributs echoés par les IdP mais gérés par le serveur (`schemas`, `id`,
//! `meta`, `groups` en lecture seule) : absorbés puis ignorés. Tout autre
//! attribut inconnu est refusé (`deny_unknown_fields` → 400 invalidValue),
//! comme le Core le fait pour les PATCH.

use ldap_scim_core::{Email, EnterpriseUser, GroupInput, ManagerRef, MemberRef, Name, UserInput};
use serde::de::IgnoredAny;
use serde_json::Value as Json;
use uuid::Uuid;

use crate::error::ScimError;

/// Normalise récursivement les clés d'attributs en minuscules (RFC 7643
/// §2.1). Les clés contenant `:` (URN de schéma, RFC 7643 §6) ne sont PAS
/// des noms d'attributs : leur casse est préservée — la correspondance
/// de l'extension se fait sans la casse dans [`UserPayload::from_normalized`].
/// Les valeurs (chaînes comprises) et les tableaux restent intacts.
pub(crate) fn normalize_keys(value: &mut Json) {
    match value {
        Json::Object(map) => {
            let normalized: serde_json::Map<String, Json> = map
                .iter()
                .map(|(key, v)| {
                    let mut v = v.clone();
                    normalize_keys(&mut v);
                    if key.contains(':') {
                        (key.clone(), v)
                    } else {
                        (key.to_ascii_lowercase(), v)
                    }
                })
                .collect();
            *map = normalized;
        }
        Json::Array(items) => {
            for item in items {
                normalize_keys(item);
            }
        }
        _ => {}
    }
}

/// Parse le corps brut en JSON, puis normalise les clés.
pub(crate) fn parse_json(bytes: &[u8]) -> Result<Json, ScimError> {
    serde_json::from_slice::<Json>(bytes)
        .map_err(|e| ScimError::invalid_value(format!("request body is not valid JSON: {e}")))
}

// ---------------------------------------------------------------- User

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
// Les champs absorbés (schemas/id/meta/groups, display) ne sont jamais lus :
// c'est leur rôle — ignorer ce que le serveur gère lui-même.
#[allow(dead_code)]
pub(crate) struct UserPayload {
    /// Absorbés : gérés par le serveur ou lecture seule.
    schemas: Option<IgnoredAny>,
    id: Option<IgnoredAny>,
    meta: Option<IgnoredAny>,
    /// `User.groups` est en lecture seule (invariant SPEC.md) : les IdPs
    /// l'échoient en PUT, on l'ignore.
    groups: Option<IgnoredAny>,
    #[serde(rename = "username", default)]
    user_name: Option<String>,
    #[serde(rename = "externalid", default)]
    external_id: Option<String>,
    #[serde(default)]
    name: Option<NamePayload>,
    #[serde(rename = "displayname", default)]
    display_name: Option<String>,
    #[serde(default)]
    emails: Option<Vec<EmailPayload>>,
    #[serde(default)]
    active: Option<bool>,
    #[serde(default)]
    password: Option<String>,
    /// Rempli par [`UserPayload::from_normalized`] après extraction de la
    /// clé URN (comparaison insensible à la casse avec l'URN canonique) :
    /// un `rename` serde ne peut pas être insensible à la casse.
    #[serde(skip)]
    enterprise: Option<EnterprisePayload>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NamePayload {
    #[serde(default)]
    formatted: Option<String>,
    #[serde(rename = "familyname", default)]
    family_name: Option<String>,
    #[serde(rename = "givenname", default)]
    given_name: Option<String>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EmailPayload {
    #[serde(default)]
    value: Option<String>,
    #[serde(rename = "type", default)]
    email_type: Option<String>,
    #[serde(default)]
    primary: Option<bool>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EnterprisePayload {
    #[serde(rename = "employeenumber", default)]
    employee_number: Option<String>,
    #[serde(default)]
    department: Option<String>,
    #[serde(default)]
    manager: Option<ManagerPayload>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
pub(crate) struct ManagerPayload {
    /// `display` est recalculé par le Core à la lecture.
    #[serde(default)]
    display: Option<IgnoredAny>,
    #[serde(default)]
    value: Option<String>,
}

impl UserPayload {
    /// Désérialise depuis un corps déjà normalisé, puis convertit vers
    /// `UserInput`. `userName` manquant → 400 invalidValue.
    ///
    /// La clé URN de l'extension enterprise (casse préservée par
    /// `normalize_keys`) est EXTRAITE ici, en la comparant sans la casse à
    /// l'URN canonique du Core : les clients envoient l'URN avec des casses
    /// variées. Toute AUTRE clé URN est un champ inconnu → 400 invalidValue
    /// (deny_unknown_fields la refuserait de toute façon).
    pub(crate) fn from_normalized(body: &Json) -> Result<Self, ScimError> {
        let mut body = body.clone();
        let mut enterprise = None;
        if let Json::Object(map) = &mut body {
            let urn_keys: Vec<String> = map.keys().filter(|k| k.contains(':')).cloned().collect();
            for key in urn_keys {
                if key.eq_ignore_ascii_case(ldap_scim_core::model::ENTERPRISE_USER_SCHEMA) {
                    let value = map
                        .remove(&key)
                        .expect("la clé vient d'être lue dans ce objet");
                    enterprise = Some(serde_json::from_value(value).map_err(|e| {
                        ScimError::invalid_value(format!(
                            "invalid enterprise extension payload: {e}"
                        ))
                    })?);
                } else {
                    return Err(ScimError::invalid_value(format!("unknown field: {key}")));
                }
            }
        }
        let mut payload: UserPayload = serde_json::from_value(body)
            .map_err(|e| ScimError::invalid_value(format!("invalid User payload: {e}")))?;
        payload.enterprise = enterprise;
        Ok(payload)
    }

    pub(crate) fn into_input(self) -> Result<UserInput, ScimError> {
        let user_name = self
            .user_name
            .filter(|n| !n.is_empty())
            .ok_or_else(|| ScimError::invalid_value("userName is required."))?;
        let name = self.name.map(|n| Name {
            formatted: n.formatted,
            family_name: n.family_name,
            given_name: n.given_name,
        });
        let emails = self
            .emails
            .unwrap_or_default()
            .into_iter()
            .map(|e| {
                Ok(Email {
                    value: e
                        .value
                        .ok_or_else(|| ScimError::invalid_value("emails.value is required."))?,
                    email_type: e.email_type,
                    primary: e.primary,
                })
            })
            .collect::<Result<Vec<_>, ScimError>>()?;
        let enterprise = match self.enterprise {
            None => None,
            Some(e) => {
                let manager = e
                    .manager
                    .map(|m| {
                        let value = Uuid::parse_str(
                            m.value
                                .ok_or_else(|| {
                                    ScimError::invalid_value("manager.value is required.")
                                })?
                                .as_str(),
                        )
                        .map_err(|_| {
                            ScimError::invalid_value("manager.value must be a valid UUID.")
                        })?;
                        Ok::<ManagerRef, ScimError>(ManagerRef {
                            value,
                            display: None,
                        })
                    })
                    .transpose()?;
                Some(EnterpriseUser {
                    employee_number: e.employee_number,
                    department: e.department,
                    manager,
                })
            }
        };
        Ok(UserInput {
            external_id: self.external_id,
            user_name,
            name,
            display_name: self.display_name,
            emails,
            active: self.active,
            // Jamais renvoyé : le modèle de sortie ne l'expose pas.
            password: self.password,
            enterprise,
            // L'import ne passe jamais par SCIM : hash et POSIX restent
            // attribués par le Core.
            imported_hash: None,
            posix: None,
        })
    }
}

// --------------------------------------------------------------- Group

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
pub(crate) struct GroupPayload {
    schemas: Option<IgnoredAny>,
    id: Option<IgnoredAny>,
    meta: Option<IgnoredAny>,
    #[serde(rename = "displayname", default)]
    display_name: Option<String>,
    #[serde(rename = "externalid", default)]
    external_id: Option<String>,
    #[serde(default)]
    members: Option<Vec<MemberPayload>>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
pub(crate) struct MemberPayload {
    /// `display`/`$ref` sont ignorés à l'écriture et recalculés par le Core.
    #[serde(default)]
    display: Option<IgnoredAny>,
    #[serde(default)]
    ref_: Option<IgnoredAny>,
    #[serde(default)]
    value: Option<String>,
}

impl GroupPayload {
    pub(crate) fn from_normalized(body: &Json) -> Result<Self, ScimError> {
        serde_json::from_value(body.clone())
            .map_err(|e| ScimError::invalid_value(format!("invalid Group payload: {e}")))
    }

    /// `displayName` manquant → 400 invalidValue (RDN LDAP, requis).
    pub(crate) fn into_input(self) -> Result<GroupInput, ScimError> {
        let display_name = self
            .display_name
            .filter(|n| !n.is_empty())
            .ok_or_else(|| ScimError::invalid_value("displayName is required."))?;
        let members = self
            .members
            .unwrap_or_default()
            .into_iter()
            .map(|m| {
                let value = Uuid::parse_str(
                    m.value
                        .ok_or_else(|| ScimError::invalid_value("members.value is required."))?
                        .as_str(),
                )
                .map_err(|_| ScimError::invalid_value("members.value must be a valid UUID."))?;
                Ok(MemberRef {
                    value,
                    display: None,
                    ref_: None,
                })
            })
            .collect::<Result<Vec<_>, ScimError>>()?;
        Ok(GroupInput {
            external_id: self.external_id,
            display_name,
            members,
            gid_number: None,
        })
    }
}

// ---------------------------------------------------------------- PATCH
//
// RFC 7644 §3.5.2 : { "schemas": [PatchOp], "Operations": [...] }. Les
// noms d'opérations (`add`/`remove`/`replace`) sont insensibles à la
// casse (Entra envoie "Add"/"Replace") ; "Operations" arrive en
// minuscules après la normalisation des clés.

/// Conserve la distinction clé absente / `"value": null` (serde mappe
/// `null` sur `None` par défaut pour `Option<T>`).
fn deserialize_some<'de, T, D>(deserializer: D) -> Result<Option<T>, D::Error>
where
    T: serde::Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    serde::Deserialize::deserialize(deserializer).map(Some)
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
// `schemas` est absorbé et volontairement non lu.
#[allow(dead_code)]
pub(crate) struct PatchRequest {
    schemas: Option<IgnoredAny>,
    #[serde(rename = "operations", default)]
    pub(crate) operations: Vec<PatchOperation>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PatchOperation {
    #[serde(default)]
    op: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default, deserialize_with = "deserialize_some")]
    value: Option<Json>,
}

impl PatchRequest {
    /// Désérialise depuis un corps déjà normalisé.
    pub(crate) fn from_normalized(body: &Json) -> Result<Self, ScimError> {
        serde_json::from_value(body.clone())
            .map_err(|e| ScimError::invalid_value(format!("invalid PatchOp payload: {e}")))
    }

    /// Traduit les opérations brutes en [`PatchOp`] typées du Core :
    /// - `op` requis, dans {add, remove, replace} sans la casse ;
    /// - `path` parsé par `parse_path` → 400 `invalidPath` si mal formé ;
    /// - `value` requis pour add/replace ;
    /// - `remove` d'un attribut nu avec une liste en `value` : voir
    ///   [`removes_by_value`] ;
    /// - `Operations` non vide.
    pub(crate) fn into_patch_ops(self) -> Result<Vec<ldap_scim_core::PatchOp>, ScimError> {
        if self.operations.is_empty() {
            return Err(ScimError::invalid_value(
                "Operations is required and must not be empty.",
            ));
        }
        let ops: Vec<Vec<ldap_scim_core::PatchOp>> = self
            .operations
            .into_iter()
            .map(|operation| {
                let kind = operation
                    .op
                    .as_deref()
                    .map(str::trim)
                    .map(str::to_ascii_lowercase);
                let path = match operation.path {
                    // Le parser des filtres sert aussi aux `path` (SPEC M2).
                    Some(p) => Some(
                        ldap_scim_core::filter::parse_path(&p)
                            .map_err(|e| ScimError::invalid_path(format!("invalid path: {e}")))?,
                    ),
                    None => None,
                };
                match kind.as_deref() {
                    Some("remove") => match (path, operation.value) {
                        (Some(path), Some(Json::Array(items)))
                            if path.value_filter.is_none() && path.sub_attr.is_none() =>
                        {
                            removes_by_value(path, items)
                        }
                        (path, _) => Ok(vec![ldap_scim_core::PatchOp::Remove { path }]),
                    },
                    Some("add") => Ok(vec![ldap_scim_core::PatchOp::Add {
                        path,
                        value: operation.value.ok_or_else(|| {
                            ScimError::invalid_value("value is required for add.")
                        })?,
                    }]),
                    Some("replace") => Ok(vec![ldap_scim_core::PatchOp::Replace {
                        path,
                        value: operation.value.ok_or_else(|| {
                            ScimError::invalid_value("value is required for replace.")
                        })?,
                    }]),
                    _ => Err(ScimError::invalid_value(format!(
                        "op must be one of add, remove, replace (case-insensitive), got {:?}.",
                        operation.op
                    ))),
                }
            })
            .collect::<Result<_, _>>()?;
        Ok(ops.into_iter().flatten().collect())
    }
}

/// `remove` d'un attribut multivalué nu, avec en `value` la liste des
/// valeurs à retirer : `{"op":"Remove","path":"members","value":[{"value":id}]}`.
/// C'est la forme qu'Entra ID envoie pour retirer un membre tant que le
/// drapeau `aadOptscim062020` n'est pas posé. RFC 7644 §3.5.2.2 ne prévoit
/// pas de `value` pour `remove` : lu à la lettre, le chemin nu viderait
/// l'attribut, et un départ du groupe côté IdP en retirerait tous les
/// membres. On retire donc chaque valeur listée, exactement comme
/// `members[value eq "id"]` (absente : rien à retirer). Une liste vide ou
/// un élément sans `value` textuel est refusé, jamais ramené à « tout
/// retirer ».
fn removes_by_value(
    path: ldap_scim_core::AttrPath,
    items: Vec<Json>,
) -> Result<Vec<ldap_scim_core::PatchOp>, ScimError> {
    use ldap_scim_core::{AttrPath, PatchOp, ScimFilter, ScimValue};
    if items.is_empty() {
        return Err(ScimError::invalid_value(
            "value of remove must list the values to remove.",
        ));
    }
    items
        .iter()
        .map(|item| {
            let value = item.get("value").and_then(Json::as_str).ok_or_else(|| {
                ScimError::invalid_value(
                    "each value of remove must be an object with a string \"value\".",
                )
            })?;
            let same_value = ScimFilter::Eq(
                AttrPath {
                    attr: "value".into(),
                    sub_attr: None,
                    value_filter: None,
                },
                ScimValue::Str(value.to_string()),
            );
            Ok(PatchOp::Remove {
                path: Some(AttrPath {
                    attr: path.attr.clone(),
                    sub_attr: None,
                    value_filter: Some(Box::new(same_value)),
                }),
            })
        })
        .collect()
}
