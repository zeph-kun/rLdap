//! Modèle de données, aligné sur le schéma SCIM (RFC 7643). La vue LDAP
//! mappe ces types vers les attributs du DN ; la vue SCIM les sérialise
//! tels quels (avec `schemas` et `meta`).
//!
//! Invariants (SPEC.md) : `id` UUID serveur immuable ; `userName` unique
//! insensible à la casse ; `Group.displayName` unique ; `User.groups` en
//! lecture seule ; attribut absent / `null` / `[]` ≡ non assigné (RFC 7643 §2.5).

use crate::filter::AttrPath;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value as Json;
use uuid::Uuid;

pub const USER_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
pub const GROUP_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
pub const ENTERPRISE_USER_SCHEMA: &str =
    "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Name {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub formatted: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub family_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub given_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Email {
    pub value: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(rename = "type")]
    pub email_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub primary: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ManagerRef {
    pub value: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display: Option<String>,
}

/// Extension `EnterpriseUser` (RFC 7643 §4.3).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct EnterpriseUser {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub employee_number: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub department: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manager: Option<ManagerRef>,
}

/// Référence à un groupe depuis un utilisateur (`User.groups`, lecture seule).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct GroupRef {
    pub value: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(rename = "$ref")]
    pub ref_: Option<String>,
}

/// Référence à un membre depuis un groupe (`Group.members`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct MemberRef {
    pub value: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(rename = "$ref")]
    pub ref_: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Meta {
    pub resource_type: String,
    pub created: DateTime<Utc>,
    pub last_modified: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct User {
    pub id: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_id: Option<String>,
    pub user_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<Name>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// `[]` ≡ non assigné.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub emails: Vec<Email>,
    pub active: bool,
    /// Lecture seule : dérivée de `Group.members`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<GroupRef>,
    /// Sérialisée sous la clé URN de l'extension (RFC 7643 §6). Le
    /// `rename` serde exige un littéral : il DOIT rester identique à
    /// [`ENTERPRISE_USER_SCHEMA`] ci-dessus (source de vérité).
    #[serde(rename = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enterprise: Option<EnterpriseUser>,
    pub meta: Meta,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Group {
    pub id: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_id: Option<String>,
    pub display_name: String,
    /// L'appartenance se modifie ici (et uniquement ici).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub members: Vec<MemberRef>,
    pub meta: Meta,
}

// ---------------------------------------------------------------------------
// M4 : vue LDAP. Les attributs POSIX sont attribués par le Core à la
// création et persistés (invariant : stables dans le temps).
// ---------------------------------------------------------------------------

/// Attributs `posixAccount` (RFC 2307) d'un utilisateur, attribués par le
/// Core et persistés : `uidNumber`, `gidNumber`, `homeDirectory`.
/// `home_directory` est optionnel : une ligne avec uid/gid mais sans
/// homeDirectory (écriture SQL externe) ne doit jamais empêcher le
/// chargement — l'attribut LDAP est alors simplement omis.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PosixAccount {
    pub uid_number: i64,
    pub gid_number: i64,
    pub home_directory: Option<String>,
}

// ---------------------------------------------------------------------------
// Entrées d'écriture (M2). Le mot de passe ne quitte jamais le Core en
// clair : il y arrive, y est haché (argon2id) et n'en ressort pas.
// ---------------------------------------------------------------------------

/// Corps d'un `POST /Users` ou d'un `PUT /Users/{id}`.
///
/// Sémantique `PUT` (RFC 7644 §3.5.1) : tout attribut modifiable omis est
/// effacé, SAUF `password` et `active` qui sont conservés quand ils sont
/// `None`. Sémantique `POST` : `active: None` vaut `true`.
#[derive(Debug, Clone, Default)]
pub struct UserInput {
    pub external_id: Option<String>,
    pub user_name: String,
    pub name: Option<Name>,
    pub display_name: Option<String>,
    pub emails: Vec<Email>,
    pub active: Option<bool>,
    /// Haché en argon2id par le Core ; jamais renvoyé par les vues.
    pub password: Option<String>,
    pub enterprise: Option<EnterpriseUser>,
}

/// Corps d'un `POST /Groups` ou dun `PUT /Groups/{id}` : l'appartenance se
/// modifie uniquement ici (invariant SPEC.md).
#[derive(Debug, Clone, Default)]
pub struct GroupInput {
    pub external_id: Option<String>,
    pub display_name: String,
    /// `value` = id d'utilisateur ; `display`/`$ref` sont ignorés à
    /// l'écriture et recalculés à la lecture.
    pub members: Vec<MemberRef>,
}

/// Une opération `PATCH` (RFC 7644 §3.5.2), déjà typée : la vue a validé le
/// nom d'opération (`add`/`remove`/`replace`, insensible à la casse) et le
/// `path` via le parser de filtres. Le Core applique les opérations de
/// façon atomique : toutes réussissent, ou aucune n'est appliquée.
#[derive(Debug, Clone)]
pub enum PatchOp {
    Add {
        path: Option<AttrPath>,
        value: Json,
    },
    Replace {
        path: Option<AttrPath>,
        value: Json,
    },
    Remove {
        path: Option<AttrPath>,
    },
}
