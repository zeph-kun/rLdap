//! Définitions statiques de la configuration du fournisseur de service,
//! des types de ressources et des schémas (RFC 7644 §4, RFC 7643 §6-7).
//!
//! Principe (SPEC.md) : `/ServiceProviderConfig` n'annonce QUE les
//! capacités déjà implémentées. M3 : CRUD, PATCH, filtrage et bearer
//! token ; restent hors périmètre : tri, bulk, changePassword, ETag.

use serde::Serialize;

pub(crate) const SCHEMA_SPC: &str = "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig";
pub(crate) const SCHEMA_RESOURCE_TYPE: &str = "urn:ietf:params:scim:schemas:core:2.0:ResourceType";
pub(crate) const SCHEMA_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:Schema";

// Source de vérité des URN de schéma : le modèle du Core. La vue ne fait
// que les référencer (aucune duplication, plus de divergence possible).
pub(crate) const URN_USER: &str = ldap_scim_core::model::USER_SCHEMA;
pub(crate) const URN_GROUP: &str = ldap_scim_core::model::GROUP_SCHEMA;
pub(crate) const URN_ENTERPRISE: &str = ldap_scim_core::model::ENTERPRISE_USER_SCHEMA;

/// Plafond de pagination annoncé dans ServiceProviderConfig.
pub(crate) const MAX_RESULTS: i64 = 200;
/// Défaut de `count` quand le client n'en donne pas (RFC 7644 §3.4.2.2).
pub(crate) const DEFAULT_COUNT: i64 = 100;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ServiceProviderConfig {
    schemas: [&'static str; 1],
    patch: SimpleCapability,
    bulk: BulkCapability,
    filter: FilterCapability,
    change_password: SimpleCapability,
    sort: SimpleCapability,
    etag: SimpleCapability,
    authentication_schemes: [AuthenticationScheme; 1],
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SimpleCapability {
    supported: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct BulkCapability {
    supported: bool,
    max_operations: i64,
    max_payload_size: i64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct FilterCapability {
    supported: bool,
    max_results: i64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AuthenticationScheme {
    name: &'static str,
    description: &'static str,
    spec_uri: &'static str,
    r#type: &'static str,
    primary: bool,
    /// Écart RFC assumé : RFC 7643 §5.3.1 ne définit pas `supported` pour un
    /// schéma d'authentification. On l'expose pour annoncer explicitement
    /// que le bearer token est implémenté et exigé (M3).
    supported: bool,
}

/// La configuration du point /ServiceProviderConfig, calculée une fois.
pub(crate) fn service_provider_config() -> ServiceProviderConfig {
    ServiceProviderConfig {
        schemas: [SCHEMA_SPC],
        patch: SimpleCapability { supported: true },
        bulk: BulkCapability {
            supported: false,
            max_operations: 0,
            max_payload_size: 0,
        },
        filter: FilterCapability {
            supported: true,
            max_results: MAX_RESULTS,
        },
        change_password: SimpleCapability { supported: false },
        sort: SimpleCapability { supported: false },
        etag: SimpleCapability { supported: false },
        authentication_schemes: [AuthenticationScheme {
            name: "OAuth Bearer Token",
            description: "Authentication via OAuth 2.0 bearer token \
                          (RFC 6750). Required on every endpoint.",
            spec_uri: "https://tools.ietf.org/html/rfc6750",
            r#type: "oauthbearertoken",
            primary: true,
            supported: true,
        }],
    }
}

// --- ResourceTypes (RFC 7644 §4.2, RFC 7643 §6) -------------------------

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ResourceType {
    schemas: [&'static str; 1],
    id: &'static str,
    name: &'static str,
    description: &'static str,
    endpoint: &'static str,
    schema: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    schema_extensions: Option<Vec<SchemaExtension>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SchemaExtension {
    schema: &'static str,
    required: bool,
}

pub(crate) fn resource_types() -> Vec<ResourceType> {
    vec![
        ResourceType {
            schemas: [SCHEMA_RESOURCE_TYPE],
            id: "User",
            name: "User",
            description: "User Account",
            endpoint: "/Users",
            schema: URN_USER,
            schema_extensions: Some(vec![SchemaExtension {
                schema: URN_ENTERPRISE,
                required: false,
            }]),
        },
        ResourceType {
            schemas: [SCHEMA_RESOURCE_TYPE],
            id: "Group",
            name: "Group",
            description: "Group",
            endpoint: "/Groups",
            schema: URN_GROUP,
            schema_extensions: None,
        },
    ]
}

// --- Schemas (RFC 7644 §4.3, RFC 7643 §7) -------------------------------

/// Définition d'un attribut de schéma (RFC 7643 §7).
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Attribute {
    name: &'static str,
    r#type: &'static str,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    sub_attributes: Vec<Attribute>,
    multi_valued: bool,
    required: bool,
    case_exact: bool,
    mutability: &'static str,
    returned: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    uniqueness: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    canonical_values: Option<Vec<&'static str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reference_types: Option<Vec<&'static str>>,
}

impl Attribute {
    /// Attribut simple, `readWrite`, non requis, `returned: default`.
    fn new(name: &'static str, r#type: &'static str) -> Self {
        Self {
            name,
            r#type,
            sub_attributes: Vec::new(),
            multi_valued: false,
            required: false,
            case_exact: false,
            mutability: "readWrite",
            returned: "default",
            uniqueness: None,
            canonical_values: None,
            reference_types: None,
        }
    }

    fn complex(name: &'static str, sub_attributes: Vec<Attribute>) -> Self {
        let mut a = Self::new(name, "complex");
        a.sub_attributes = sub_attributes;
        a
    }

    fn mutability(mut self, mutability: &'static str) -> Self {
        self.mutability = mutability;
        self
    }

    fn required(mut self, required: bool) -> Self {
        self.required = required;
        self
    }

    fn multi_valued(mut self) -> Self {
        self.multi_valued = true;
        self
    }

    fn case_exact(mut self) -> Self {
        self.case_exact = true;
        self
    }

    fn uniqueness(mut self, uniqueness: &'static str) -> Self {
        self.uniqueness = Some(uniqueness);
        self
    }

    fn canonical_values(mut self, values: &[&'static str]) -> Self {
        self.canonical_values = Some(values.to_vec());
        self
    }

    fn reference_types(mut self, types: &[&'static str]) -> Self {
        self.reference_types = Some(types.to_vec());
        self
    }

    fn read_only(self) -> Self {
        self.mutability("readOnly")
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SchemaDef {
    schemas: [&'static str; 1],
    id: &'static str,
    name: &'static str,
    description: &'static str,
    attributes: Vec<Attribute>,
}

fn meta_attribute() -> Attribute {
    Attribute::complex(
        "meta",
        vec![
            Attribute::new("resourceType", "string").read_only(),
            Attribute::new("created", "dateTime").read_only(),
            Attribute::new("lastModified", "dateTime").read_only(),
            Attribute::new("location", "string").read_only(),
        ],
    )
    .read_only()
}

/// Schéma `User` (RFC 7643 §7), aligné sur le modèle du Core.
pub(crate) fn user_schema() -> SchemaDef {
    SchemaDef {
        schemas: [SCHEMA_SCHEMA],
        id: URN_USER,
        name: "User",
        description: "User Account",
        attributes: vec![
            Attribute::new("id", "string")
                .mutability("readOnly")
                .case_exact()
                .uniqueness("server"),
            Attribute::new("userName", "string")
                .required(true)
                .uniqueness("server"),
            Attribute::complex(
                "name",
                vec![
                    Attribute::new("formatted", "string"),
                    Attribute::new("familyName", "string"),
                    Attribute::new("givenName", "string"),
                ],
            ),
            Attribute::new("displayName", "string"),
            Attribute::complex(
                "emails",
                vec![
                    Attribute::new("value", "string"),
                    Attribute::new("type", "string").canonical_values(&["work", "home", "other"]),
                    Attribute::new("primary", "boolean"),
                ],
            )
            .multi_valued(),
            Attribute::new("active", "boolean"),
            Attribute::new("externalId", "string")
                .case_exact()
                .uniqueness("external"),
            Attribute::complex(
                "groups",
                vec![
                    Attribute::new("value", "string").read_only(),
                    Attribute::new("$ref", "reference")
                        .reference_types(&["Group"])
                        .read_only(),
                    Attribute::new("display", "string").read_only(),
                ],
            )
            .multi_valued()
            .read_only(),
            meta_attribute(),
        ],
    }
}

/// Schéma `Group` (RFC 7643 §4.2) : `displayName` obligatoire (RDN LDAP).
pub(crate) fn group_schema() -> SchemaDef {
    SchemaDef {
        schemas: [SCHEMA_SCHEMA],
        id: URN_GROUP,
        name: "Group",
        description: "Group",
        attributes: vec![
            Attribute::new("id", "string")
                .mutability("readOnly")
                .case_exact()
                .uniqueness("server"),
            Attribute::new("displayName", "string")
                .required(true)
                .uniqueness("server"),
            Attribute::new("externalId", "string")
                .case_exact()
                .uniqueness("external"),
            Attribute::complex(
                "members",
                vec![
                    Attribute::new("value", "string"),
                    // Groupes imbriqués hors spec : un membre est un User.
                    Attribute::new("$ref", "reference").reference_types(&["User"]),
                    Attribute::new("display", "string"),
                ],
            )
            .multi_valued(),
            meta_attribute(),
        ],
    }
}

/// Extension `EnterpriseUser` (RFC 7643 §4.3). `costCenter` est hors
/// périmètre M1 (SPEC.md) et n'est pas annoncé.
pub(crate) fn enterprise_schema() -> SchemaDef {
    SchemaDef {
        schemas: [SCHEMA_SCHEMA],
        id: URN_ENTERPRISE,
        name: "EnterpriseUser",
        description: "Enterprise User",
        attributes: vec![
            Attribute::new("employeeNumber", "string"),
            Attribute::new("department", "string"),
            Attribute::complex(
                "manager",
                vec![
                    Attribute::new("value", "string").required(true),
                    Attribute::new("$ref", "reference").reference_types(&["User"]),
                    Attribute::new("display", "string"),
                ],
            ),
        ],
    }
}

pub(crate) fn schemas() -> Vec<SchemaDef> {
    vec![user_schema(), group_schema(), enterprise_schema()]
}
