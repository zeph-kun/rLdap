//! Erreurs HTTP au format SCIM (RFC 7644 §3.12) :
//! `urn:ietf:params:scim:api:messages:2.0:Error`, avec `status` en chaîne,
//! `detail`, et `scimType` quand la RFC en définit un. Traduit
//! `DirectoryError` sans jamais faire fuiter un détail de stockage.

use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use ldap_scim_core::DirectoryError;
use serde::Serialize;

pub(crate) const ERROR_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:Error";

/// Enveloppe de toute réponse SCIM : toujours `application/scim+json`.
pub(crate) fn scim_json<T: Serialize>(status: StatusCode, body: T) -> Response {
    let mut res = (status, axum::Json(body)).into_response();
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/scim+json"),
    );
    res
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ErrorBody {
    schemas: [&'static str; 1],
    /// La RFC exige une chaîne, pas un nombre (ex. `"404"`).
    status: String,
    detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    scim_type: Option<&'static str>,
}

/// Erreur de la vue SCIM, rendue au format Error de la RFC 7644.
#[derive(Debug)]
pub(crate) struct ScimError {
    status: StatusCode,
    scim_type: Option<&'static str>,
    detail: String,
}

impl ScimError {
    pub(crate) fn new(status: StatusCode, detail: impl Into<String>) -> Self {
        Self {
            status,
            scim_type: None,
            detail: detail.into(),
        }
    }

    pub(crate) fn with_scim_type(
        status: StatusCode,
        scim_type: &'static str,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            status,
            scim_type: Some(scim_type),
            detail: detail.into(),
        }
    }

    /// Paramètre de requête invalide (startIndex/count non entier).
    pub(crate) fn invalid_filter(detail: impl Into<String>) -> Self {
        Self::with_scim_type(StatusCode::BAD_REQUEST, "invalidFilter", detail)
    }

    /// Valeur invalide (ex. identifiant qui n'est pas un UUID).
    pub(crate) fn invalid_value(detail: impl Into<String>) -> Self {
        Self::with_scim_type(StatusCode::BAD_REQUEST, "invalidValue", detail)
    }

    pub(crate) fn not_found(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, detail)
    }

    /// Authentification manquante ou invalide (M3 : Bearer token).
    /// La RFC 7644 §3.12 ne définit pas de `scimType` pour 401.
    pub(crate) fn unauthorized(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, detail)
    }
}

impl IntoResponse for ScimError {
    fn into_response(self) -> Response {
        let ScimError {
            status,
            scim_type,
            detail,
        } = self;
        scim_json(
            status,
            ErrorBody {
                schemas: [ERROR_SCHEMA],
                status: status.as_str().to_string(),
                detail,
                scim_type,
            },
        )
    }
}

impl From<DirectoryError> for ScimError {
    fn from(err: DirectoryError) -> Self {
        match err {
            DirectoryError::NotFound => ScimError::not_found("Resource not found."),
            DirectoryError::Uniqueness(detail) => ScimError::with_scim_type(
                StatusCode::CONFLICT,
                "uniqueness",
                format!("Uniqueness constraint violated: {detail}"),
            ),
            DirectoryError::Invalid(detail) => {
                ScimError::invalid_value(format!("Invalid request: {detail}"))
            }
            // Le détail (SQL, pool, contrainte) ne sort jamais de la vue.
            DirectoryError::Internal(err) => {
                tracing::error!(error = ?err, "internal directory error");
                ScimError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "An internal error occurred.",
                )
            }
        }
    }
}

impl ScimError {
    /// `path` de PATCH invalide ou mal formé (RFC 7644 §3.12 : invalidPath).
    pub(crate) fn invalid_path(detail: impl Into<String>) -> Self {
        Self::with_scim_type(StatusCode::BAD_REQUEST, "invalidPath", detail)
    }
}

/// Erreur survenue PENDANT l'évaluation d'un filtre (attribut inconnu,
/// valeur mal typée) : RFC 7644 §3.12 — le scimType est `invalidFilter`,
/// pas `invalidValue`, car la requête fautive est le filtre lui-même.
pub(crate) fn filter_error(err: DirectoryError) -> ScimError {
    match err {
        DirectoryError::Invalid(detail) => ScimError::invalid_filter(detail),
        other => other.into(),
    }
}
