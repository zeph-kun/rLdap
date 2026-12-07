//! Router HTTP de la vue SCIM 2.0 (RFC 7644), monté sous `/scim/v2`.
//!
//! Le trait [`Directory`] est le seul seam : aucun handler ci-dessous ne
//! connaît SQL ni PostgreSQL, ils traduisent HTTP vers le Core et le Core
//! vers `application/scim+json`.

use std::sync::Arc;

use axum::extract::{RawQuery, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::get;
use axum::Router;
use ldap_scim_core::Directory;

use crate::defs;
use crate::error::{scim_json, ScimError};

/// État partagé par les handlers : uniquement le seam. `Clone` bon marché
/// (un `Arc`), exigé par l'extraction `State` d'axum.
pub(crate) struct ScimState<D> {
    dir: Arc<D>,
}

impl<D> Clone for ScimState<D> {
    fn clone(&self) -> Self {
        Self { dir: Arc::clone(&self.dir) }
    }
}

pub fn router<D: Directory + 'static>(dir: D) -> Router {
    let state = ScimState { dir: Arc::new(dir) };
    Router::new()
        .route("/scim/v2/ServiceProviderConfig", get(service_provider_config))
        .route("/scim/v2/ResourceTypes", get(resource_types))
        .route("/scim/v2/Schemas", get(schemas))
        .route("/scim/v2/Users", get(list_users))
        .route("/scim/v2/Users/{id}", get(get_user))
        .route("/scim/v2/Groups", get(list_groups))
        .route("/scim/v2/Groups/{id}", get(get_group))
        // Erreurs d'axum elles-mêmes au format SCIM : route inconnue (404)
        // et méthode non autorisée (405). Sans cela, axum renvoie un corps
        // vide hors format.
        .fallback(route_inconnue)
        .method_not_allowed_fallback(methode_non_autorisee)
        .with_state(state)
}

// --- ServiceProviderConfig (RFC 7644 §4.1) ------------------------------

async fn service_provider_config() -> Response {
    scim_json(StatusCode::OK, defs::service_provider_config())
}

// --- ResourceTypes (RFC 7644 §4.2) --------------------------------------

async fn resource_types() -> Response {
    let items = defs::resource_types();
    let total = items.len() as i64;
    scim_json(
        StatusCode::OK,
        crate::messages::ListResponse::new(total, 1, items),
    )
}

// --- Schemas (RFC 7644 §4.3) --------------------------------------------

async fn schemas() -> Response {
    let items = defs::schemas();
    let total = items.len() as i64;
    scim_json(
        StatusCode::OK,
        crate::messages::ListResponse::new(total, 1, items),
    )
}

// --- Pagination (RFC 7644 §3.4.2.3) -------------------------------------

/// Paramètres de pagination normalisés : `startIndex` base 1, `count`
/// plafonné au `maxResults` annoncé. Les noms de paramètres sont
/// insensibles à la casse.
struct Pagination {
    start_index: i64,
    count: i64,
}

fn parse_pagination(query: Option<&str>) -> Result<Pagination, ScimError> {
    let (mut start, mut count) = (None, None);
    for pair in query.unwrap_or("").split('&') {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        match key.to_ascii_lowercase().as_str() {
            "startindex" => start = Some(value),
            "count" => count = Some(value),
            _ => {}
        }
    }
    // Décision M1 : un startIndex non entier est une erreur de filtre ;
    // un startIndex < 1 est clampé à 1 (la RFC ne fixe rien).
    let start_index = match start {
        None => 1,
        Some(v) => v.parse().map_err(|_| {
            ScimError::invalid_filter(format!("startIndex is not an integer: {v:?}"))
        })?,
    }
    .max(1);
    let count = match count {
        None => defs::DEFAULT_COUNT,
        Some(v) => v
            .parse::<i64>()
            .map_err(|_| {
                ScimError::invalid_filter(format!("count is not an integer: {v:?}"))
            })?
            .clamp(0, defs::MAX_RESULTS),
    };
    Ok(Pagination { start_index, count })
}

/// `meta.location` : reconstruit depuis le header Host de la requête
/// (schéma http tant que la terminaison TLS est assurée par un proxy — D5),
/// sinon chemin relatif.
fn location(headers: &axum::http::HeaderMap, path: String) -> String {
    match headers
        .get(axum::http::header::HOST)
        .and_then(|h| h.to_str().ok())
    {
        Some(host) => format!("http://{host}{path}"),
        None => path,
    }
}

fn user_location(headers: &axum::http::HeaderMap, id: &uuid::Uuid) -> String {
    location(headers, format!("/scim/v2/Users/{id}"))
}

// --- Users (RFC 7644 §3.4) -----------------------------------------------

/// Enveloppe HTTP d'un User du Core : les `schemas` viennent de la vue,
/// le reste est sérialisé tel quel (RFC 7643 §6 : l'extension enterprise
/// est portée par sa clé URN quand elle est présente).
#[derive(serde::Serialize)]
struct UserEnvelope {
    schemas: Vec<&'static str>,
    #[serde(flatten)]
    user: ldap_scim_core::User,
}

impl UserEnvelope {
    fn new(user: ldap_scim_core::User) -> Self {
        let mut schemas = vec![defs::URN_USER];
        if user.enterprise.is_some() {
            schemas.push(defs::URN_ENTERPRISE);
        }
        Self { schemas, user }
    }
}

async fn list_users<D: Directory>(
    State(state): State<ScimState<D>>,
    RawQuery(query): RawQuery,
    headers: axum::http::HeaderMap,
) -> Result<Response, ScimError> {
    let page = parse_pagination(query.as_deref())?;
    let result = state
        .dir
        .list_users(ldap_scim_core::PageReq::new(page.start_index, page.count))
        .await?;
    let items = result
        .items
        .into_iter()
        .map(|mut u| {
            u.meta.location = Some(user_location(&headers, &u.id));
            UserEnvelope::new(u)
        })
        .collect::<Vec<_>>();
    Ok(scim_json(
        StatusCode::OK,
        crate::messages::ListResponse::new(result.total_results, page.start_index, items),
    ))
}

async fn get_user<D: Directory>(
    State(state): State<ScimState<D>>,
    axum::extract::Path(id): axum::extract::Path<String>,
    headers: axum::http::HeaderMap,
) -> Result<Response, ScimError> {
    // Un id qui n'est pas un UUID est une valeur invalide, pas un 404 :
    // le client a mal formé sa requête.
    let id = uuid::Uuid::parse_str(&id)
        .map_err(|_| ScimError::invalid_value(format!("Invalid User id: {id}")))?;
    match state.dir.get_user(id).await? {
        Some(mut user) => {
            user.meta.location = Some(user_location(&headers, &user.id));
            Ok(scim_json(StatusCode::OK, UserEnvelope::new(user)))
        }
        None => Err(ScimError::not_found(format!("User {id} not found."))),
    }
}

// --- Groups (RFC 7644 §3.4) ---------------------------------------------

#[derive(serde::Serialize)]
struct GroupEnvelope {
    schemas: Vec<&'static str>,
    #[serde(flatten)]
    group: ldap_scim_core::Group,
}

fn group_location(headers: &axum::http::HeaderMap, id: &uuid::Uuid) -> String {
    location(headers, format!("/scim/v2/Groups/{id}"))
}

async fn list_groups<D: Directory>(
    State(state): State<ScimState<D>>,
    RawQuery(query): RawQuery,
    headers: axum::http::HeaderMap,
) -> Result<Response, ScimError> {
    let page = parse_pagination(query.as_deref())?;
    let result = state
        .dir
        .list_groups(ldap_scim_core::PageReq::new(page.start_index, page.count))
        .await?;
    let items = result
        .items
        .into_iter()
        .map(|mut g| {
            g.meta.location = Some(group_location(&headers, &g.id));
            GroupEnvelope { schemas: vec![defs::URN_GROUP], group: g }
        })
        .collect::<Vec<_>>();
    Ok(scim_json(
        StatusCode::OK,
        crate::messages::ListResponse::new(result.total_results, page.start_index, items),
    ))
}

async fn get_group<D: Directory>(
    State(state): State<ScimState<D>>,
    axum::extract::Path(id): axum::extract::Path<String>,
    headers: axum::http::HeaderMap,
) -> Result<Response, ScimError> {
    let id = uuid::Uuid::parse_str(&id)
        .map_err(|_| ScimError::invalid_value(format!("Invalid Group id: {id}")))?;
    match state.dir.get_group(id).await? {
        Some(mut group) => {
            group.meta.location = Some(group_location(&headers, &group.id));
            Ok(scim_json(
                StatusCode::OK,
                GroupEnvelope { schemas: vec![defs::URN_GROUP], group },
            ))
        }
        None => Err(ScimError::not_found(format!("Group {id} not found."))),
    }
}

// --- Fallbacks du routeur (404 / 405 au format SCIM) --------------------

async fn route_inconnue() -> ScimError {
    ScimError::not_found("Unknown SCIM endpoint.")
}

async fn methode_non_autorisee() -> ScimError {
    ScimError::new(axum::http::StatusCode::METHOD_NOT_ALLOWED, "Method not allowed.")
}
