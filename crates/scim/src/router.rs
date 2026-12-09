//! Router HTTP de la vue SCIM 2.0 (RFC 7644), monté sous `/scim/v2`.
//!
//! Le trait [`Directory`] est le seul seam : aucun handler ci-dessous ne
//! connaît SQL ni PostgreSQL, ils traduisent HTTP vers le Core et le Core
//! vers `application/scim+json`.

use std::sync::Arc;

use axum::Router;
use axum::extract::{RawQuery, Request, State};
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use ldap_scim_core::Directory;
use ldap_scim_core::actor::{self, Actor};
use subtle::ConstantTimeEq;

use crate::defs;
use crate::error::{ScimError, scim_json};
use crate::payload;
use crate::projection::Projection;

/// État partagé par les handlers : uniquement le seam. `Clone` bon marché
/// (un `Arc`), exigé par l'extraction `State` d'axum.
pub(crate) struct ScimState<D> {
    dir: Arc<D>,
}

impl<D> Clone for ScimState<D> {
    fn clone(&self) -> Self {
        Self {
            dir: Arc::clone(&self.dir),
        }
    }
}

/// Tokens Bearer acceptés (SPEC.md : secret fourni par l'environnement).
///
/// Durcissement A3 : `SCIM_BEARER_TOKEN` est une LISTE séparée par des
/// virgules — rotation sans coupure (l'ancien et le nouveau token sont
/// acceptés simultanément le temps que les clients migrent ; l'ancien
/// est retiré au redémarrage suivant). Chaque élément est comparé en
/// temps constant ; l'ordre de la liste est public (configuration) et
/// la comparaison itérative ne révèle donc rien de plus.
///
/// Tokens nommés : chacun identifie un client (Okta, outil RH…). Le nom
/// devient l'acteur du journal d'audit des écritures faites avec lui ; un
/// token de la liste simple garde l'acteur `scim-client`.
#[derive(Clone)]
pub(crate) struct BearerAuth {
    tokens: Arc<[Box<str>]>,
    named: Arc<[(Box<str>, Box<str>)]>,
}

impl BearerAuth {
    /// Découpe la valeur de configuration : virgules, espaces parasites
    /// ignorés, éléments vides écartés. Une liste sans AUCUN token
    /// valide refuse tout (fail closed) — le démarrage l'ayant déjà
    /// rejeté côté serveur, ce repli ne concerne que l'API de la crate.
    fn parse(raw: &str, named: &[(String, String)]) -> Self {
        Self {
            named: named
                .iter()
                .filter(|(_, secret)| !secret.is_empty())
                .map(|(name, secret)| (Box::from(name.as_str()), Box::from(secret.as_str())))
                .collect(),
            tokens: raw
                .split(',')
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .map(Box::from)
                .collect(),
        }
    }

    /// L'acteur du token présenté, s'il correspond à un token connu.
    /// Chaque comparaison est en temps constant ([`token_matches`]).
    fn identify(&self, presented: &str) -> Option<Actor> {
        if let Some((name, _)) = self
            .named
            .iter()
            .find(|(_, secret)| token_matches(presented, secret))
        {
            return Some(Actor::scim(&**name));
        }
        self.tokens
            .iter()
            .any(|t| token_matches(presented, t))
            .then(Actor::default)
    }
}

/// Router HTTP de la vue SCIM 2.0, monté sous `/scim/v2`.
///
/// Toutes les routes (y compris `/ServiceProviderConfig` et les fallbacks
/// 404/405) exigent `Authorization: Bearer <bearer_token>` ; toute requête
/// sans token valide reçoit un 401 au format Error de la RFC 7644.
/// `bearer_token` accepte une liste séparée par des virgules (rotation
/// sans coupure, voir [`BearerAuth`]). Écart assumé avec RFC 7644 §4,
/// qui suggère un SPC accessible sans authentification : SPEC.md exige le
/// token partout, SPEC.md fait foi.
pub fn router<D: Directory + 'static>(dir: D, bearer_token: &str) -> Router {
    router_with_named_tokens(dir, bearer_token, &[])
}

/// [`router`] avec, en plus, des tokens nommés `(nom, secret)` : le nom
/// est l'acteur d'audit des écritures faites avec le token. Une liste
/// sans aucun token, simple ou nommé, refuse tout.
pub fn router_with_named_tokens<D: Directory + 'static>(
    dir: D,
    bearer_token: &str,
    named_tokens: &[(String, String)],
) -> Router {
    let state = ScimState { dir: Arc::new(dir) };
    let auth = BearerAuth::parse(bearer_token, named_tokens);
    Router::new()
        .route(
            "/scim/v2/ServiceProviderConfig",
            get(service_provider_config),
        )
        .route("/scim/v2/ResourceTypes", get(resource_types))
        .route("/scim/v2/Schemas", get(schemas))
        .route("/scim/v2/Users", get(list_users).post(create_user))
        .route(
            "/scim/v2/Users/{id}",
            get(get_user)
                .put(replace_user)
                .delete(delete_user)
                .patch(patch_user),
        )
        .route("/scim/v2/Groups", get(list_groups).post(create_group))
        .route(
            "/scim/v2/Groups/{id}",
            get(get_group)
                .put(replace_group)
                .delete(delete_group)
                .patch(patch_group),
        )
        // Erreurs d'axum elles-mêmes au format SCIM : route inconnue (404)
        // et méthode non autorisée (405). Sans cela, axum renvoie un corps
        // vide hors format.
        .fallback(route_inconnue)
        .method_not_allowed_fallback(methode_non_autorisee)
        // M3 : le contrôle Bearer s'applique à tout ce qui est routé —
        // routes, fallback 404 et 405 — avant les handlers.
        .layer(middleware::from_fn_with_state(auth, require_bearer))
        .with_state(state)
}

// --- Authentification Bearer (SPEC.md M3, RFC 6750) ---------------------

/// Vrai ssi `presented` est le token attendu, en un temps qui ne dépend
/// pas du contenu (anti timing-attack, RFC 6750 ne le demande pas mais
/// un annuaire l'exige). `subtle` compare octet par octet sans court-circuit
/// dès que les longueurs sont égales ; une longueur différente est rejetée
/// immédiatement — la fuite se limite à la longueur, jamais au contenu.
fn token_matches(presented: &str, expected: &str) -> bool {
    bool::from(presented.as_bytes().ct_eq(expected.as_bytes()))
}

async fn require_bearer(State(auth): State<BearerAuth>, req: Request, next: Next) -> Response {
    let actor = req
        .headers()
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        // RFC 7235 §2.1 : scheme case-insensitive, puis token exact
        // (temps constant sur CHAQUE token de la liste).
        .and_then(|h| h.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
        .and_then(|(_, token)| auth.identify(token));
    let Some(actor) = actor else {
        // 401 au format SCIM + défi RFC 6750 §3 (WWW-Authenticate: Bearer).
        let mut res = ScimError::unauthorized(
            "Authentication required: provide a valid bearer token \
             in the Authorization header.",
        )
        .into_response();
        res.headers_mut().insert(
            "www-authenticate",
            axum::http::HeaderValue::from_static("Bearer"),
        );
        return res;
    };
    // L'acteur suit le traitement de la requête jusqu'à l'audit du Core.
    actor::scope(actor, next.run(req)).await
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

// --- Pagination + filtrage (RFC 7644 §3.4.2) ------------------------------

/// Décodage percent minimal (`%XX` uniquement ; `+` reste un plus
/// littéral : les filtres SCIM sont envoyés `%20` par les IdP, et un `+`
/// dans une valeur de filtre est un caractère, pas un espace).
fn percent_decode(raw: &str) -> Result<String, ScimError> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3])
                .ok()
                .and_then(|h| u8::from_str_radix(h, 16).ok());
            match hex {
                Some(b) => {
                    out.push(b);
                    i += 3;
                }
                None => {
                    return Err(ScimError::invalid_filter(format!(
                        "malformed percent-encoding in query: {raw:?}"
                    )));
                }
            }
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| ScimError::invalid_filter("query is not valid UTF-8"))
}

/// Paramètres de la query string, clés en minuscules (les noms sont
/// insensibles à la casse, RFC 7644 §3.4.2.2) et valeurs décodées.
fn query_params(query: Option<&str>) -> Result<Vec<(String, String)>, ScimError> {
    let mut params = Vec::new();
    for pair in query.unwrap_or("").split('&') {
        if pair.is_empty() {
            continue;
        }
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        params.push((
            percent_decode(key)?.to_ascii_lowercase(),
            percent_decode(value)?,
        ));
    }
    Ok(params)
}

/// Paramètres de pagination normalisés : `startIndex` base 1, `count`
/// plafonné au `maxResults` annoncé.
struct Pagination {
    start_index: i64,
    count: i64,
}

fn parse_pagination(params: &[(String, String)]) -> Result<Pagination, ScimError> {
    let get = |key: &str| {
        params
            .iter()
            .filter(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
            .next_back()
    };
    // Décision M1 : un startIndex non entier est une erreur de filtre ;
    // un startIndex < 1 est clampé à 1 (la RFC ne fixe rien).
    let start_index = match get("startindex") {
        None => 1,
        Some(v) => v.parse().map_err(|_| {
            ScimError::invalid_filter(format!("startIndex is not an integer: {v:?}"))
        })?,
    }
    .max(1);
    let count = match get("count") {
        None => defs::DEFAULT_COUNT,
        Some(v) => v
            .parse::<i64>()
            .map_err(|_| ScimError::invalid_filter(format!("count is not an integer: {v:?}")))?
            .clamp(0, defs::MAX_RESULTS),
    };
    Ok(Pagination { start_index, count })
}

/// Paramètre `filter` : parsé par le parser du Core (grammaire pest) ;
/// invalide → 400 `invalidFilter` (RFC 7644 §3.4.2.2 / §3.12).
fn parse_scim_filter(
    params: &[(String, String)],
) -> Result<Option<ldap_scim_core::ScimFilter>, ScimError> {
    match params
        .iter()
        .filter(|(k, _)| k == "filter")
        .map(|(_, v)| v.as_str())
        .next_back()
    {
        None => Ok(None),
        Some(raw) => ldap_scim_core::filter::parse_filter(raw)
            .map(Some)
            .map_err(|e| ScimError::invalid_filter(format!("invalid filter: {e}"))),
    }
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
    let params = query_params(query.as_deref())?;
    let page = parse_pagination(&params)?;
    let filter = parse_scim_filter(&params)?;
    let projection = Projection::from_params(&params);
    // Erreur PENDANT l'évaluation (attribut inconnu) → invalidFilter.
    let result = match &filter {
        Some(f) => state
            .dir
            .list_users_filtered(
                f,
                ldap_scim_core::PageReq::new(page.start_index, page.count),
            )
            .await
            .map_err(crate::error::filter_error)?,
        None => {
            state
                .dir
                .list_users(ldap_scim_core::PageReq::new(page.start_index, page.count))
                .await?
        }
    };
    let items = result
        .items
        .into_iter()
        .map(|mut u| {
            u.meta.location = Some(user_location(&headers, &u.id));
            UserEnvelope::new(u)
        })
        .collect::<Vec<_>>();
    list_response(items, result.total_results, page.start_index, &projection)
}

/// `ListResponse` des ressources, projetées si la requête le demande
/// (sans projection, elles sont sérialisées telles quelles).
fn list_response<T: serde::Serialize>(
    items: Vec<T>,
    total: i64,
    start_index: i64,
    projection: &Projection,
) -> Result<Response, ScimError> {
    if projection.is_all() {
        return Ok(scim_json(
            StatusCode::OK,
            crate::messages::ListResponse::new(total, start_index, items),
        ));
    }
    let items = items
        .iter()
        .map(|item| projection.render(item))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(scim_json(
        StatusCode::OK,
        crate::messages::ListResponse::new(total, start_index, items),
    ))
}

/// Une ressource, projetée si la requête le demande.
fn one_response<T: serde::Serialize>(
    resource: T,
    projection: &Projection,
) -> Result<Response, ScimError> {
    if projection.is_all() {
        return Ok(scim_json(StatusCode::OK, resource));
    }
    Ok(scim_json(StatusCode::OK, projection.render(&resource)?))
}

async fn get_user<D: Directory>(
    State(state): State<ScimState<D>>,
    axum::extract::Path(id): axum::extract::Path<String>,
    RawQuery(query): RawQuery,
    headers: axum::http::HeaderMap,
) -> Result<Response, ScimError> {
    // Une query illisible n'a pas de sens sur une lecture par id : pas de
    // projection plutôt qu'un refus.
    let projection = Projection::from_params(&query_params(query.as_deref()).unwrap_or_default());
    // Un id qui n'est pas un UUID est une valeur invalide, pas un 404 :
    // le client a mal formé sa requête.
    let id = uuid::Uuid::parse_str(&id)
        .map_err(|_| ScimError::invalid_value(format!("Invalid User id: {id}")))?;
    match state.dir.get_user(id).await? {
        Some(mut user) => {
            user.meta.location = Some(user_location(&headers, &user.id));
            one_response(UserEnvelope::new(user), &projection)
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
    let params = query_params(query.as_deref())?;
    let page = parse_pagination(&params)?;
    let filter = parse_scim_filter(&params)?;
    let projection = Projection::from_params(&params);
    let result = match &filter {
        Some(f) => state
            .dir
            .list_groups_filtered(
                f,
                ldap_scim_core::PageReq::new(page.start_index, page.count),
            )
            .await
            .map_err(crate::error::filter_error)?,
        None => {
            state
                .dir
                .list_groups(ldap_scim_core::PageReq::new(page.start_index, page.count))
                .await?
        }
    };
    let items = result
        .items
        .into_iter()
        .map(|mut g| {
            g.meta.location = Some(group_location(&headers, &g.id));
            GroupEnvelope {
                schemas: vec![defs::URN_GROUP],
                group: g,
            }
        })
        .collect::<Vec<_>>();
    list_response(items, result.total_results, page.start_index, &projection)
}

async fn get_group<D: Directory>(
    State(state): State<ScimState<D>>,
    axum::extract::Path(id): axum::extract::Path<String>,
    RawQuery(query): RawQuery,
    headers: axum::http::HeaderMap,
) -> Result<Response, ScimError> {
    // Une query illisible n'a pas de sens sur une lecture par id : pas de
    // projection plutôt qu'un refus.
    let projection = Projection::from_params(&query_params(query.as_deref()).unwrap_or_default());
    let id = uuid::Uuid::parse_str(&id)
        .map_err(|_| ScimError::invalid_value(format!("Invalid Group id: {id}")))?;
    match state.dir.get_group(id).await? {
        Some(mut group) => {
            group.meta.location = Some(group_location(&headers, &group.id));
            one_response(
                GroupEnvelope {
                    schemas: vec![defs::URN_GROUP],
                    group,
                },
                &projection,
            )
        }
        None => Err(ScimError::not_found(format!("Group {id} not found."))),
    }
}

// --- Écritures (RFC 7644 §3.3, §3.5.1, §3.5.2, §3.6) ---------------------

/// Corps brut → JSON à clés normalisées (RFC 7643 §2.1 : noms
/// d'attributs insensibles à la casse).
fn normalized_body(bytes: &axum::body::Bytes) -> Result<serde_json::Value, ScimError> {
    let mut json = payload::parse_json(bytes)?;
    payload::normalize_keys(&mut json);
    Ok(json)
}

/// Id de chemin : un id qui n'est pas un UUID est une valeur invalide,
/// pas un 404 (le client a mal formé sa requête).
fn path_id(raw: String, kind: &str) -> Result<uuid::Uuid, ScimError> {
    uuid::Uuid::parse_str(&raw)
        .map_err(|_| ScimError::invalid_value(format!("Invalid {kind} id: {raw}")))
}

/// Réponse 201 : la ressource créée + header `Location` (RFC 7644 §3.3,
/// URL absolue quand le header Host est connu).
fn created(
    headers: &axum::http::HeaderMap,
    location: String,
    body: impl serde::Serialize,
) -> Result<Response, ScimError> {
    let mut res = scim_json(StatusCode::CREATED, body);
    let value = axum::http::HeaderValue::from_str(&location)
        .map_err(|_| ScimError::new(StatusCode::INTERNAL_SERVER_ERROR, "invalid location"))?;
    res.headers_mut()
        .insert(axum::http::header::LOCATION, value);
    let _ = headers;
    Ok(res)
}

async fn create_user<D: Directory>(
    State(state): State<ScimState<D>>,
    headers: axum::http::HeaderMap,
    bytes: axum::body::Bytes,
) -> Result<Response, ScimError> {
    let input = payload::UserPayload::from_normalized(&normalized_body(&bytes)?)?.into_input()?;
    let user = state.dir.create_user(input).await?;
    let loc = user_location(&headers, &user.id);
    let mut user = user;
    user.meta.location = Some(loc.clone());
    tracing::info!(resource = "User", id = %user.id, source = "scim", "POST /Users");
    created(&headers, loc, UserEnvelope::new(user))
}

async fn create_group<D: Directory>(
    State(state): State<ScimState<D>>,
    headers: axum::http::HeaderMap,
    bytes: axum::body::Bytes,
) -> Result<Response, ScimError> {
    let input = payload::GroupPayload::from_normalized(&normalized_body(&bytes)?)?.into_input()?;
    let group = state.dir.create_group(input).await?;
    let loc = group_location(&headers, &group.id);
    let mut group = group;
    group.meta.location = Some(loc.clone());
    tracing::info!(resource = "Group", id = %group.id, source = "scim", "POST /Groups");
    created(
        &headers,
        loc,
        GroupEnvelope {
            schemas: vec![defs::URN_GROUP],
            group,
        },
    )
}

async fn replace_user<D: Directory>(
    State(state): State<ScimState<D>>,
    axum::extract::Path(id): axum::extract::Path<String>,
    headers: axum::http::HeaderMap,
    bytes: axum::body::Bytes,
) -> Result<Response, ScimError> {
    let id = path_id(id, "User")?;
    let input = payload::UserPayload::from_normalized(&normalized_body(&bytes)?)?.into_input()?;
    let mut user = state.dir.replace_user(id, input).await?;
    tracing::info!(resource = "User", id = %user.id, source = "scim", "PUT /Users");
    user.meta.location = Some(user_location(&headers, &user.id));
    Ok(scim_json(StatusCode::OK, UserEnvelope::new(user)))
}

async fn replace_group<D: Directory>(
    State(state): State<ScimState<D>>,
    axum::extract::Path(id): axum::extract::Path<String>,
    headers: axum::http::HeaderMap,
    bytes: axum::body::Bytes,
) -> Result<Response, ScimError> {
    let id = path_id(id, "Group")?;
    let input = payload::GroupPayload::from_normalized(&normalized_body(&bytes)?)?.into_input()?;
    let mut group = state.dir.replace_group(id, input).await?;
    tracing::info!(resource = "Group", id = %group.id, source = "scim", "PUT /Groups");
    group.meta.location = Some(group_location(&headers, &group.id));
    Ok(scim_json(
        StatusCode::OK,
        GroupEnvelope {
            schemas: vec![defs::URN_GROUP],
            group,
        },
    ))
}

// --- PATCH (RFC 7644 §3.5.2) : 200 avec la ressource mise à jour --------

async fn patch_user<D: Directory>(
    State(state): State<ScimState<D>>,
    axum::extract::Path(id): axum::extract::Path<String>,
    headers: axum::http::HeaderMap,
    bytes: axum::body::Bytes,
) -> Result<Response, ScimError> {
    let id = path_id(id, "User")?;
    let ops =
        payload::PatchRequest::from_normalized(&normalized_body(&bytes)?)?.into_patch_ops()?;
    // Le Core applique les opérations de façon atomique ; une erreur en
    // cours (DirectoryError::Invalid) → 400 sans rien appliquer.
    let mut user = state.dir.patch_user(id, ops).await?;
    tracing::info!(resource = "User", id = %user.id, source = "scim", "PATCH /Users");
    user.meta.location = Some(user_location(&headers, &user.id));
    Ok(scim_json(StatusCode::OK, UserEnvelope::new(user)))
}

async fn patch_group<D: Directory>(
    State(state): State<ScimState<D>>,
    axum::extract::Path(id): axum::extract::Path<String>,
    headers: axum::http::HeaderMap,
    bytes: axum::body::Bytes,
) -> Result<Response, ScimError> {
    let id = path_id(id, "Group")?;
    let ops =
        payload::PatchRequest::from_normalized(&normalized_body(&bytes)?)?.into_patch_ops()?;
    let mut group = state.dir.patch_group(id, ops).await?;
    tracing::info!(resource = "Group", id = %group.id, source = "scim", "PATCH /Groups");
    group.meta.location = Some(group_location(&headers, &group.id));
    Ok(scim_json(
        StatusCode::OK,
        GroupEnvelope {
            schemas: vec![defs::URN_GROUP],
            group,
        },
    ))
}

// --- DELETE (RFC 7644 §3.6) : 204, corps vide ----------------------------

async fn delete_user<D: Directory>(
    State(state): State<ScimState<D>>,
    axum::extract::Path(id): axum::extract::Path<String>,
) -> Result<Response, ScimError> {
    let id = path_id(id, "User")?;
    state.dir.delete_user(id).await?;
    tracing::info!(resource = "User", id = %id, source = "scim", "DELETE /Users");
    Ok(axum::http::StatusCode::NO_CONTENT.into_response())
}

async fn delete_group<D: Directory>(
    State(state): State<ScimState<D>>,
    axum::extract::Path(id): axum::extract::Path<String>,
) -> Result<Response, ScimError> {
    let id = path_id(id, "Group")?;
    state.dir.delete_group(id).await?;
    tracing::info!(resource = "Group", id = %id, source = "scim", "DELETE /Groups");
    Ok(axum::http::StatusCode::NO_CONTENT.into_response())
}

// --- Fallbacks du routeur (404 / 405 au format SCIM) --------------------

async fn route_inconnue() -> ScimError {
    ScimError::not_found("Unknown SCIM endpoint.")
}

async fn methode_non_autorisee() -> ScimError {
    ScimError::new(
        axum::http::StatusCode::METHOD_NOT_ALLOWED,
        "Method not allowed.",
    )
}
