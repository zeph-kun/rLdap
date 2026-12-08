//! Durcissement HTTP de la vue SCIM : délestage, taille de corps, timeout.
//!
//! Une couche (middleware axum, donc un `tower::Layer`) posée sur le
//! router SCIM uniquement — les endpoints d'infrastructure (`/healthz`,
//! `/readyz`, `/metrics`) n'y sont pas soumis : une instance saturée doit
//! encore répondre à ses sondes, sinon l'orchestrateur la redémarre au
//! pire moment.
//!
//! Dans l'ordre d'application, pour chaque requête :
//!
//! 1. **Délestage** (`SCIM_MAX_CONCURRENCY`) : au-delà de N requêtes en
//!    vol, réponse 503 immédiate avec `Retry-After: 1` — pas de file
//!    d'attente, qui ne ferait qu'allonger la latence de tout le monde.
//!    Le compteur est global à l'instance (un sémaphore partagé par
//!    toutes les routes).
//! 2. **Taille de corps** (`SCIM_MAX_BODY_BYTES`) : un `Content-Length`
//!    annoncé trop grand est refusé en 413 sans lire le corps ; un corps
//!    sans longueur annoncée (chunked) est coupé à la lecture par
//!    `DefaultBodyLimit`, et le 413 texte d'axum est réécrit au format
//!    SCIM.
//! 3. **Timeout** (`SCIM_REQUEST_TIMEOUT_SECS`) : lecture du corps et
//!    traitement compris ; au-delà, 504. La future du handler est
//!    abandonnée, comme lors d'une déconnexion du client : une écriture
//!    abandonnée avant son `COMMIT` est annulée par PostgreSQL, une
//!    écriture commitée mais pas encore reflétée en RAM est rattrapée par
//!    la synchro (`NOTIFY`) de l'instance.
//!
//! Toutes ces réponses suivent le format d'erreur SCIM
//! (`urn:ietf:params:scim:api:messages:2.0:Error`, RFC 7644 §3.12) ; la
//! RFC ne définit de `scimType` pour aucun de ces statuts.

use crate::config::ScimHttpConfig;
use axum::Router;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;

/// Schéma des erreurs SCIM (RFC 7644 §3.12).
pub const ERROR_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:Error";

/// Réponse d'erreur au format SCIM : `schemas`, `status` en chaîne,
/// `detail`, type `application/scim+json`.
pub fn scim_error(status: StatusCode, detail: &str) -> Response {
    let body = serde_json::json!({
        "schemas": [ERROR_SCHEMA],
        "status": status.as_str(),
        "detail": detail,
    });
    let mut res = (status, axum::Json(body)).into_response();
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/scim+json"),
    );
    res
}

/// État partagé de la couche : `Clone` bon marché, le sémaphore est
/// commun à toutes les routes (axum clone la couche route par route).
#[derive(Clone)]
struct Guard {
    permits: Arc<Semaphore>,
    timeout: Duration,
    max_body: usize,
}

/// Pose les limites de `limits` sur le router SCIM.
pub fn harden(router: Router, limits: &ScimHttpConfig) -> Router {
    harden_with(
        router,
        limits.max_concurrency,
        limits.request_timeout(),
        limits.max_body_bytes,
    )
}

/// Variante à durées libres (les tests visent des timeouts courts, la
/// configuration s'exprime en secondes).
fn harden_with(
    router: Router,
    max_concurrency: usize,
    timeout: Duration,
    max_body: usize,
) -> Router {
    let guard = Guard {
        permits: Arc::new(Semaphore::new(max_concurrency)),
        timeout,
        max_body,
    };
    router
        // Couche interne : limite lue par l'extracteur `Bytes` des
        // handlers (corps sans longueur annoncée).
        .layer(DefaultBodyLimit::max(max_body))
        // Couche externe : délestage, Content-Length, timeout.
        .layer(middleware::from_fn_with_state(guard, scim_guard))
}

async fn scim_guard(State(guard): State<Guard>, req: Request, next: Next) -> Response {
    // 1. Délestage : un permis par requête en vol, rendu à la fin de la
    //    réponse (fin de la future, corps de réponse déjà construit).
    let Ok(_permit) = Arc::clone(&guard.permits).try_acquire_owned() else {
        let mut res = scim_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Server overloaded: too many concurrent requests, retry later.",
        );
        res.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
        return res;
    };

    // 2. Corps annoncé trop grand : refus sans lire un octet.
    let announced = req
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    if announced.is_some_and(|len| len > guard.max_body as u64) {
        return too_large(guard.max_body);
    }

    // 3. Timeout englobant la lecture du corps et le handler.
    match tokio::time::timeout(guard.timeout, next.run(req)).await {
        Ok(res) if res.status() == StatusCode::PAYLOAD_TOO_LARGE && !is_scim(&res) => {
            // 413 texte de l'extracteur `Bytes` (corps chunked trop long).
            too_large(guard.max_body)
        }
        Ok(res) => res,
        Err(_) => scim_error(
            StatusCode::GATEWAY_TIMEOUT,
            &format!(
                "Request processing exceeded the {} s timeout.",
                guard.timeout.as_secs_f64()
            ),
        ),
    }
}

fn too_large(max_body: usize) -> Response {
    scim_error(
        StatusCode::PAYLOAD_TOO_LARGE,
        &format!("Request body exceeds the {max_body} bytes limit."),
    )
}

fn is_scim(res: &Response) -> bool {
    res.headers()
        .get(header::CONTENT_TYPE)
        .is_some_and(|v| v.as_bytes().starts_with(b"application/scim+json"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{Body, Bytes, HttpBody};
    use http_body_util::BodyExt;
    use ldap_scim_core::memory::InMemoryDirectory;
    use std::convert::Infallible;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tower::ServiceExt;

    const TOKEN: &str = "token-de-test-durcissement";

    /// Application de production (vue SCIM + infra) avec des limites
    /// resserrées pour les tests.
    fn app(max_concurrency: usize, timeout: Duration, max_body: usize) -> Router {
        let metrics = Arc::new(crate::metrics::Metrics::new(Arc::new(
            ldap_scim_ldap::LdapMetrics::new(),
        )));
        let scim = harden_with(
            ldap_scim_scim::router(InMemoryDirectory::new(), TOKEN),
            max_concurrency,
            timeout,
            max_body,
        );
        crate::metrics::assemble(scim, metrics, crate::health::Readiness::none())
    }

    /// Corps qui n'arrive jamais : retient la requête dans l'extracteur.
    struct PendingBody;

    impl HttpBody for PendingBody {
        type Data = Bytes;
        type Error = Infallible;

        fn poll_frame(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
            Poll::Pending
        }
    }

    fn post_users(body: Body, content_length: Option<usize>) -> axum::http::Request<Body> {
        let mut builder = axum::http::Request::builder()
            .method("POST")
            .uri("/scim/v2/Users")
            .header("authorization", format!("Bearer {TOKEN}"))
            .header("content-type", "application/scim+json");
        if let Some(len) = content_length {
            builder = builder.header("content-length", len);
        }
        builder.body(body).unwrap()
    }

    fn get(uri: &str) -> axum::http::Request<Body> {
        axum::http::Request::builder()
            .uri(uri)
            .header("authorization", format!("Bearer {TOKEN}"))
            .body(Body::empty())
            .unwrap()
    }

    /// Vérifie le format d'erreur SCIM et rend le corps JSON.
    async fn scim_error_body(res: Response, status: u16) -> serde_json::Value {
        assert_eq!(res.status().as_u16(), status);
        assert_eq!(
            res.headers().get("content-type").unwrap(),
            "application/scim+json",
            "erreur au format SCIM"
        );
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["schemas"][0], ERROR_SCHEMA);
        assert_eq!(json["status"], status.to_string(), "status en chaîne");
        assert!(json["detail"].is_string());
        json
    }

    fn big_user(size: usize) -> String {
        let padding = "x".repeat(size);
        format!(
            r#"{{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"gros","displayName":"{padding}"}}"#
        )
    }

    #[tokio::test]
    async fn un_content_length_trop_grand_rend_413_scim_sans_lire_le_corps() {
        let app = app(8, Duration::from_secs(5), 1024);
        // Corps jamais envoyé : seule la longueur annoncée est jugée.
        let res = app
            .oneshot(post_users(Body::new(PendingBody), Some(1025)))
            .await
            .unwrap();
        scim_error_body(res, 413).await;
    }

    #[tokio::test]
    async fn un_corps_chunked_trop_long_rend_413_scim() {
        let app = app(8, Duration::from_secs(5), 1024);
        // Sans Content-Length : la limite tombe à la lecture du corps.
        let res = app
            .oneshot(post_users(Body::from(big_user(4096)), None))
            .await
            .unwrap();
        scim_error_body(res, 413).await;
    }

    #[tokio::test]
    async fn un_corps_sous_la_limite_passe() {
        let app = app(8, Duration::from_secs(5), 64 * 1024);
        let body = big_user(1000);
        let len = body.len();
        let res = app
            .oneshot(post_users(Body::from(body), Some(len)))
            .await
            .unwrap();
        assert_eq!(res.status(), 201);
    }

    #[tokio::test]
    async fn au_dela_de_la_concurrence_la_requete_est_delestee_en_503_scim() {
        let app = app(1, Duration::from_secs(30), 1024);
        // Une requête retenue indéfiniment occupe l'unique permis.
        let held = tokio::spawn(
            app.clone()
                .oneshot(post_users(Body::new(PendingBody), Some(10))),
        );
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let res = loop {
            let res = app.clone().oneshot(get("/scim/v2/Users")).await.unwrap();
            if res.status() == 503 || std::time::Instant::now() > deadline {
                break res;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        assert_eq!(
            res.headers().get("retry-after").unwrap(),
            "1",
            "délestage : Retry-After"
        );
        scim_error_body(res, 503).await;

        // Les sondes d'infrastructure échappent au délestage.
        for probe in ["/healthz", "/readyz", "/metrics"] {
            let res = app.clone().oneshot(get(probe)).await.unwrap();
            assert_eq!(res.status(), 200, "{probe} sous saturation");
        }

        // Le permis rendu, le service reprend.
        held.abort();
        let _ = held.await;
        let res = app.oneshot(get("/scim/v2/Users")).await.unwrap();
        assert_eq!(res.status(), 200, "permis rendu après la fin de la requête");
    }

    #[tokio::test]
    async fn une_requete_trop_longue_rend_504_scim() {
        let app = app(8, Duration::from_millis(200), 1024);
        let started = std::time::Instant::now();
        let res = app
            .oneshot(post_users(Body::new(PendingBody), Some(10)))
            .await
            .unwrap();
        let json = scim_error_body(res, 504).await;
        assert!(json["detail"].as_str().unwrap().contains("timeout"));
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[tokio::test]
    async fn la_requete_sans_token_reste_un_401_scim() {
        // Le durcissement n'altère pas l'authentification.
        let app = app(8, Duration::from_secs(5), 1024);
        let res = app
            .oneshot(
                axum::http::Request::builder()
                    .uri("/scim/v2/Users")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        scim_error_body(res, 401).await;
    }
}
