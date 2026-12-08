//! Readiness du binaire : `GET /readyz`.
//!
//! `/healthz` (dans `metrics.rs`, contrat A4 figé) reste la **liveness** :
//! le processus vit et sert HTTP, sans jamais toucher la base. `/readyz`
//! dit si l'instance doit **recevoir du trafic** ; il répond 200 seulement
//! si les deux conditions suivantes tiennent :
//!
//! 1. PostgreSQL répond à `SELECT 1` en moins d'une seconde
//!    ([`PG_TIMEOUT`]) ;
//! 2. la [`FreshnessSource`] branchée au câblage dit le cache à jour.
//!
//! Sinon 503 : le load-balancer (ou Kubernetes) retire l'instance de la
//! rotation sans la redémarrer. Le corps détaille chaque vérification
//! sans aucun secret ni message d'erreur brut (le détail part dans les
//! logs).
//!
//! La source de fraîcheur est un seam : aujourd'hui le binaire branche
//! [`AlwaysFresh`] (PostgreSQL seul fait foi) ; quand le cache exposera
//! l'âge de sa dernière synchro, le câblage passera une fermeture du type
//! `move || if cache.sync_age() < max { UpToDate } else { Stale(..) }`
//! sans toucher à ce module.
//!
//! Conséquence assumée : PostgreSQL injoignable rend **toutes** les
//! instances non prêtes, même si l'index RAM pourrait encore servir les
//! lectures. C'est le contrat demandé (une instance qui ne peut plus
//! écrire ni se synchroniser sort de la rotation).

use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde::Serialize;
use sqlx::PgPool;
use std::sync::Arc;
use std::time::Duration;

/// Délai maximal accordé à `SELECT 1` (acquisition de connexion
/// comprise) : au-delà, l'instance est déclarée non prête.
pub const PG_TIMEOUT: Duration = Duration::from_secs(1);

/// Verdict d'une source de fraîcheur du cache.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Freshness {
    /// Le cache reflète l'état de PostgreSQL (aux délais de synchro près).
    UpToDate,
    /// Le cache est périmé : la raison part dans le corps de `/readyz`
    /// (pas de secret, ex. « dernière synchro il y a 412 s »).
    Stale(String),
}

/// Source de fraîcheur du cache, branchée au câblage du binaire.
///
/// Appelée à chaque `/readyz` : elle doit être bon marché (lecture d'un
/// horodatage atomique, typiquement), jamais bloquante.
pub trait FreshnessSource: Send + Sync + 'static {
    fn freshness(&self) -> Freshness;
}

/// Toute fermeture `Fn() -> Freshness` est une source.
impl<F> FreshnessSource for F
where
    F: Fn() -> Freshness + Send + Sync + 'static,
{
    fn freshness(&self) -> Freshness {
        self()
    }
}

/// Source par défaut : le cache est toujours déclaré à jour (PostgreSQL
/// seul fait foi tant que le cache n'expose pas son âge de synchro).
pub struct AlwaysFresh;

impl FreshnessSource for AlwaysFresh {
    fn freshness(&self) -> Freshness {
        Freshness::UpToDate
    }
}

/// Vérifications de `/readyz`. `Clone` bon marché (pool et `Arc`).
#[derive(Clone)]
pub struct Readiness {
    pg: Option<PgPool>,
    pg_timeout: Duration,
    freshness: Arc<dyn FreshnessSource>,
}

impl Default for Readiness {
    fn default() -> Self {
        Self::none()
    }
}

impl Readiness {
    /// Aucune dépendance : toujours prête (vues en mémoire, tests).
    pub fn none() -> Self {
        Self {
            pg: None,
            pg_timeout: PG_TIMEOUT,
            freshness: Arc::new(AlwaysFresh),
        }
    }

    /// Vérifie PostgreSQL par `SELECT 1` sur le pool du binaire (cache
    /// déclaré frais tant qu'aucune source n'est branchée).
    pub fn postgres(pool: PgPool) -> Self {
        Self {
            pg: Some(pool),
            ..Self::none()
        }
    }

    /// Branche la source de fraîcheur du cache.
    pub fn with_freshness(mut self, source: impl FreshnessSource) -> Self {
        self.freshness = Arc::new(source);
        self
    }

    /// Délai accordé à `SELECT 1` (défaut [`PG_TIMEOUT`]).
    pub fn with_pg_timeout(mut self, timeout: Duration) -> Self {
        self.pg_timeout = timeout;
        self
    }

    /// Exécute les vérifications et rend le rapport.
    pub async fn check(&self) -> ReadinessReport {
        let postgres = match &self.pg {
            None => "skipped".to_string(),
            Some(pool) => {
                let ping = sqlx::query("SELECT 1").execute(pool);
                match tokio::time::timeout(self.pg_timeout, ping).await {
                    Ok(Ok(_)) => "ok".to_string(),
                    Ok(Err(err)) => {
                        tracing::warn!(error = %err, "readyz : PostgreSQL en erreur");
                        "error".to_string()
                    }
                    Err(_) => {
                        tracing::warn!(
                            timeout = ?self.pg_timeout,
                            "readyz : PostgreSQL ne répond pas à temps"
                        );
                        "timeout".to_string()
                    }
                }
            }
        };
        let cache = match self.freshness.freshness() {
            Freshness::UpToDate => "ok".to_string(),
            Freshness::Stale(reason) => {
                tracing::warn!(%reason, "readyz : cache périmé");
                format!("stale: {reason}")
            }
        };
        let ready = matches!(postgres.as_str(), "ok" | "skipped") && cache == "ok";
        ReadinessReport {
            status: if ready { "ready" } else { "unavailable" },
            checks: Checks { postgres, cache },
        }
    }
}

/// Corps de `/readyz`.
#[derive(Debug, Serialize)]
pub struct ReadinessReport {
    /// `ready` ou `unavailable`.
    pub status: &'static str,
    pub checks: Checks,
}

/// Résultat de chaque vérification : `ok`, `skipped` (non branchée),
/// `error`, `timeout` ou `stale: <raison>`.
#[derive(Debug, Serialize)]
pub struct Checks {
    pub postgres: String,
    pub cache: String,
}

impl ReadinessReport {
    pub fn is_ready(&self) -> bool {
        self.status == "ready"
    }
}

/// `GET /readyz` : 200 si prête, 503 sinon. Sans authentification
/// (endpoint d'infrastructure, comme `/healthz` et `/metrics`).
async fn readyz(State(readiness): State<Readiness>) -> Response {
    let report = readiness.check().await;
    let status = if report.is_ready() {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (status, axum::Json(report)).into_response()
}

/// Route `/readyz`, à fusionner dans l'application HTTP du binaire.
pub fn routes(readiness: Readiness) -> Router {
    Router::new()
        .route("/readyz", get(readyz))
        .with_state(readiness)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use http_body_util::BodyExt;
    use sqlx::postgres::PgPoolOptions;
    use tower::ServiceExt;

    async fn get_readyz(readiness: Readiness) -> (u16, serde_json::Value) {
        let res = routes(readiness)
            .oneshot(
                axum::http::Request::builder()
                    .uri("/readyz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = res.status().as_u16();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&bytes).expect("corps JSON"))
    }

    /// Un port local fermé : on réserve un port éphémère puis on le
    /// relâche (connexion refusée immédiatement).
    fn closed_port() -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    }

    #[tokio::test]
    async fn sans_dependance_readyz_repond_200() {
        let (status, body) = get_readyz(Readiness::none()).await;
        assert_eq!(status, 200);
        assert_eq!(body["status"], "ready");
        assert_eq!(body["checks"]["postgres"], "skipped");
        assert_eq!(body["checks"]["cache"], "ok");
    }

    #[tokio::test]
    async fn postgres_injoignable_rend_503() {
        let url = format!(
            "postgresql://factice:factice@127.0.0.1:{}/factice",
            closed_port()
        );
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect_lazy(&url)
            .unwrap();
        let started = std::time::Instant::now();
        let (status, body) = get_readyz(Readiness::postgres(pool)).await;
        assert_eq!(status, 503, "PostgreSQL injoignable => non prête");
        assert_eq!(body["status"], "unavailable");
        assert!(
            matches!(
                body["checks"]["postgres"].as_str(),
                Some("error" | "timeout")
            ),
            "{body}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "la sonde reste bornée (1 s) : {:?}",
            started.elapsed()
        );
        // Aucun détail brut (hôte, port, message sqlx) dans le corps.
        assert!(!body.to_string().contains("127.0.0.1"), "{body}");
    }

    #[tokio::test]
    async fn postgres_muet_rend_503_au_bout_du_timeout() {
        // Un « serveur » qui accepte la connexion TCP et ne répond jamais :
        // seule la borne de temps de la sonde peut conclure.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mute = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((socket, _)) = listener.accept().await {
                held.push(socket);
            }
        });
        let url = format!("postgresql://factice:factice@127.0.0.1:{port}/factice");
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect_lazy(&url)
            .unwrap();
        let readiness = Readiness::postgres(pool).with_pg_timeout(Duration::from_millis(200));
        let started = std::time::Instant::now();
        let (status, body) = get_readyz(readiness).await;
        assert_eq!(status, 503);
        assert_eq!(body["checks"]["postgres"], "timeout", "{body}");
        assert!(started.elapsed() < Duration::from_secs(2));
        mute.abort();
    }

    #[tokio::test]
    async fn une_source_de_fraicheur_perimee_rend_503() {
        let readiness = Readiness::none()
            .with_freshness(|| Freshness::Stale("dernière synchro il y a 412 s".into()));
        let (status, body) = get_readyz(readiness).await;
        assert_eq!(status, 503);
        assert_eq!(body["status"], "unavailable");
        assert_eq!(
            body["checks"]["cache"],
            "stale: dernière synchro il y a 412 s"
        );
    }

    #[tokio::test]
    async fn la_source_de_fraicheur_est_consultee_a_chaque_sonde() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let fresh = Arc::new(AtomicBool::new(true));
        let flag = Arc::clone(&fresh);
        let readiness = Readiness::none().with_freshness(move || {
            if flag.load(Ordering::Relaxed) {
                Freshness::UpToDate
            } else {
                Freshness::Stale("synchro perdue".into())
            }
        });
        assert_eq!(get_readyz(readiness.clone()).await.0, 200);
        fresh.store(false, Ordering::Relaxed);
        assert_eq!(get_readyz(readiness.clone()).await.0, 503);
        fresh.store(true, Ordering::Relaxed);
        assert_eq!(get_readyz(readiness).await.0, 200);
    }
}
