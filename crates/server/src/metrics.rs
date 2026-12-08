//! Métriques Prometheus (M6) : exposition texte sur `GET /metrics`.
//!
//! Compteurs :
//! - `http_requests_total{view="scim",method,status_code}` : requêtes
//!   traitées par la vue SCIM (middleware axum posé dans
//!   [`http_app`] ; `/metrics` lui-même n'est pas compté) ;
//! - `ldap_binds_total{result="success"|"failure"}` et
//!   `ldap_connections_total` : lus depuis le hook
//!   [`LdapMetrics`](ldap_scim_ldap::LdapMetrics) injecté dans la vue
//!   LDAP ;
//! - `process_uptime_seconds` : uptime du processus (gauge).
//!
//! Choix M6 documenté : `/metrics` n'est PAS protégé par le Bearer —
//! c'est un endpoint d'infrastructure, hors `/scim/v2`, destiné au
//! scraper Prometheus du réseau de supervision (l'exposer sur Internet
//! ne divulguerait que des compteurs, mais il ne doit quand même être
//! joignable que du réseau interne).
//!
//! Les métriques de process plus fines (mémoire, CPU) sont hors du
//! périmètre M6 : elles exigent des sondes système spécifiques par OS.

use axum::Router;
use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use ldap_scim_core::Directory;
use ldap_scim_ldap::LdapMetrics;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

/// Content-Type de l'exposition Prometheus (spécification texte 0.0.4).
pub const CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// État des compteurs du serveur. Le compteur HTTP est un `BTreeMap`
/// sous mutex : les clés (méthode, code) sont peu nombreuses, le rendu
/// doit être trié pour que Prometheus scrute un diff stable ; les
/// compteurs LDAP sont lock-free côté vue LDAP (atomiques).
pub struct Metrics {
    ldap: Arc<LdapMetrics>,
    started: Instant,
    /// (méthode, code de statut) -> nombre de requêtes SCIM.
    http: Mutex<BTreeMap<(String, u16), u64>>,
    /// Incrémentation totale : exposée même avant tout rendu.
    total: AtomicU64,
}

impl Metrics {
    pub fn new(ldap: Arc<LdapMetrics>) -> Self {
        Self {
            ldap,
            started: Instant::now(),
            http: Mutex::new(BTreeMap::new()),
            total: AtomicU64::new(0),
        }
    }

    /// Compte une requête HTTP de la vue SCIM.
    pub fn record_http(&self, method: &str, status_code: u16) {
        self.total.fetch_add(1, Ordering::Relaxed);
        let key = (method.to_string(), status_code);
        let mut map = self.http.lock().expect("verrou métriques HTTP empoisonné");
        *map.entry(key).or_insert(0) += 1;
    }

    /// Uptime du processus en secondes (gauge).
    pub fn uptime_seconds(&self) -> u64 {
        self.started.elapsed().as_secs()
    }

    /// Rendu au format d'exposition Prometheus (texte 0.0.4) :
    /// une ligne `# HELP` et une ligne `# TYPE` par famille, puis les
    /// échantillons triés par labels (BTreeMap) pour un diff stable.
    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str("# HELP http_requests_total Requêtes HTTP traitées par la vue SCIM.\n");
        out.push_str("# TYPE http_requests_total counter\n");
        for ((method, status), count) in self.http.lock().expect("verrou métriques").iter() {
            out.push_str(&format!(
                "http_requests_total{{view=\"scim\",method=\"{method}\",status_code=\"{status}\"}} {count}\n"
            ));
        }
        out.push_str("# HELP ldap_binds_total Binds LDAP (readonly et utilisateurs).\n");
        out.push_str("# TYPE ldap_binds_total counter\n");
        out.push_str(&format!(
            "ldap_binds_total{{result=\"success\"}} {}\n",
            self.ldap.binds_success()
        ));
        out.push_str(&format!(
            "ldap_binds_total{{result=\"failure\"}} {}\n",
            self.ldap.binds_failure()
        ));
        out.push_str("# HELP ldap_connections_total Connexions TCP acceptées par la vue LDAP.\n");
        out.push_str("# TYPE ldap_connections_total counter\n");
        out.push_str(&format!(
            "ldap_connections_total {}\n",
            self.ldap.connections()
        ));
        // P2 : histogrammes de latence et jauges de session, rendus par la vue LDAP.
        self.ldap.render_prometheus(&mut out);
        out.push_str("# HELP process_uptime_seconds Uptime du processus en secondes.\n");
        out.push_str("# TYPE process_uptime_seconds gauge\n");
        out.push_str(&format!(
            "process_uptime_seconds {}\n",
            self.uptime_seconds()
        ));
        out
    }
}

/// `GET /metrics` : exposition texte, sans authentification (voir le
/// commentaire du module).
async fn metrics_handler(State(metrics): State<Arc<Metrics>>) -> Response {
    // Header : nom standard `content-type`, valeur = exposition 0.0.4.
    (
        [(axum::http::header::CONTENT_TYPE, CONTENT_TYPE)],
        metrics.render(),
    )
        .into_response()
}

// ------------------------------------------------------- A4 : santé ------

/// Corps de `GET /healthz` : le contrat des probes docker/k8s est
/// figé (A4) — 200 + ces trois champs, rien d'autre.
#[derive(serde::Serialize)]
struct Health {
    status: &'static str,
    uptime_secs: u64,
    version: &'static str,
}

/// `GET /healthz` : SANS authentification (probe de démarrage/liveness :
/// elle doit réussir avant tout secret échangé, et sans les divulguer —
/// seul l'état du processus apparaît).
async fn healthz(State(metrics): State<Arc<Metrics>>) -> axum::Json<Health> {
    axum::Json(Health {
        status: "ok",
        uptime_secs: metrics.uptime_seconds(),
        version: env!("CARGO_PKG_VERSION"),
    })
}

/// Endpoints d'infrastructure : servis SANS Bearer et exclus du compteur
/// applicatif `http_requests_total` (une probe toutes les 5 s ne doit pas
/// polluer les métriques de la vue SCIM).
const INFRA_ENDPOINTS: [&str; 2] = ["/metrics", "/healthz"];

/// Middleware compteur : toute requête traitée par la vue SCIM incrémente
/// `http_requests_total`. Les endpoints d'infrastructure
/// ([`INFRA_ENDPOINTS`]) sont exclus.
async fn count_http_requests(
    State(metrics): State<Arc<Metrics>>,
    req: Request,
    next: Next,
) -> Response {
    let is_infra = INFRA_ENDPOINTS.contains(&req.uri().path());
    let method = req.method().as_str().to_string();
    let response = next.run(req).await;
    if !is_infra {
        metrics.record_http(&method, response.status().as_u16());
    }
    response
}

/// Application HTTP complète du binaire : vue SCIM (protégée par le
/// Bearer, préfixe `/scim/v2`) + endpoint `/metrics`.
///
/// Le middleware compteur englobe le tout mais ne compte que la vue
/// SCIM ; le contrôle Bearer reste celui de la vue SCIM (`/metrics` en
/// est exclu par construction, il vit hors de son router).
pub fn http_app<D: Directory + 'static>(
    dir: D,
    bearer_token: &str,
    metrics: Arc<Metrics>,
) -> Router {
    let scim = ldap_scim_scim::router(dir, bearer_token);
    let infra_routes = Router::new()
        .route("/metrics", get(metrics_handler))
        .route("/healthz", get(healthz))
        .with_state(Arc::clone(&metrics));
    scim.merge(infra_routes)
        .layer(axum::middleware::from_fn_with_state(
            metrics,
            count_http_requests,
        ))
}

// ---------------------------------------------------------------------------
// Tests : format d'exposition, compteur HTTP via l'app réelle, et un bind
// LDAP réel qui doit se refléter dans /metrics (readonly : aucun accès à
// une base n'est nécessaire).
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use http_body_util::BodyExt;
    use ldap_scim_core::memory::InMemoryDirectory;
    use ldap_scim_ldap::{LdapConfig, serve};
    use ldap3::LdapConnAsync;
    use tower::ServiceExt;

    const TOKEN: &str = "token-de-test-metrics";
    const RO_DN: &str = "cn=readonly,dc=example,dc=org";
    const RO_PW: &str = "ro-pw-metrics";

    fn app(metrics: Arc<Metrics>) -> Router {
        http_app(InMemoryDirectory::new(), TOKEN, metrics)
    }

    async fn body(res: Response) -> String {
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    #[tokio::test]
    async fn metrics_est_accessible_sans_bearer_au_format_prometheus() {
        let metrics = Arc::new(Metrics::new(Arc::new(LdapMetrics::new())));
        metrics.record_http("GET", 200);
        metrics.record_http("GET", 200);
        metrics.record_http("POST", 409);

        let res = app(Arc::clone(&metrics))
            .oneshot(
                axum::http::Request::builder()
                    .uri("/metrics")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), 200, "pas de Bearer requis sur /metrics");
        assert_eq!(
            res.headers().get(axum::http::header::CONTENT_TYPE).unwrap(),
            CONTENT_TYPE,
            "Content-Type de l'exposition Prometheus"
        );
        let body = body(res).await;
        assert!(body.contains("# TYPE http_requests_total counter"));
        assert!(
            body.contains(
                "http_requests_total{view=\"scim\",method=\"GET\",status_code=\"200\"} 2"
            )
        );
        assert!(
            body.contains(
                "http_requests_total{view=\"scim\",method=\"POST\",status_code=\"409\"} 1"
            )
        );
        assert!(body.contains("ldap_binds_total{result=\"success\"} 0"));
        assert!(body.contains("ldap_binds_total{result=\"failure\"} 0"));
        assert!(body.contains("ldap_connections_total 0"));
        assert!(body.contains("# TYPE process_uptime_seconds gauge"));
        assert!(body.contains("process_uptime_seconds 0"));
    }

    #[tokio::test]
    async fn une_requete_scim_sans_token_compte_un_401() {
        let metrics = Arc::new(Metrics::new(Arc::new(LdapMetrics::new())));
        let res = app(Arc::clone(&metrics))
            .oneshot(
                axum::http::Request::builder()
                    .uri("/scim/v2/Users")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), 401, "Bearer exigé sur la vue SCIM");
        let res = app(Arc::clone(&metrics))
            .oneshot(
                axum::http::Request::builder()
                    .uri("/metrics")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = body(res).await;
        assert!(
            body.contains(
                "http_requests_total{view=\"scim\",method=\"GET\",status_code=\"401\"} 1"
            )
        );
    }

    #[tokio::test]
    async fn requetes_scim_et_bind_ldap_apparaissent_dans_metrics() {
        let ldap_metrics = Arc::new(LdapMetrics::new());
        let metrics = Arc::new(Metrics::new(Arc::clone(&ldap_metrics)));
        let app = app(Arc::clone(&metrics));

        // Une requête SCIM authentifiée (vue en mémoire, liste vide).
        let res = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri("/scim/v2/Users")
                    .header("authorization", format!("Bearer {TOKEN}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), 200);

        // Un bind LDAP readonly réel contre un serveur de test : le hook
        // métriques injecté dans LdapConfig doit l'enregistrer.
        let cfg = LdapConfig {
            bind: "127.0.0.1:0".parse().unwrap(),
            readonly_password: RO_PW.to_string(),
            metrics: Some(Arc::clone(&ldap_metrics)),
            ..LdapConfig::default()
        };
        let addr = serve(Arc::new(InMemoryDirectory::new()), cfg)
            .await
            .expect("serveur LDAP sur port éphémère");
        let (conn, mut ldap) = LdapConnAsync::new(&format!("ldap://{addr}"))
            .await
            .expect("connexion au serveur LDAP de test");
        ldap3::drive!(conn);
        ldap.simple_bind(RO_DN, RO_PW)
            .await
            .expect("bind")
            .success()
            .expect("bind readonly");

        // /metrics expose maintenant les deux familles incrémentées.
        let res = app
            .oneshot(
                axum::http::Request::builder()
                    .uri("/metrics")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = body(res).await;
        assert!(
            body.contains(
                "http_requests_total{view=\"scim\",method=\"GET\",status_code=\"200\"} 1"
            )
        );
        assert!(body.contains("ldap_binds_total{result=\"success\"} 1"));
        assert!(body.contains("ldap_connections_total 1"));
    }

    // ------------------------------------------------------------- /healthz

    /// Décodage JSON du corps de /healthz.
    async fn healthz_json(res: Response) -> serde_json::Value {
        let text = body(res).await;
        serde_json::from_str(&text).expect("corps JSON")
    }

    #[tokio::test]
    async fn healthz_repond_200_sans_bearer_au_format_des_probes() {
        let metrics = Arc::new(Metrics::new(Arc::new(LdapMetrics::new())));
        let res = app(Arc::clone(&metrics))
            .oneshot(
                axum::http::Request::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        // Probe docker/k8s : pas de Bearer, réponse immédiate.
        assert_eq!(res.status(), 200, "/healthz est SANS authentification");
        let health = healthz_json(res).await;
        assert_eq!(health["status"], "ok");
        assert!(
            health["uptime_secs"].is_u64(),
            "uptime_secs est un entier : {health}"
        );
        assert_eq!(health["version"], env!("CARGO_PKG_VERSION"));
    }

    #[tokio::test]
    async fn healthz_nest_pas_comptee_dans_http_requests_total() {
        let metrics = Arc::new(Metrics::new(Arc::new(LdapMetrics::new())));
        // Deux probes, puis une vraie requête SCIM (401 : sans token).
        for _ in 0..2 {
            app(Arc::clone(&metrics))
                .oneshot(
                    axum::http::Request::builder()
                        .uri("/healthz")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
        }
        let res = app(Arc::clone(&metrics))
            .oneshot(
                axum::http::Request::builder()
                    .uri("/scim/v2/Users")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), 401);
        let res = app(Arc::clone(&metrics))
            .oneshot(
                axum::http::Request::builder()
                    .uri("/metrics")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = body(res).await;
        // Seule la requête SCIM est comptée : les probes ne polluent pas
        // le compteur applicatif.
        assert!(
            body.contains(
                "http_requests_total{view=\"scim\",method=\"GET\",status_code=\"401\"} 1"
            )
        );
        assert!(
            !body.contains("status_code=\"200\""),
            "aucune requête 200 SCIM n'a eu lieu : {body}"
        );
    }
}
