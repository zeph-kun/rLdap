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
//! Exploitation :
//! - `http_request_duration_seconds{route,method,status_class}` :
//!   histogramme de latence par gabarit de route
//!   ([`crate::http_metrics`]) ;
//! - métriques du processus (`/proc/self`, Linux) et du runtime tokio
//!   ([`crate::process_metrics`]) ;
//! - KDF des mots de passe (`password_kdf_operations_total{op}`) et
//!   écrivain d'audit des binds (`audit_records_*`,
//!   `audit_write_failures_total`), une fois branchés par
//!   [`Metrics::with_core`].
//!
//! Choix M6 documenté : `/metrics` n'est PAS protégé par le Bearer —
//! c'est un endpoint d'infrastructure, hors `/scim/v2`, destiné au
//! scraper Prometheus du réseau de supervision (l'exposer sur Internet
//! ne divulguerait que des compteurs, mais il ne doit quand même être
//! joignable que du réseau interne).

use crate::config::ScimHttpConfig;
use crate::health::Readiness;
use crate::http_metrics::{HttpLatency, UNMATCHED_ROUTE, method_label};
use axum::Router;
use axum::extract::{MatchedPath, Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use ldap_scim_core::Directory;
use ldap_scim_core::audit_sink::AuditSink;
use ldap_scim_core::cache::{CacheStats, CachedDirectory};
use ldap_scim_core::kdf::Kdf;
use ldap_scim_ldap::LdapMetrics;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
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
    /// Latence par gabarit de route (histogramme).
    http_latency: HttpLatency,
    /// KDF et écrivain d'audit du Core, lus au rendu.
    core: Option<(Kdf, AuditSink)>,
    /// Cache RAM et pool PostgreSQL, branchés une fois l'annuaire chargé
    /// (les métriques existent avant : la vue LDAP les reçoit à sa création).
    cache: OnceLock<CachedDirectory>,
    pool: OnceLock<sqlx::PgPool>,
}

impl Metrics {
    pub fn new(ldap: Arc<LdapMetrics>) -> Self {
        Self {
            ldap,
            started: Instant::now(),
            http: Mutex::new(BTreeMap::new()),
            total: AtomicU64::new(0),
            http_latency: HttpLatency::new(),
            core: None,
            cache: OnceLock::new(),
            pool: OnceLock::new(),
        }
    }

    /// Branche le cache RAM (taille, resyncs, événements NOTIFY). Sans
    /// effet au deuxième appel.
    pub fn attach_cache(&self, cache: CachedDirectory) {
        let _ = self.cache.set(cache);
    }

    /// Branche le pool PostgreSQL (occupation). Sans effet au deuxième appel.
    pub fn attach_pool(&self, pool: sqlx::PgPool) {
        let _ = self.pool.set(pool);
    }

    /// Branche les compteurs du Core (le binaire passe les handles qu'il
    /// donne aussi à son annuaire : les clones partagent les compteurs).
    pub fn with_core(mut self, kdf: Kdf, audit: AuditSink) -> Self {
        self.core = Some((kdf, audit));
        self
    }

    /// Enregistre la latence d'une requête de la vue SCIM (`route` : le
    /// gabarit, jamais le chemin brut).
    pub fn observe_http(
        &self,
        route: &str,
        method: &'static str,
        status_code: u16,
        elapsed: std::time::Duration,
    ) {
        self.http_latency
            .observe(route, method, status_code, elapsed);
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
        self.http_latency.render(&mut out);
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
        if let Some((kdf, audit)) = &self.core {
            render_core(&mut out, kdf, audit);
        }
        if let Some(cache) = self.cache.get() {
            render_cache(&mut out, &cache.stats());
        }
        if let Some(pool) = self.pool.get() {
            render_pool(&mut out, pool);
        }
        crate::process_metrics::render(&mut out);
        out
    }
}

/// Le cache RAM : taille, resyncs et événements NOTIFY. Un
/// `cache_last_sync_age_seconds` qui dépasse l'intervalle de resync (5 min)
/// signale un cache qui ne suit plus PostgreSQL.
fn render_cache(out: &mut String, stats: &CacheStats) {
    let family = |out: &mut String, name: &str, kind: &str, help: &str, rows: &[(&str, f64)]| {
        out.push_str(&format!("# HELP {name} {help}\n# TYPE {name} {kind}\n"));
        for (labels, value) in rows {
            out.push_str(&format!("{name}{labels} {value}\n"));
        }
    };
    family(
        out,
        "cache_entries",
        "gauge",
        "Entrées de l'annuaire en RAM.",
        &[
            ("{kind=\"users\"}", stats.users as f64),
            ("{kind=\"groups\"}", stats.groups as f64),
        ],
    );
    family(
        out,
        "cache_resyncs_total",
        "counter",
        "Resynchronisations réussies (incrémentales, ou snapshot complet).",
        &[
            ("{kind=\"incremental\"}", stats.resyncs_incremental as f64),
            ("{kind=\"full\"}", stats.resyncs_full as f64),
        ],
    );
    family(
        out,
        "cache_resync_failures_total",
        "counter",
        "Resynchronisations et rechargements échoués.",
        &[("", stats.resync_failures as f64)],
    );
    family(
        out,
        "cache_events_total",
        "counter",
        "Événements NOTIFY des autres instances.",
        &[
            ("{result=\"applied\"}", stats.events_applied as f64),
            ("{result=\"failed\"}", stats.events_failed as f64),
            ("{result=\"ignored\"}", stats.events_ignored as f64),
        ],
    );
    family(
        out,
        "cache_event_apply_seconds_sum",
        "counter",
        "Temps cumulé à relire et appliquer les événements appliqués.",
        &[("", stats.event_apply.as_secs_f64())],
    );
    family(
        out,
        "cache_listen_losses_total",
        "counter",
        "Coupures de la connexion LISTEN (chacune force un resync).",
        &[("", stats.listen_losses as f64)],
    );
    family(
        out,
        "cache_last_sync_age_seconds",
        "gauge",
        "Âge de la dernière synchronisation réussie avec PostgreSQL.",
        &[("", stats.last_sync_age.as_secs_f64())],
    );
}

/// Occupation du pool PostgreSQL : `in_use` proche de `max` signale des
/// requêtes qui attendent une connexion.
fn render_pool(out: &mut String, pool: &sqlx::PgPool) {
    let open = pool.size() as usize;
    let idle = pool.num_idle().min(open);
    out.push_str(
        "# HELP db_pool_connections Connexions du pool PostgreSQL.\n\
         # TYPE db_pool_connections gauge\n",
    );
    out.push_str(&format!(
        "db_pool_connections{{state=\"idle\"}} {idle}\n\
         db_pool_connections{{state=\"in_use\"}} {}\n",
        open - idle
    ));
    out.push_str(&format!(
        "# HELP db_pool_max_connections Taille maximale du pool PostgreSQL.\n\
         # TYPE db_pool_max_connections gauge\n\
         db_pool_max_connections {}\n",
        pool.options().get_max_connections()
    ));
}

/// Familles du Core : calculs argon2 et file d'audit des binds. Un
/// `audit_records_pending` qui monte signale PostgreSQL en retard.
fn render_core(out: &mut String, kdf: &Kdf, audit: &AuditSink) {
    let kdf = kdf.stats();
    out.push_str("# HELP password_kdf_operations_total Calculs argon2id exécutés.\n");
    out.push_str("# TYPE password_kdf_operations_total counter\n");
    out.push_str(&format!(
        "password_kdf_operations_total{{op=\"hash\"}} {}\n",
        kdf.hashes
    ));
    out.push_str(&format!(
        "password_kdf_operations_total{{op=\"verify\"}} {}\n",
        kdf.verifications
    ));
    let audit = audit.stats();
    for (name, kind, help, value) in [
        (
            "audit_records_enqueued_total",
            "counter",
            "Lignes d'audit acceptées par l'écrivain asynchrone.",
            audit.enqueued,
        ),
        (
            "audit_records_written_total",
            "counter",
            "Lignes d'audit écrites dans PostgreSQL.",
            audit.written,
        ),
        (
            "audit_records_rejected_total",
            "counter",
            "Lignes d'audit refusées définitivement par PostgreSQL.",
            audit.rejected,
        ),
        (
            "audit_write_failures_total",
            "counter",
            "Essais d'écriture d'audit échoués (réessais compris).",
            audit.failures,
        ),
        (
            "audit_records_pending",
            "gauge",
            "Lignes d'audit acceptées mais pas encore écrites.",
            audit.pending(),
        ),
    ] {
        out.push_str(&format!(
            "# HELP {name} {help}\n# TYPE {name} {kind}\n{name} {value}\n"
        ));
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
/// applicatif `http_requests_total` comme de l'histogramme de latence
/// (une probe toutes les 5 s ne doit pas polluer les métriques de la vue
/// SCIM).
const INFRA_ENDPOINTS: [&str; 3] = ["/metrics", "/healthz", "/readyz"];

/// Middleware d'observation : toute requête traitée par la vue SCIM
/// incrémente `http_requests_total` et alimente l'histogramme de latence
/// sous le gabarit de sa route ([`MatchedPath`], posé par axum avant les
/// couches de route). Les endpoints d'infrastructure
/// ([`INFRA_ENDPOINTS`]) sont exclus. La méthode est ramenée à un
/// ensemble fermé (cardinalité bornée).
async fn observe_http_requests(
    State(metrics): State<Arc<Metrics>>,
    req: Request,
    next: Next,
) -> Response {
    if INFRA_ENDPOINTS.contains(&req.uri().path()) {
        return next.run(req).await;
    }
    let method = method_label(req.method());
    let route = req.extensions().get::<MatchedPath>().cloned();
    let started = Instant::now();
    let response = next.run(req).await;
    let status = response.status().as_u16();
    metrics.record_http(method, status);
    metrics.observe_http(
        route.as_ref().map_or(UNMATCHED_ROUTE, MatchedPath::as_str),
        method,
        status,
        started.elapsed(),
    );
    response
}

/// Options de l'application HTTP du binaire (exploitation).
#[derive(Clone, Default)]
pub struct HttpOptions {
    /// Limites de la vue SCIM (délestage, taille de corps, timeout).
    pub limits: ScimHttpConfig,
    /// Vérifications de `/readyz` (aucune par défaut : toujours prête).
    pub readiness: Readiness,
    /// Tokens SCIM nommés `(nom, secret)` : le nom est l'acteur d'audit.
    pub named_tokens: Vec<(String, String)>,
}

/// Application HTTP complète du binaire : vue SCIM (protégée par le
/// Bearer, préfixe `/scim/v2`) + endpoints d'infrastructure, avec les
/// options par défaut ([`HttpOptions`]).
pub fn http_app<D: Directory + 'static>(
    dir: D,
    bearer_token: &str,
    metrics: Arc<Metrics>,
) -> Router {
    http_app_with(dir, bearer_token, metrics, HttpOptions::default())
}

/// [`http_app`] avec des options explicites : le binaire y passe les
/// limites de sa configuration et la readiness branchée sur son pool.
pub fn http_app_with<D: Directory + 'static>(
    dir: D,
    bearer_token: &str,
    metrics: Arc<Metrics>,
    options: HttpOptions,
) -> Router {
    let router = ldap_scim_scim::router_with_named_tokens(dir, bearer_token, &options.named_tokens);
    let scim = crate::hardening::harden(router, &options.limits);
    assemble(scim, metrics, options.readiness)
}

/// Assemble la vue SCIM (déjà durcie) et les endpoints d'infrastructure
/// (`/metrics`, `/healthz`, `/readyz`, hors durcissement : une instance
/// saturée répond encore à ses sondes).
///
/// Le middleware d'observation englobe le tout mais n'observe que la vue
/// SCIM ; il est posé EN DEHORS du durcissement, pour compter aussi les
/// 413, 503 et 504 qu'il produit. Le contrôle Bearer reste celui de la
/// vue SCIM (les endpoints d'infrastructure en sont exclus par
/// construction, ils vivent hors de son router).
pub(crate) fn assemble(scim: Router, metrics: Arc<Metrics>, readiness: Readiness) -> Router {
    let infra_routes = Router::new()
        .route("/metrics", get(metrics_handler))
        .route("/healthz", get(healthz))
        .with_state(Arc::clone(&metrics))
        .merge(crate::health::routes(readiness));
    scim.merge(infra_routes)
        .layer(axum::middleware::from_fn_with_state(
            metrics,
            observe_http_requests,
        ))
}

#[cfg(test)]
mod exploitation_tests {
    use super::*;
    #[tokio::test]
    async fn le_rendu_du_cache_et_du_pool() {
        let stats = CacheStats {
            users: 12,
            groups: 3,
            resyncs_incremental: 4,
            events_applied: 7,
            last_sync_age: std::time::Duration::from_secs(9),
            ..Default::default()
        };
        let mut out = String::new();
        render_cache(&mut out, &stats);
        for line in [
            "cache_entries{kind=\"users\"} 12",
            "cache_entries{kind=\"groups\"} 3",
            "cache_resyncs_total{kind=\"incremental\"} 4",
            "cache_resyncs_total{kind=\"full\"} 0",
            "cache_resync_failures_total 0",
            "cache_events_total{result=\"applied\"} 7",
            "cache_last_sync_age_seconds 9",
            "# TYPE cache_entries gauge",
        ] {
            assert!(out.lines().any(|l| l == line), "{line} manque :\n{out}");
        }

        // Pool paresseux : aucune connexion, rien n'est écrit.
        let pool = sqlx::PgPool::connect_lazy("postgres://x:x@127.0.0.1:1/x").unwrap();
        let mut out = String::new();
        render_pool(&mut out, &pool);
        assert!(
            out.contains("db_pool_connections{state=\"in_use\"} 0"),
            "{out}"
        );
        assert!(out.contains("db_pool_max_connections 10"), "{out}");
    }

    use axum::body::Body;
    use http_body_util::BodyExt;
    use ldap_scim_core::memory::InMemoryDirectory;
    use tower::ServiceExt;

    const TOKEN: &str = "token-de-test-exploitation";

    fn request(method: &str, uri: &str) -> axum::http::Request<Body> {
        axum::http::Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", format!("Bearer {TOKEN}"))
            .body(Body::empty())
            .unwrap()
    }

    async fn scrape(app: &Router) -> String {
        let res = app
            .clone()
            .oneshot(request("GET", "/metrics"))
            .await
            .unwrap();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    #[tokio::test]
    async fn metrics_expose_histogramme_http_processus_et_runtime() {
        let metrics = Arc::new(Metrics::new(Arc::new(LdapMetrics::new())));
        let app = http_app(InMemoryDirectory::new(), TOKEN, Arc::clone(&metrics));

        // Deux ids différents : UNE série (le gabarit), jamais le chemin.
        for id in [
            "11111111-1111-1111-1111-111111111111",
            "22222222-2222-2222-2222-222222222222",
        ] {
            let res = app
                .clone()
                .oneshot(request("GET", &format!("/scim/v2/Users/{id}")))
                .await
                .unwrap();
            assert_eq!(res.status(), 404);
        }
        let res = app
            .clone()
            .oneshot(request("GET", "/scim/v2/Users"))
            .await
            .unwrap();
        assert_eq!(res.status(), 200);
        // Route inconnue et méthode exotique : libellés bornés.
        let res = app
            .clone()
            .oneshot(request("PROPFIND", "/nimporte/quoi/42"))
            .await
            .unwrap();
        assert_eq!(res.status(), 404);
        // Les sondes ne sont pas observées.
        for probe in ["/healthz", "/readyz"] {
            app.clone().oneshot(request("GET", probe)).await.unwrap();
        }

        let body = scrape(&app).await;
        assert!(body.contains("# TYPE http_request_duration_seconds histogram\n"));
        assert!(body.contains(
            "http_request_duration_seconds_count{route=\"/scim/v2/Users/{id}\",\
             method=\"GET\",status_class=\"4xx\"} 2\n"
        ));
        assert!(body.contains(
            "http_request_duration_seconds_bucket{route=\"/scim/v2/Users\",\
             method=\"GET\",status_class=\"2xx\",le=\"+Inf\"} 1\n"
        ));
        assert!(body.contains(
            "http_request_duration_seconds_count{route=\"unmatched\",\
             method=\"OTHER\",status_class=\"4xx\"} 1\n"
        ));
        assert!(
            !body.contains("1111-1111"),
            "aucun chemin brut dans les labels"
        );
        assert!(!body.contains("route=\"/healthz\"") && !body.contains("route=\"/readyz\""));
        assert!(
            body.contains(
                "http_requests_total{view=\"scim\",method=\"OTHER\",status_code=\"404\"} 1"
            ),
            "le compteur borne aussi la méthode : {body}"
        );

        // Runtime tokio (toutes plateformes) et processus (Linux).
        assert!(body.contains("# TYPE tokio_runtime_workers gauge\n"));
        assert!(body.contains("tokio_runtime_alive_tasks "));
        assert!(body.contains("tokio_runtime_global_queue_depth "));
        #[cfg(target_os = "linux")]
        for name in [
            "process_resident_memory_bytes",
            "process_virtual_memory_bytes",
            "process_open_fds",
            "process_max_fds",
            "process_cpu_seconds_total",
            "process_threads",
        ] {
            assert!(
                body.contains(&format!("\n{name} ")),
                "{name} absent :\n{body}"
            );
        }
    }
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
    use ldap_scim_ldap::{LdapConfig, ScriptedSource, serve_scripted};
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

    /// Les compteurs du Core suivent les handles partagés ; sans
    /// branchement, leurs familles sont absentes.
    #[tokio::test]
    async fn metrics_expose_le_kdf_et_l_audit_du_core() {
        let bare = Metrics::new(Arc::new(LdapMetrics::new()));
        assert!(!bare.render().contains("password_kdf_"));

        let kdf = Kdf::new(Default::default()).unwrap();
        // Pool paresseux : aucune connexion, rien n'est écrit.
        let pool = sqlx::PgPool::connect_lazy("postgres://x:x@127.0.0.1:1/x").unwrap();
        let audit = AuditSink::new(pool, Default::default());
        let metrics = Metrics::new(Arc::new(LdapMetrics::new())).with_core(kdf.clone(), audit);
        kdf.hash("un mot de passe").await.unwrap();

        let body = metrics.render();
        assert!(body.contains("password_kdf_operations_total{op=\"hash\"} 1\n"));
        assert!(body.contains("password_kdf_operations_total{op=\"verify\"} 0\n"));
        assert!(body.contains("# TYPE audit_records_pending gauge\naudit_records_pending 0\n"));
        assert!(body.contains("audit_write_failures_total 0\n"));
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
        let server = serve_scripted(
            Arc::new(InMemoryDirectory::new()),
            ScriptedSource::new(),
            cfg,
        )
        .await
        .expect("serveur LDAP sur port éphémère");
        let addr = server.addr();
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
