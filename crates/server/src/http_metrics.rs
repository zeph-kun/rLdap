//! Histogramme de latence HTTP de la vue SCIM :
//! `http_request_duration_seconds{route,method,status_class}`.
//!
//! Cardinalité bornée par construction :
//! - `route` est le **gabarit** de la route (`/scim/v2/Users/{id}`), jamais
//!   le chemin brut — un id par série ferait exploser Prometheus ; une
//!   requête qui ne correspond à aucune route vaut `unmatched` ;
//! - `method` est ramenée à la liste des méthodes standard, `OTHER` sinon ;
//! - `status_class` vaut `1xx` à `5xx`.
//!
//! Chemin chaud : un verrou en lecture (non contendu) et trois
//! incréments atomiques `Relaxed`. Les séries naissent à la première
//! requête de leur combinaison (verrou en écriture, une fois).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::RwLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// Bornes supérieures des seaux, en secondes : de 0,5 ms (lecture servie
/// depuis la RAM) à 10 s (écriture lente, avant le timeout de 30 s).
pub const BUCKETS: [f64; 14] = [
    0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
];

/// Libellé des requêtes sans route correspondante (404 de repli).
pub const UNMATCHED_ROUTE: &str = "unmatched";

/// Méthode HTTP ramenée à un ensemble fermé (borne la cardinalité : une
/// méthode d'extension arbitraire ne crée pas de série).
pub fn method_label(method: &axum::http::Method) -> &'static str {
    use axum::http::Method;
    match *method {
        Method::GET => "GET",
        Method::POST => "POST",
        Method::PUT => "PUT",
        Method::PATCH => "PATCH",
        Method::DELETE => "DELETE",
        Method::HEAD => "HEAD",
        Method::OPTIONS => "OPTIONS",
        _ => "OTHER",
    }
}

/// Classe d'un code de statut (`2xx`, `4xx`...).
pub fn status_class(status: u16) -> &'static str {
    match status / 100 {
        1 => "1xx",
        2 => "2xx",
        3 => "3xx",
        4 => "4xx",
        _ => "5xx",
    }
}

/// Un histogramme : seaux NON cumulés (un seul incrément par
/// observation), cumulés au rendu.
#[derive(Default)]
struct Histogram {
    /// `BUCKETS.len()` seaux finis + le seau `+Inf`.
    buckets: [AtomicU64; BUCKETS.len() + 1],
    count: AtomicU64,
    sum_nanos: AtomicU64,
}

impl Histogram {
    fn observe(&self, elapsed: Duration) {
        let secs = elapsed.as_secs_f64();
        let index = BUCKETS
            .iter()
            .position(|bound| secs <= *bound)
            .unwrap_or(BUCKETS.len());
        self.buckets[index].fetch_add(1, Ordering::Relaxed);
        self.count.fetch_add(1, Ordering::Relaxed);
        let nanos = u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX);
        self.sum_nanos.fetch_add(nanos, Ordering::Relaxed);
    }
}

/// Séries d'une route : (méthode, classe de statut) -> histogramme.
type RouteSeries = BTreeMap<(&'static str, &'static str), Histogram>;

/// Famille `http_request_duration_seconds`.
#[derive(Default)]
pub struct HttpLatency {
    /// Gabarit de route -> séries. Deux niveaux pour chercher par `&str`
    /// sans allouer de clé sur le chemin chaud.
    series: RwLock<BTreeMap<String, RouteSeries>>,
}

impl HttpLatency {
    pub fn new() -> Self {
        Self::default()
    }

    /// Enregistre la durée d'une requête.
    pub fn observe(&self, route: &str, method: &'static str, status: u16, elapsed: Duration) {
        let key = (method, status_class(status));
        {
            let series = self.series.read().expect("verrou latence HTTP empoisonné");
            if let Some(histogram) = series.get(route).and_then(|r| r.get(&key)) {
                histogram.observe(elapsed);
                return;
            }
        }
        let mut series = self.series.write().expect("verrou latence HTTP empoisonné");
        series
            .entry(route.to_string())
            .or_default()
            .entry(key)
            .or_default()
            .observe(elapsed);
    }

    /// Rendu Prometheus (texte 0.0.4), séries triées.
    pub fn render(&self, out: &mut String) {
        out.push_str(
            "# HELP http_request_duration_seconds Latence des requêtes HTTP de la vue SCIM, \
             par gabarit de route.\n",
        );
        out.push_str("# TYPE http_request_duration_seconds histogram\n");
        let series = self.series.read().expect("verrou latence HTTP empoisonné");
        let flat = series.iter().flat_map(|(route, by_key)| {
            by_key
                .iter()
                .map(move |((method, class), h)| (route, method, class, h))
        });
        for (route, method, class, histogram) in flat {
            let labels = format!(
                "route=\"{}\",method=\"{method}\",status_class=\"{class}\"",
                escape_label(route)
            );
            let mut cumulative = 0u64;
            for (index, bound) in BUCKETS.iter().enumerate() {
                cumulative += histogram.buckets[index].load(Ordering::Relaxed);
                let _ = writeln!(
                    out,
                    "http_request_duration_seconds_bucket{{{labels},le=\"{bound}\"}} {cumulative}"
                );
            }
            cumulative += histogram.buckets[BUCKETS.len()].load(Ordering::Relaxed);
            let _ = writeln!(
                out,
                "http_request_duration_seconds_bucket{{{labels},le=\"+Inf\"}} {cumulative}"
            );
            let sum = histogram.sum_nanos.load(Ordering::Relaxed) as f64 / 1e9;
            let _ = writeln!(out, "http_request_duration_seconds_sum{{{labels}}} {sum}");
            let _ = writeln!(
                out,
                "http_request_duration_seconds_count{{{labels}}} {}",
                histogram.count.load(Ordering::Relaxed)
            );
        }
    }
}

/// Échappement d'une valeur de label (format texte Prometheus) : `\`,
/// `"` et saut de ligne.
fn escape_label(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn les_seaux_sont_cumules_au_rendu() {
        let latency = HttpLatency::new();
        let route = "/scim/v2/Users/{id}";
        latency.observe(route, "GET", 200, Duration::from_micros(300));
        latency.observe(route, "GET", 204, Duration::from_millis(3));
        latency.observe(route, "GET", 200, Duration::from_secs(60));
        let mut out = String::new();
        latency.render(&mut out);
        let labels = "route=\"/scim/v2/Users/{id}\",method=\"GET\",status_class=\"2xx\"";
        for (le, count) in [
            ("0.0005", 1),
            ("0.001", 1),
            ("0.005", 2),
            ("10", 2),
            ("+Inf", 3),
        ] {
            let line =
                format!("http_request_duration_seconds_bucket{{{labels},le=\"{le}\"}} {count}\n");
            assert!(out.contains(&line), "{line} absent de :\n{out}");
        }
        assert!(out.contains(&format!(
            "http_request_duration_seconds_count{{{labels}}} 3\n"
        )));
        assert!(out.contains(&format!(
            "http_request_duration_seconds_sum{{{labels}}} 60.0033\n"
        )));
    }

    #[test]
    fn methodes_et_statuts_sont_ramenes_a_des_ensembles_fermes() {
        let exotic = axum::http::Method::from_bytes(b"PROPFIND").unwrap();
        assert_eq!(method_label(&exotic), "OTHER");
        assert_eq!(method_label(&axum::http::Method::PATCH), "PATCH");
        assert_eq!(status_class(201), "2xx");
        assert_eq!(status_class(413), "4xx");
        assert_eq!(status_class(504), "5xx");
    }

    #[test]
    fn les_labels_sont_echappes() {
        assert_eq!(escape_label("a\"b\\c\nd"), "a\\\"b\\\\c\\nd");
    }
}
