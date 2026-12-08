//! Métriques de la vue LDAP (M6, enrichies en P2 « exploitation »).
//!
//! Hook additif : la vue incrémente des compteurs lock-free (atomiques,
//! `Relaxed` : ce sont des statistiques, pas des barrières), le serveur
//! principal les expose sur `/metrics`. `None` par défaut dans
//! [`LdapConfig`](crate::LdapConfig) : rien n'est tenu tant que le hook
//! n'est pas injecté.
//!
//! Familles :
//! - `ldap_binds_total{result}` et `ldap_connections_total` (M6, rendues
//!   par le serveur principal) ;
//! - rendues ici par [`LdapMetrics::render_prometheus`] :
//!   `ldap_operation_duration_seconds{op}` (histogramme : bind, search,
//!   compare, extended ; seaux de 50 µs à 5 s), `ldap_operations_in_flight`,
//!   `ldap_connections_active`, `ldap_connections_refused_total`,
//!   `ldap_bind_lockouts_total{scope}` et `ldap_bind_locked_total`.

use crate::bind_lockout::LockScope;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::Duration;

/// Bornes supérieures des seaux de latence (secondes, rendu Prometheus)
/// et leur valeur en nanosecondes (comparaison sans flottant sur le
/// chemin chaud). De 50 µs (une recherche servie depuis la RAM) à 5 s
/// (une recherche coupée par `LDAP_MAX_SEARCH_SECS`).
const BUCKETS: [(&str, u64); 16] = [
    ("0.00005", 50_000),
    ("0.0001", 100_000),
    ("0.00025", 250_000),
    ("0.0005", 500_000),
    ("0.001", 1_000_000),
    ("0.0025", 2_500_000),
    ("0.005", 5_000_000),
    ("0.01", 10_000_000),
    ("0.025", 25_000_000),
    ("0.05", 50_000_000),
    ("0.1", 100_000_000),
    ("0.25", 250_000_000),
    ("0.5", 500_000_000),
    ("1", 1_000_000_000),
    ("2.5", 2_500_000_000),
    ("5", 5_000_000_000),
];

/// Opérations mesurées par l'histogramme de latence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OpKind {
    Bind,
    Search,
    Compare,
    Extended,
}

impl OpKind {
    const ALL: [OpKind; 4] = [
        OpKind::Bind,
        OpKind::Search,
        OpKind::Compare,
        OpKind::Extended,
    ];

    fn label(self) -> &'static str {
        match self {
            OpKind::Bind => "bind",
            OpKind::Search => "search",
            OpKind::Compare => "compare",
            OpKind::Extended => "extended",
        }
    }
}

/// Histogramme lock-free : un compteur par seau (non cumulé ; le rendu
/// cumule) plus un seau de débordement (`+Inf`), et la somme en
/// nanosecondes. Le total se déduit des seaux : une seule écriture
/// atomique contendue de moins par observation.
#[derive(Debug, Default)]
struct Histogram {
    buckets: [AtomicU64; BUCKETS.len() + 1],
    sum_ns: AtomicU64,
}

impl Histogram {
    fn observe(&self, elapsed: Duration) {
        let ns = u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX);
        let slot = BUCKETS
            .iter()
            .position(|(_, bound)| ns <= *bound)
            .unwrap_or(BUCKETS.len());
        self.buckets[slot].fetch_add(1, Ordering::Relaxed);
        self.sum_ns.fetch_add(ns, Ordering::Relaxed);
    }
}

/// Compteurs et jauges de la vue LDAP, partagés par les listeners PLAIN
/// et LDAPS d'un même processus.
#[derive(Debug, Default)]
pub struct LdapMetrics {
    binds_success: AtomicU64,
    binds_failure: AtomicU64,
    connections: AtomicU64,
    connections_active: AtomicI64,
    connections_refused: AtomicU64,
    ops_in_flight: AtomicI64,
    lockouts_source: AtomicU64,
    lockouts_account: AtomicU64,
    locked_rejections: AtomicU64,
    latency: [Histogram; OpKind::ALL.len()],
}

impl LdapMetrics {
    pub fn new() -> Self {
        Self::default()
    }

    /// Binds simples aboutis (utilisateur ou compte readonly).
    pub fn binds_success(&self) -> u64 {
        self.binds_success.load(Ordering::Relaxed)
    }

    /// Binds simples refusés (identifiants erronés, compte inactif, mot de
    /// passe vide, anonyme... : toute tentative de bind simple qui n'a pas
    /// abouti).
    pub fn binds_failure(&self) -> u64 {
        self.binds_failure.load(Ordering::Relaxed)
    }

    /// Connexions TCP acceptées et servies (PLAIN ou LDAPS) ; les
    /// connexions refusées au-delà du plafond n'y figurent pas.
    pub fn connections(&self) -> u64 {
        self.connections.load(Ordering::Relaxed)
    }

    /// Connexions ouvertes en ce moment (jauge).
    pub fn connections_active(&self) -> i64 {
        self.connections_active.load(Ordering::Relaxed)
    }

    /// Connexions refusées : plafond `LDAP_MAX_CONNECTIONS` atteint.
    pub fn connections_refused(&self) -> u64 {
        self.connections_refused.load(Ordering::Relaxed)
    }

    /// Opérations en cours de traitement, toutes connexions (jauge).
    pub fn operations_in_flight(&self) -> i64 {
        self.ops_in_flight.load(Ordering::Relaxed)
    }

    pub(crate) fn record_bind(&self, success: bool) {
        if success {
            self.binds_success.fetch_add(1, Ordering::Relaxed);
        } else {
            self.binds_failure.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(crate) fn record_connection(&self) {
        self.connections.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn connection_opened(&self) {
        self.connections_active.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn connection_closed(&self) {
        self.connections_active.fetch_sub(1, Ordering::Relaxed);
    }

    pub(crate) fn record_refused(&self) {
        self.connections_refused.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn ops_started(&self, n: i64) {
        self.ops_in_flight.fetch_add(n, Ordering::Relaxed);
    }

    pub(crate) fn ops_ended(&self, n: i64) {
        self.ops_in_flight.fetch_sub(n, Ordering::Relaxed);
    }

    pub(crate) fn record_lockout(&self, scope: LockScope) {
        match scope {
            LockScope::Source => &self.lockouts_source,
            LockScope::Account => &self.lockouts_account,
        }
        .fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_locked_rejection(&self) {
        self.locked_rejections.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn observe(&self, kind: OpKind, elapsed: Duration) {
        self.latency[kind as usize].observe(elapsed);
    }

    /// Rendu Prometheus (texte 0.0.4) des familles tenues par la vue
    /// LDAP depuis P2, ajouté à la suite de `out` : une ligne `# HELP` et
    /// une ligne `# TYPE` par famille, échantillons dans un ordre stable.
    /// Les familles M6 (`ldap_binds_total`, `ldap_connections_total`)
    /// restent rendues par le serveur principal.
    pub fn render_prometheus(&self, out: &mut String) {
        // `write!` dans une String ne peut pas échouer.
        out.push_str(
            "# HELP ldap_operation_duration_seconds Latence de traitement des opérations LDAP \
             (de la requête lue à la réponse encodée).\n",
        );
        out.push_str("# TYPE ldap_operation_duration_seconds histogram\n");
        for kind in OpKind::ALL {
            let h = &self.latency[kind as usize];
            let op = kind.label();
            let mut cumulative = 0u64;
            for (i, (le, _)) in BUCKETS.iter().enumerate() {
                cumulative += h.buckets[i].load(Ordering::Relaxed);
                let _ = writeln!(
                    out,
                    "ldap_operation_duration_seconds_bucket{{op=\"{op}\",le=\"{le}\"}} {cumulative}"
                );
            }
            cumulative += h.buckets[BUCKETS.len()].load(Ordering::Relaxed);
            let _ = writeln!(
                out,
                "ldap_operation_duration_seconds_bucket{{op=\"{op}\",le=\"+Inf\"}} {cumulative}"
            );
            let sum = h.sum_ns.load(Ordering::Relaxed) as f64 / 1e9;
            let _ = writeln!(
                out,
                "ldap_operation_duration_seconds_sum{{op=\"{op}\"}} {sum}"
            );
            let _ = writeln!(
                out,
                "ldap_operation_duration_seconds_count{{op=\"{op}\"}} {cumulative}"
            );
        }
        let _ = write!(
            out,
            "# HELP ldap_operations_in_flight Opérations LDAP en cours de traitement.\n\
             # TYPE ldap_operations_in_flight gauge\n\
             ldap_operations_in_flight {}\n\
             # HELP ldap_connections_active Connexions LDAP ouvertes (PLAIN et LDAPS).\n\
             # TYPE ldap_connections_active gauge\n\
             ldap_connections_active {}\n\
             # HELP ldap_connections_refused_total Connexions LDAP refusées (plafond LDAP_MAX_CONNECTIONS).\n\
             # TYPE ldap_connections_refused_total counter\n\
             ldap_connections_refused_total {}\n\
             # HELP ldap_bind_lockouts_total Verrous de bind déclenchés, par palier (source ou compte).\n\
             # TYPE ldap_bind_lockouts_total counter\n\
             ldap_bind_lockouts_total{{scope=\"source\"}} {}\n\
             ldap_bind_lockouts_total{{scope=\"account\"}} {}\n\
             # HELP ldap_bind_locked_total Binds rejetés parce que le compte était verrouillé.\n\
             # TYPE ldap_bind_locked_total counter\n\
             ldap_bind_locked_total {}\n",
            self.operations_in_flight(),
            self.connections_active(),
            self.connections_refused(),
            self.lockouts_source.load(Ordering::Relaxed),
            self.lockouts_account.load(Ordering::Relaxed),
            self.locked_rejections.load(Ordering::Relaxed),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn histogramme_cumule_et_deborde_en_inf() {
        let m = LdapMetrics::new();
        m.observe(OpKind::Search, Duration::from_micros(40)); // ≤ 50 µs
        m.observe(OpKind::Search, Duration::from_micros(50)); // borne incluse
        m.observe(OpKind::Search, Duration::from_millis(3)); // ≤ 5 ms
        m.observe(OpKind::Search, Duration::from_secs(9)); // +Inf
        m.observe(OpKind::Bind, Duration::from_millis(30));
        let mut out = String::new();
        m.render_prometheus(&mut out);
        for line in [
            "# TYPE ldap_operation_duration_seconds histogram",
            "ldap_operation_duration_seconds_bucket{op=\"search\",le=\"0.00005\"} 2",
            "ldap_operation_duration_seconds_bucket{op=\"search\",le=\"0.0025\"} 2",
            "ldap_operation_duration_seconds_bucket{op=\"search\",le=\"0.005\"} 3",
            "ldap_operation_duration_seconds_bucket{op=\"search\",le=\"5\"} 3",
            "ldap_operation_duration_seconds_bucket{op=\"search\",le=\"+Inf\"} 4",
            "ldap_operation_duration_seconds_count{op=\"search\"} 4",
            "ldap_operation_duration_seconds_bucket{op=\"bind\",le=\"0.025\"} 0",
            "ldap_operation_duration_seconds_bucket{op=\"bind\",le=\"0.05\"} 1",
            "ldap_operation_duration_seconds_count{op=\"compare\"} 0",
            "ldap_operation_duration_seconds_count{op=\"extended\"} 0",
        ] {
            assert!(
                out.lines().any(|l| l == line),
                "ligne absente : {line}\n{out}"
            );
        }
        let sum = out
            .lines()
            .find_map(|l| l.strip_prefix("ldap_operation_duration_seconds_sum{op=\"search\"} "))
            .expect("somme search")
            .parse::<f64>()
            .unwrap();
        assert!((sum - 9.00309).abs() < 1e-9, "somme : {sum}");
    }

    #[test]
    fn jauges_et_compteurs() {
        let m = LdapMetrics::new();
        m.connection_opened();
        m.connection_opened();
        m.connection_closed();
        m.record_refused();
        m.ops_started(3);
        m.ops_ended(1);
        m.record_lockout(LockScope::Source);
        m.record_lockout(LockScope::Account);
        m.record_lockout(LockScope::Account);
        m.record_locked_rejection();
        let mut out = String::new();
        m.render_prometheus(&mut out);
        for line in [
            "ldap_operations_in_flight 2",
            "ldap_connections_active 1",
            "ldap_connections_refused_total 1",
            "ldap_bind_lockouts_total{scope=\"source\"} 1",
            "ldap_bind_lockouts_total{scope=\"account\"} 2",
            "ldap_bind_locked_total 1",
            "# TYPE ldap_connections_active gauge",
            "# TYPE ldap_connections_refused_total counter",
        ] {
            assert!(
                out.lines().any(|l| l == line),
                "ligne absente : {line}\n{out}"
            );
        }
        // Une ligne HELP et une ligne TYPE par famille, jamais de doublon.
        let types = out.lines().filter(|l| l.starts_with("# TYPE")).count();
        let helps = out.lines().filter(|l| l.starts_with("# HELP")).count();
        assert_eq!(types, 6);
        assert_eq!(helps, 6);
    }
}
