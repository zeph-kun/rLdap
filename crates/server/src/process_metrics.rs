//! Métriques du processus et du runtime tokio, lues à chaque scrape.
//!
//! **Processus** (noms standard des collecteurs Prometheus, Linux
//! uniquement — lus dans `/proc/self`, aucun rendu ailleurs) :
//! `process_resident_memory_bytes`, `process_virtual_memory_bytes`,
//! `process_open_fds`, `process_max_fds`, `process_cpu_seconds_total`,
//! `process_threads`, `process_start_time_seconds`.
//!
//! **Runtime tokio** (API stable de `RuntimeMetrics`) :
//! `tokio_runtime_workers`, `tokio_runtime_alive_tasks`,
//! `tokio_runtime_global_queue_depth` et
//! `tokio_runtime_busy_seconds_total` (somme des workers). Une file
//! globale qui grossit ou des workers occupés en permanence signalent un
//! runtime saturé (argon2, parcours longs) avant que la latence ne le
//! montre.
//!
//! Coût : quelques lectures de fichiers `/proc` par scrape (toutes les
//! 15 s typiquement), rien sur le chemin des requêtes.

use std::fmt::Write as _;

/// Ajoute les métriques du processus et du runtime à l'exposition.
pub fn render(out: &mut String) {
    render_process(out);
    render_runtime(out);
}

/// Une gauge ou un compteur sans label : `# HELP`, `# TYPE`, valeur.
fn sample(out: &mut String, name: &str, kind: &str, help: &str, value: impl std::fmt::Display) {
    let _ = writeln!(out, "# HELP {name} {help}");
    let _ = writeln!(out, "# TYPE {name} {kind}");
    let _ = writeln!(out, "{name} {value}");
}

#[cfg(target_os = "linux")]
fn render_process(out: &mut String) {
    let Some(stats) = linux::read() else {
        return;
    };
    sample(
        out,
        "process_resident_memory_bytes",
        "gauge",
        "Mémoire résidente (RSS) en octets.",
        stats.resident_bytes,
    );
    sample(
        out,
        "process_virtual_memory_bytes",
        "gauge",
        "Mémoire virtuelle en octets.",
        stats.virtual_bytes,
    );
    sample(
        out,
        "process_cpu_seconds_total",
        "counter",
        "Temps CPU utilisateur et système consommé, en secondes.",
        stats.cpu_seconds,
    );
    sample(
        out,
        "process_threads",
        "gauge",
        "Nombre de threads du processus.",
        stats.threads,
    );
    if let Some(start) = stats.start_time_seconds {
        sample(
            out,
            "process_start_time_seconds",
            "gauge",
            "Démarrage du processus, en secondes depuis l'epoch Unix.",
            start,
        );
    }
    if let Some(fds) = stats.open_fds {
        sample(
            out,
            "process_open_fds",
            "gauge",
            "Descripteurs de fichiers ouverts.",
            fds,
        );
    }
    if let Some(max) = stats.max_fds {
        sample(
            out,
            "process_max_fds",
            "gauge",
            "Limite souple de descripteurs de fichiers (RLIMIT_NOFILE).",
            max,
        );
    }
}

/// Hors Linux : pas de `/proc`, rien à exposer (no-op assumé).
#[cfg(not(target_os = "linux"))]
fn render_process(_out: &mut String) {}

fn render_runtime(out: &mut String) {
    // Rendu appelé depuis un handler : le runtime courant existe. Hors
    // runtime (appel synchrone isolé), rien à exposer.
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        return;
    };
    let metrics = handle.metrics();
    sample(
        out,
        "tokio_runtime_workers",
        "gauge",
        "Threads workers du runtime tokio.",
        metrics.num_workers(),
    );
    sample(
        out,
        "tokio_runtime_alive_tasks",
        "gauge",
        "Tâches tokio vivantes (connexions, requêtes, tâches de fond).",
        metrics.num_alive_tasks(),
    );
    sample(
        out,
        "tokio_runtime_global_queue_depth",
        "gauge",
        "Tâches en attente dans la file globale du runtime tokio.",
        metrics.global_queue_depth(),
    );
    #[cfg(target_has_atomic = "64")]
    {
        let busy: f64 = (0..metrics.num_workers())
            .map(|worker| metrics.worker_total_busy_duration(worker).as_secs_f64())
            .sum();
        sample(
            out,
            "tokio_runtime_busy_seconds_total",
            "counter",
            "Temps cumulé passé par les workers tokio à exécuter des tâches, en secondes.",
            busy,
        );
    }
}

#[cfg(target_os = "linux")]
mod linux {
    //! Lecture de `/proc/self` : `stat` (CPU, threads, mémoire,
    //! démarrage), `fd` (descripteurs ouverts), `limits` (plafond).

    use std::sync::OnceLock;

    pub(super) struct Stats {
        pub resident_bytes: u64,
        pub virtual_bytes: u64,
        pub cpu_seconds: f64,
        pub threads: u64,
        pub start_time_seconds: Option<f64>,
        pub open_fds: Option<usize>,
        pub max_fds: Option<u64>,
    }

    /// Constantes du noyau, lues une fois : tics d'horloge par seconde
    /// (`USER_HZ`) et taille de page.
    fn clock_ticks_and_page_size() -> (f64, u64) {
        static CONSTANTS: OnceLock<(f64, u64)> = OnceLock::new();
        *CONSTANTS.get_or_init(|| {
            // SAFETY : sysconf est sans effet de bord, ses arguments sont
            // des constantes valides ; -1 (indisponible) est traité.
            let ticks = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
            let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
            (
                if ticks > 0 { ticks as f64 } else { 100.0 },
                if page > 0 { page as u64 } else { 4096 },
            )
        })
    }

    pub(super) fn read() -> Option<Stats> {
        let stat = std::fs::read_to_string("/proc/self/stat").ok()?;
        let (ticks, page_size) = clock_ticks_and_page_size();
        let parsed = parse_stat(&stat, ticks, page_size)?;
        let boot_time = std::fs::read_to_string("/proc/stat")
            .ok()
            .and_then(|s| parse_boot_time(&s));
        Some(Stats {
            resident_bytes: parsed.resident_bytes,
            virtual_bytes: parsed.virtual_bytes,
            cpu_seconds: parsed.cpu_seconds,
            threads: parsed.threads,
            start_time_seconds: boot_time.map(|boot| boot as f64 + parsed.start_ticks / ticks),
            open_fds: std::fs::read_dir("/proc/self/fd")
                .ok()
                .map(|dir| dir.count()),
            max_fds: std::fs::read_to_string("/proc/self/limits")
                .ok()
                .and_then(|s| parse_max_open_files(&s)),
        })
    }

    pub(super) struct ParsedStat {
        pub resident_bytes: u64,
        pub virtual_bytes: u64,
        pub cpu_seconds: f64,
        pub threads: u64,
        pub start_ticks: f64,
    }

    /// `/proc/self/stat` : le nom du processus (champ 2, entre
    /// parenthèses) peut contenir des espaces — on découpe après la
    /// DERNIÈRE parenthèse fermante. Champs (numérotés depuis 1, proc(5)) :
    /// 14 utime, 15 stime, 20 num_threads, 22 starttime, 23 vsize,
    /// 24 rss (en pages).
    pub(super) fn parse_stat(stat: &str, ticks: f64, page_size: u64) -> Option<ParsedStat> {
        let after = &stat[stat.rfind(')')? + 1..];
        let fields: Vec<&str> = after.split_whitespace().collect();
        // fields[0] est le champ 3 (state) : champ n => fields[n - 3].
        let field = |n: usize| fields.get(n - 3).and_then(|v| v.parse::<u64>().ok());
        Some(ParsedStat {
            cpu_seconds: (field(14)? + field(15)?) as f64 / ticks,
            threads: field(20)?,
            start_ticks: field(22)? as f64,
            virtual_bytes: field(23)?,
            resident_bytes: field(24)? * page_size,
        })
    }

    /// `btime` de `/proc/stat` : démarrage du système, secondes epoch.
    pub(super) fn parse_boot_time(stat: &str) -> Option<u64> {
        stat.lines()
            .find_map(|line| line.strip_prefix("btime "))
            .and_then(|v| v.trim().parse().ok())
    }

    /// Limite souple de « Max open files » dans `/proc/self/limits`.
    pub(super) fn parse_max_open_files(limits: &str) -> Option<u64> {
        limits
            .lines()
            .find_map(|line| line.strip_prefix("Max open files"))
            .and_then(|rest| rest.split_whitespace().next())
            .and_then(|soft| soft.parse().ok())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn le_runtime_est_expose() {
        let mut out = String::new();
        render(&mut out);
        assert!(
            out.contains("# TYPE tokio_runtime_workers gauge\n"),
            "{out}"
        );
        assert!(out.contains("tokio_runtime_alive_tasks "), "{out}");
        assert!(out.contains("tokio_runtime_global_queue_depth "), "{out}");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn le_processus_est_expose_sous_linux() {
        let mut out = String::new();
        render(&mut out);
        for name in [
            "process_resident_memory_bytes",
            "process_virtual_memory_bytes",
            "process_cpu_seconds_total",
            "process_threads",
            "process_start_time_seconds",
            "process_open_fds",
            "process_max_fds",
        ] {
            let value = out
                .lines()
                .find_map(|l| l.strip_prefix(&format!("{name} ")))
                .unwrap_or_else(|| panic!("{name} absent :\n{out}"));
            let value: f64 = value.parse().expect("valeur numérique");
            assert!(value >= 0.0, "{name} = {value}");
        }
        // Une RSS nulle trahirait une lecture ratée.
        let rss: f64 = out
            .lines()
            .find_map(|l| l.strip_prefix("process_resident_memory_bytes "))
            .unwrap()
            .parse()
            .unwrap();
        assert!(rss > 1_000_000.0, "RSS plausible : {rss}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn stat_avec_espaces_et_parentheses_dans_le_nom() {
        // Nom « a) b » : seule la dernière parenthèse délimite le nom.
        let stat = "42 (a) b) S 1 42 42 0 -1 4194560 100 0 0 0 250 50 0 0 20 0 7 0 \
                    1000 123456789 300 18446744073709551615";
        let parsed = linux::parse_stat(stat, 100.0, 4096).unwrap();
        assert_eq!(parsed.cpu_seconds, 3.0, "(250 + 50) tics / 100");
        assert_eq!(parsed.threads, 7);
        assert_eq!(parsed.start_ticks, 1000.0);
        assert_eq!(parsed.virtual_bytes, 123_456_789);
        assert_eq!(parsed.resident_bytes, 300 * 4096);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn limites_et_btime() {
        let limits = "Limit                     Soft Limit           Hard Limit           Units\n\
                      Max open files            1048576              1048576              files\n";
        assert_eq!(linux::parse_max_open_files(limits), Some(1_048_576));
        assert_eq!(
            linux::parse_boot_time("cpu  1 2 3\nbtime 1765000000\nprocesses 9\n"),
            Some(1_765_000_000)
        );
    }
}
