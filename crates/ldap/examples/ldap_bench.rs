//! Outil de benchmark LDAP : bind et recherche en charge (API synchrone).
//!
//! Usage :
//!   cargo run -p ldap_scim_ldap --example ldap_bench -- \
//!       --host ldap://127.0.0.1:1389 --mode bind \
//!       --dn uid=bench,ou=people,dc=example,dc=org --pw secret \
//!       --workers 8 --duration 10 --warmup 3
//!
//! Modes :
//! - bind      : boucle connexion + bind + unbind (coût de connexion inclus,
//!   comme dans la vraie vie des applications legacy) ;
//! - search    : un bind initial par worker, puis boucle de recherches
//!   (uid=<nom>) en scope sub sur la base — mesure le chemin recherche pur
//!   (égalité : chemin rapide indexé `get_user_by_user_name`) ;
//! - presence  : boucle de recherches (objectClass=inetOrgPerson) en scope
//!   sub sur la base (par défaut ou=people) — mesure le PARCOURS complet
//!   (attribut demandé : `--attr`, défaut `uid`). La réponse renvoie jusqu'à
//!   `max_results` entrées côté serveur : c'est OK, c'est le comportement
//!   mesuré ;
//! - substring : boucle de recherches (uid=<préfixe>*) en scope sub sur la
//!   base — avant pushdown c'est un parcours complet filtré en Rust, après
//!   un pushdown SQL indexé (`lower(user_name) LIKE 'abc%'`). Le préfixe
//!   cycle sur `--users` (`--users benchuser42:1` => (uid=benchuser42*)) ;
//!   un préfixe sans aucun match isole le coût du parcours lui-même.
//!
//! `--filter` (modes search et substring) remplace le filtre : `{u}` y vaut
//! le nom courant de `--users`, ex.
//! `--filter '(&(objectClass=inetOrgPerson)(uid={u}))'`. `--attrs a,b`
//! choisit les attributs demandés (défaut : celui de `--attr`).
//!
//! La latence (p50, p99, max) est celle de la fenêtre de mesure.
//!
//! `--warmup N` (secondes) : les N premières secondes sont ignorées du
//! débit — lisse le JIT/chauffe des comparatifs (le dénominateur est la
//! fenêtre de mesure, pas le temps total).

use ldap3::{LdapConn, Scope};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, PartialEq, Debug)]
enum Mode {
    Bind,
    Search,
    Presence,
    Substring,
}

#[derive(Clone)]
struct Args {
    host: String,
    mode: Mode,
    dn: String,
    pw: String,
    workers: usize,
    duration: Duration,
    /// Secondes de chauffe ignorées du débit (lissage JIT/OpenDJ).
    warmup: Duration,
    base: String,
    /// Noms cyclés en mode search (`benchuser:10000` => benchuser0..9999) ;
    /// préfixes cyclés en mode substring (`benchuser42:1` => (uid=benchuser42*)).
    users: Vec<String>,
    attr: String,
    /// Modèle de filtre (`{u}` = nom courant) ; `None` : filtre du mode.
    filter: Option<String>,
    /// Attributs demandés ; vide : `attr`.
    attrs: Vec<String>,
}

fn parse_args() -> Args {
    let mut args = Args {
        host: "ldap://127.0.0.1:1389".into(),
        mode: Mode::Bind,
        dn: String::new(),
        pw: String::new(),
        workers: 4,
        duration: Duration::from_secs(10),
        warmup: Duration::from_secs(0),
        base: "dc=example,dc=org".into(),
        users: vec![],
        attr: "uid".into(),
        filter: None,
        attrs: vec![],
    };
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--host" => args.host = it.next().expect("--host"),
            "--mode" => {
                args.mode = match it.next().expect("--mode").as_str() {
                    "bind" => Mode::Bind,
                    "search" => Mode::Search,
                    "presence" => Mode::Presence,
                    "substring" => Mode::Substring,
                    m => panic!("mode inconnu : {m}"),
                }
            }
            "--dn" => args.dn = it.next().expect("--dn"),
            "--pw" => args.pw = it.next().expect("--pw"),
            "--workers" => args.workers = it.next().expect("--workers").parse().unwrap(),
            "--duration" => {
                args.duration = Duration::from_secs(it.next().expect("--duration").parse().unwrap())
            }
            "--warmup" => {
                args.warmup = Duration::from_secs(it.next().expect("--warmup").parse().unwrap())
            }
            "--base" => args.base = it.next().expect("--base"),
            "--users" => {
                let spec = it.next().expect("--users");
                let (prefix, n) = spec.split_once(':').expect("prefix:count");
                args.users = (0..n.parse::<usize>().unwrap())
                    .map(|i| format!("{prefix}{i}"))
                    .collect();
            }
            "--attr" => args.attr = it.next().expect("--attr"),
            "--filter" => args.filter = Some(it.next().expect("--filter")),
            "--attrs" => {
                args.attrs = it
                    .next()
                    .expect("--attrs")
                    .split(',')
                    .map(String::from)
                    .collect()
            }
            _ => panic!("argument inconnu : {a}"),
        }
    }
    if args.users.is_empty() {
        args.users.push("benchuser0".into());
    }
    if args.attrs.is_empty() {
        args.attrs.push(args.attr.clone());
    }
    args
}

fn percentile(sorted: &[u32], p: f64) -> f64 {
    let rank = (sorted.len() as f64 * p).ceil() as usize;
    sorted
        .get(rank.saturating_sub(1))
        .map_or(0.0, |&us| f64::from(us) / 1000.0)
}

fn main() {
    let args = parse_args();
    let start = Instant::now();
    let measure_from = start + args.warmup;
    let deadline = measure_from + args.duration;

    let counter = Arc::new(AtomicU64::new(0));
    let errors = Arc::new(AtomicU64::new(0));

    // Latences en microsecondes, une liste par worker puis fusionnées.
    let latencies = std::sync::Mutex::new(Vec::<u32>::new());

    std::thread::scope(|scope| {
        let latencies = &latencies;
        for w in 0..args.workers {
            let args = args.clone();
            let counter = counter.clone();
            let errors = errors.clone();
            scope.spawn(move || {
                // Connexion longue durée pour les modes recherche (une par worker).
                let mut persistent = if args.mode != Mode::Bind {
                    match LdapConn::new(&args.host) {
                        Ok(mut ldap) => match ldap.simple_bind(&args.dn, &args.pw) {
                            Ok(r) if r.rc == 0 => Some(ldap),
                            _ => {
                                errors.fetch_add(1, Ordering::Relaxed);
                                None
                            }
                        },
                        Err(_) => {
                            errors.fetch_add(1, Ordering::Relaxed);
                            None
                        }
                    }
                } else {
                    None
                };

                let mut i: usize = w;
                let mut mine = Vec::new();
                loop {
                    if Instant::now() >= deadline {
                        break;
                    }
                    let sent = Instant::now();
                    let ok = match args.mode {
                        Mode::Bind => match LdapConn::new(&args.host) {
                            Ok(mut ldap) => {
                                let bound = ldap
                                    .simple_bind(&args.dn, &args.pw)
                                    .map(|r| r.success().is_ok())
                                    .unwrap_or(false);
                                let _ = ldap.unbind();
                                bound
                            }
                            Err(_) => false,
                        },
                        Mode::Search | Mode::Presence | Mode::Substring => {
                            let Some(ldap) = persistent.as_mut() else {
                                break; // bind initial raté : stop.
                            };
                            let user = &args.users[i % args.users.len()];
                            let filter = match (&args.filter, args.mode) {
                                (Some(model), _) => model.replace("{u}", user),
                                (None, Mode::Search) => format!("({}={})", args.attr, user),
                                (None, Mode::Presence) => "(objectClass=inetOrgPerson)".to_string(),
                                (None, Mode::Substring) => format!("({}={}*)", args.attr, user),
                                (None, Mode::Bind) => unreachable!(),
                            };
                            let attrs = args.attrs.clone();
                            match ldap.search(&args.base, Scope::Subtree, &filter, attrs) {
                                Ok(res) => {
                                    // rc 0 ou 4 (sizeLimitExceeded : troncature
                                    // légitime au max_results) = opération servie.
                                    res.1.rc == 0 || res.1.rc == 4
                                }
                                Err(_) => false,
                            }
                        }
                    };
                    // Fenêtre de mesure : la chauffe ne compte pas.
                    if Instant::now() >= measure_from {
                        mine.push(u32::try_from(sent.elapsed().as_micros()).unwrap_or(u32::MAX));
                        if ok {
                            counter.fetch_add(1, Ordering::Relaxed);
                        } else {
                            errors.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    i = i.wrapping_add(1);
                }
                latencies.lock().expect("latences").append(&mut mine);
            });
        }
    });

    let elapsed = measure_from.elapsed();
    let ops = counter.load(Ordering::Relaxed);
    let errs = errors.load(Ordering::Relaxed);
    let mut sorted = latencies.into_inner().expect("latences");
    sorted.sort_unstable();
    println!(
        "latence ms\tp50={:.2}\tp99={:.2}\tmax={:.2}",
        percentile(&sorted, 0.5),
        percentile(&sorted, 0.99),
        percentile(&sorted, 1.0)
    );
    println!(
        "{:?}\tworkers={}\twarmup={:.0}s\tsecondes={:.1}\topérations={}\terleurs={}\tdébit={:.0} op/s",
        args.mode,
        args.workers,
        args.warmup.as_secs_f64(),
        elapsed.as_secs_f64(),
        ops,
        errs,
        ops as f64 / elapsed.as_secs_f64()
    );
}
