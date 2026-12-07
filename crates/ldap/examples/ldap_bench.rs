//! Outil de benchmark LDAP : bind et recherche en charge (API synchrone).
//!
//! Usage :
//!   cargo run -p ldap_scim_ldap --example ldap_bench -- \
//!       --host ldap://127.0.0.1:1389 --mode bind \
//!       --dn uid=bench,ou=people,dc=example,dc=org --pw secret \
//!       --workers 8 --duration 10
//!
//! Modes :
//! - bind   : boucle connexion + bind + unbind (coût de connexion inclus,
//!   comme dans la vraie vie des applications legacy) ;
//! - search : un bind initial par worker, puis boucle de recherches
//!   (uid=<nom>) en scope sub sur la base — mesure le chemin recherche pur.

use ldap3::{LdapConn, Scope};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, PartialEq, Debug)]
enum Mode {
    Bind,
    Search,
}

#[derive(Clone)]
struct Args {
    host: String,
    mode: Mode,
    dn: String,
    pw: String,
    workers: usize,
    duration: Duration,
    base: String,
    /// Noms cyclés en mode search (`benchuser:10000` => benchuser0..9999).
    users: Vec<String>,
    attr: String,
}

fn parse_args() -> Args {
    let mut args = Args {
        host: "ldap://127.0.0.1:1389".into(),
        mode: Mode::Bind,
        dn: String::new(),
        pw: String::new(),
        workers: 4,
        duration: Duration::from_secs(10),
        base: "dc=example,dc=org".into(),
        users: vec![],
        attr: "uid".into(),
    };
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--host" => args.host = it.next().expect("--host"),
            "--mode" => {
                args.mode = match it.next().expect("--mode").as_str() {
                    "bind" => Mode::Bind,
                    "search" => Mode::Search,
                    m => panic!("mode inconnu : {m}"),
                }
            }
            "--dn" => args.dn = it.next().expect("--dn"),
            "--pw" => args.pw = it.next().expect("--pw"),
            "--workers" => args.workers = it.next().expect("--workers").parse().unwrap(),
            "--duration" => {
                args.duration =
                    Duration::from_secs(it.next().expect("--duration").parse().unwrap())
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
            _ => panic!("argument inconnu : {a}"),
        }
    }
    if args.users.is_empty() {
        args.users.push("benchuser0".into());
    }
    args
}

fn main() {
    let args = parse_args();
    let start = Instant::now();

    let counter = Arc::new(AtomicU64::new(0));
    let errors = Arc::new(AtomicU64::new(0));

    std::thread::scope(|scope| {
        for w in 0..args.workers {
            let args = args.clone();
            let counter = counter.clone();
            let errors = errors.clone();
            let deadline = start + args.duration;
            scope.spawn(move || {
                // Connexion longue durée pour le mode search (une par worker).
                let mut persistent = if args.mode == Mode::Search {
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
                loop {
                    if Instant::now() >= deadline {
                        break;
                    }
                    let ok = match args.mode {
                        Mode::Bind => {
                            match LdapConn::new(&args.host) {
                                Ok(mut ldap) => {
                                    let bound = ldap
                                        .simple_bind(&args.dn, &args.pw)
                                        .map(|r| r.success().is_ok())
                                        .unwrap_or(false);
                                    let _ = ldap.unbind();
                                    bound
                                }
                                Err(_) => false,
                            }
                        }
                        Mode::Search => {
                            let Some(ldap) = persistent.as_mut() else {
                                break; // bind initial raté : stop.
                            };
                            let user = &args.users[i % args.users.len()];
                            let filter = format!("({}={})", args.attr, user);
                            match ldap.search(&args.base, Scope::Subtree, &filter, &[&args.attr])
                            {
                                Ok(res) => res.success().is_ok(),
                                Err(_) => false,
                            }
                        }
                    };
                    if ok {
                        counter.fetch_add(1, Ordering::Relaxed);
                    } else {
                        errors.fetch_add(1, Ordering::Relaxed);
                    }
                    i = i.wrapping_add(1);
                }
            });
        }
    });

    let elapsed = start.elapsed();
    let ops = counter.load(Ordering::Relaxed);
    let errs = errors.load(Ordering::Relaxed);
    println!(
        "{:?}\tworkers={}\tsecondes={:.1}\topérations={}\terleurs={}\tdébit={:.0} op/s",
        args.mode,
        args.workers,
        elapsed.as_secs_f64(),
        ops,
        errs,
        ops as f64 / elapsed.as_secs_f64()
    );
}
