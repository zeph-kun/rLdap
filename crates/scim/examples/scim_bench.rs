//! Outil de benchmark SCIM : recherches filtrées en charge (HTTP/1.1).
//!
//! Usage :
//!   SCIM_BEARER_TOKEN=… cargo run --release -p ldap_scim_scim --example scim_bench -- \
//!       --addr 127.0.0.1:8888 --resource Users \
//!       --filter 'userName eq "{u}" and active eq true' --users benchuser:10000 \
//!       --count 10 --workers 8 --duration 5 --warmup 2
//!
//! Chaque worker garde une connexion HTTP/1.1 (keep-alive) et boucle sur
//! `GET /scim/v2/<resource>?filter=…&count=…`. `{u}` vaut, à chaque
//! requête, le nom suivant de `--users` (`team:200` => team0..team199).
//! Une réponse compte si elle est en 200 ; la moyenne de `totalResults`
//! est affichée pour vérifier que le filtre trouve bien ce qu'on croit.
//!
//! Le client est volontairement minimal (aucune dépendance) : il exige
//! un `Content-Length`, ce que la vue SCIM envoie toujours.
//!
//! La latence (p50, p99, max) est celle de la fenêtre de mesure ; les
//! `--warmup` premières secondes sont ignorées.

use serde::Deserialize;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

#[derive(Clone)]
struct Args {
    addr: String,
    token: String,
    resource: String,
    filter: String,
    users: Vec<String>,
    count: u32,
    attributes: Option<String>,
    workers: usize,
    duration: Duration,
    warmup: Duration,
}

fn parse_args() -> Args {
    let mut args = Args {
        addr: "127.0.0.1:8888".into(),
        token: std::env::var("SCIM_BEARER_TOKEN").unwrap_or_default(),
        resource: "Users".into(),
        filter: "userName eq \"{u}\"".into(),
        users: vec![],
        count: 10,
        attributes: None,
        workers: 4,
        duration: Duration::from_secs(10),
        warmup: Duration::from_secs(0),
    };
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--addr" => args.addr = it.next().expect("--addr"),
            "--token" => args.token = it.next().expect("--token"),
            "--resource" => args.resource = it.next().expect("--resource"),
            "--filter" => args.filter = it.next().expect("--filter"),
            "--users" => {
                let spec = it.next().expect("--users");
                let (prefix, n) = spec.split_once(':').expect("prefix:count");
                args.users = (0..n.parse::<usize>().unwrap())
                    .map(|i| format!("{prefix}{i}"))
                    .collect();
            }
            "--count" => args.count = it.next().expect("--count").parse().unwrap(),
            "--attributes" => args.attributes = Some(it.next().expect("--attributes")),
            "--workers" => args.workers = it.next().expect("--workers").parse().unwrap(),
            "--duration" => {
                args.duration = Duration::from_secs(it.next().expect("--duration").parse().unwrap())
            }
            "--warmup" => {
                args.warmup = Duration::from_secs(it.next().expect("--warmup").parse().unwrap())
            }
            _ => panic!("argument inconnu : {a}"),
        }
    }
    assert!(
        !args.token.is_empty(),
        "token absent : --token ou SCIM_BEARER_TOKEN"
    );
    if args.users.is_empty() {
        args.users.push("benchuser0".into());
    }
    args
}

/// Encodage d'un composant de requête (RFC 3986 : tout sauf les non réservés).
fn encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 3);
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[derive(Deserialize)]
struct ListResponse {
    #[serde(rename = "totalResults")]
    total_results: u64,
}

/// Une connexion HTTP/1.1 persistante.
struct Conn {
    reader: BufReader<TcpStream>,
}

impl Conn {
    fn open(addr: &str) -> io::Result<Conn> {
        let stream = TcpStream::connect(addr)?;
        stream.set_nodelay(true)?;
        Ok(Conn {
            reader: BufReader::new(stream),
        })
    }

    /// GET ; rend le statut et le corps.
    fn get(&mut self, addr: &str, token: &str, path: &str) -> io::Result<(u16, Vec<u8>)> {
        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\n\
             Accept: application/scim+json\r\n\r\n"
        );
        self.reader.get_mut().write_all(request.as_bytes())?;
        let mut line = String::new();
        self.reader.read_line(&mut line)?;
        let status: u16 = line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| io::Error::other(format!("ligne de statut : {line:?}")))?;
        let mut length = None;
        loop {
            line.clear();
            if self.reader.read_line(&mut line)? == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            let header = line.trim_end();
            if header.is_empty() {
                break;
            }
            if let Some((name, value)) = header.split_once(':')
                && name.eq_ignore_ascii_case("content-length")
            {
                length = value.trim().parse::<usize>().ok();
            }
        }
        let length = length.ok_or_else(|| io::Error::other("Content-Length absent"))?;
        let mut body = vec![0; length];
        self.reader.read_exact(&mut body)?;
        Ok((status, body))
    }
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
    let results = Arc::new(AtomicU64::new(0));
    let latencies = std::sync::Mutex::new(Vec::<u32>::new());

    std::thread::scope(|scope| {
        let latencies = &latencies;
        for w in 0..args.workers {
            let args = args.clone();
            let counter = counter.clone();
            let errors = errors.clone();
            let results = results.clone();
            scope.spawn(move || {
                let mut conn = None;
                let mut i: usize = w;
                let mut mine = Vec::new();
                while Instant::now() < deadline {
                    let user = &args.users[i % args.users.len()];
                    let mut path = format!(
                        "/scim/v2/{}?count={}&filter={}",
                        args.resource,
                        args.count,
                        encode(&args.filter.replace("{u}", user))
                    );
                    if let Some(attributes) = &args.attributes {
                        path.push_str(&format!("&attributes={}", encode(attributes)));
                    }
                    let sent = Instant::now();
                    if conn.is_none() {
                        conn = Conn::open(&args.addr).ok();
                    }
                    let answer = match conn.as_mut() {
                        Some(c) => c.get(&args.addr, &args.token, &path),
                        None => Err(io::ErrorKind::ConnectionRefused.into()),
                    };
                    let total = match answer {
                        Ok((200, body)) => serde_json::from_slice::<ListResponse>(&body)
                            .ok()
                            .map(|r| r.total_results),
                        Ok(_) => None,
                        Err(_) => {
                            // Connexion perdue : on en rouvre une au tour suivant.
                            conn = None;
                            None
                        }
                    };
                    if Instant::now() >= measure_from {
                        mine.push(u32::try_from(sent.elapsed().as_micros()).unwrap_or(u32::MAX));
                        match total {
                            Some(n) => {
                                counter.fetch_add(1, Ordering::Relaxed);
                                results.fetch_add(n, Ordering::Relaxed);
                            }
                            None => {
                                errors.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                    if total.is_none() && conn.is_none() {
                        // Serveur absent : ne pas boucler à vide.
                        std::thread::sleep(Duration::from_millis(10));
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
        "{}\tworkers={}\twarmup={:.0}s\tsecondes={:.1}\topérations={}\terreurs={}\ttotalResults moyen={:.1}\tdébit={:.0} op/s",
        args.resource,
        args.workers,
        args.warmup.as_secs_f64(),
        elapsed.as_secs_f64(),
        ops,
        errs,
        results.load(Ordering::Relaxed) as f64 / ops.max(1) as f64,
        ops as f64 / elapsed.as_secs_f64()
    );
}
