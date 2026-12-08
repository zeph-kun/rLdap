//! `ldap_scim_server healthcheck` : sonde HTTP locale de `/healthz`.
//!
//! Remplace `curl` dans l'image (HEALTHCHECK Docker) : une requête
//! HTTP/1.1 minimale sur la bibliothèque standard, sans runtime ni
//! dépendance externe. Sortie 0 si la réponse est un 200, 1 sinon
//! (connexion refusée, timeout, autre statut).
//!
//! L'adresse vient de `SCIM_BIND` (fichier ou environnement, comme le
//! serveur) ; une adresse d'écoute non spécifiée (`0.0.0.0`, `[::]`) est
//! remplacée par le loopback de la même famille. `--addr` l'impose,
//! `--path` change la cible (ex. `/readyz`).

use crate::config::Config;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::process::ExitCode;
use std::time::Duration;

/// Budget de chaque étape (connexion, écriture, lecture) : sous le
/// `--timeout=3s` du HEALTHCHECK de l'image.
pub const STEP_TIMEOUT: Duration = Duration::from_secs(2);

/// Options de la sous-commande.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// `--addr HÔTE:PORT` : cible explicite (défaut : `SCIM_BIND`).
    pub addr: Option<String>,
    /// `--path /chemin` : défaut `/healthz`.
    pub path: String,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            addr: None,
            path: "/healthz".to_string(),
        }
    }
}

impl Options {
    /// Analyse les arguments qui suivent `healthcheck`.
    pub fn parse(args: impl IntoIterator<Item = String>) -> Result<Self, String> {
        let mut options = Options::default();
        let mut args = args.into_iter();
        while let Some(flag) = args.next() {
            let mut value = || {
                args.next()
                    .ok_or_else(|| format!("{flag} attend une valeur"))
            };
            match flag.as_str() {
                "--addr" => options.addr = Some(value()?),
                "--path" => {
                    let path = value()?;
                    if !path.starts_with('/') {
                        return Err(format!("--path doit commencer par '/' : {path:?}"));
                    }
                    options.path = path;
                }
                other => return Err(format!("option inconnue pour healthcheck : {other:?}")),
            }
        }
        Ok(options)
    }
}

/// Exécute la sonde et rend le code de sortie (0 : sain, 1 : non sain).
pub fn run(options: &Options) -> ExitCode {
    let target = match &options.addr {
        Some(addr) => addr.clone(),
        None => match Config::load_unvalidated() {
            Ok(config) => config.scim_bind,
            Err(err) => {
                eprintln!("healthcheck : {err}");
                return ExitCode::FAILURE;
            }
        },
    };
    match probe(&target, &options.path, STEP_TIMEOUT) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("healthcheck : {target}{} : {err}", options.path);
            ExitCode::FAILURE
        }
    }
}

/// Adresse à sonder pour une adresse d'écoute : résolution, puis
/// loopback à la place d'une adresse non spécifiée.
pub fn local_target(bind: &str) -> Result<SocketAddr, String> {
    let addr = bind
        .to_socket_addrs()
        .map_err(|e| format!("adresse invalide {bind:?} : {e}"))?
        .next()
        .ok_or_else(|| format!("adresse sans résolution : {bind:?}"))?;
    let ip = match addr.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(ip) if ip.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        ip => ip,
    };
    Ok(SocketAddr::new(ip, addr.port()))
}

/// `GET path` en HTTP/1.1 sur `bind` : `Ok` si le statut est 200.
pub fn probe(bind: &str, path: &str, timeout: Duration) -> Result<(), String> {
    let addr = local_target(bind)?;
    let mut stream =
        TcpStream::connect_timeout(&addr, timeout).map_err(|e| format!("connexion : {e}"))?;
    stream
        .set_read_timeout(Some(timeout))
        .and_then(|()| stream.set_write_timeout(Some(timeout)))
        .map_err(|e| format!("socket : {e}"))?;
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {addr}\r\nUser-Agent: ldap_scim_server-healthcheck\r\n\
         Connection: close\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|e| format!("envoi : {e}"))?;
    // Seule la ligne de statut compte : « HTTP/1.1 200 OK ».
    let mut head = Vec::with_capacity(64);
    let mut chunk = [0u8; 64];
    while !head.windows(2).any(|w| w == b"\r\n") && head.len() < 1024 {
        let n = stream
            .read(&mut chunk)
            .map_err(|e| format!("lecture : {e}"))?;
        if n == 0 {
            break;
        }
        head.extend_from_slice(&chunk[..n]);
    }
    let status_line = String::from_utf8_lossy(&head);
    let status_line = status_line.lines().next().unwrap_or_default();
    let mut parts = status_line.split_whitespace();
    match (parts.next(), parts.next()) {
        (Some(version), Some("200")) if version.starts_with("HTTP/") => Ok(()),
        _ => Err(format!("réponse inattendue : {status_line:?}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adresse_non_specifiee_devient_loopback() {
        assert_eq!(
            local_target("0.0.0.0:8888").unwrap(),
            "127.0.0.1:8888".parse().unwrap()
        );
        assert_eq!(
            local_target("[::]:8888").unwrap(),
            "[::1]:8888".parse().unwrap()
        );
        assert_eq!(
            local_target("10.1.2.3:8888").unwrap(),
            "10.1.2.3:8888".parse().unwrap(),
            "une adresse explicite est gardée"
        );
        assert!(local_target("pas une adresse").is_err());
    }

    /// Serveur d'une seule réponse, sur port éphémère.
    fn one_shot_server(response: &'static str) -> SocketAddr {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            if let Ok((mut socket, _)) = listener.accept() {
                let mut buf = [0u8; 1024];
                let _ = socket.read(&mut buf);
                let _ = socket.write_all(response.as_bytes());
            }
        });
        addr
    }

    #[test]
    fn un_200_est_sain_tout_autre_statut_ne_l_est_pas() {
        let ok = one_shot_server("HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok");
        assert_eq!(probe(&ok.to_string(), "/healthz", STEP_TIMEOUT), Ok(()));

        let ko = one_shot_server("HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\n\r\n");
        assert!(probe(&ko.to_string(), "/healthz", STEP_TIMEOUT).is_err());

        let garbage = one_shot_server("pas du HTTP\r\n");
        assert!(probe(&garbage.to_string(), "/healthz", STEP_TIMEOUT).is_err());
    }

    #[test]
    fn un_port_ferme_n_est_pas_sain() {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        assert!(probe(&format!("127.0.0.1:{port}"), "/healthz", STEP_TIMEOUT).is_err());
    }
}
