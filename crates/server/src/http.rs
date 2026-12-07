//! A4 : service HTTP de la vue SCIM avec arrêt gracieux.
//!
//! Le binaire passe ici, pas devant `axum::serve` nu : c'est ce module
//! qui garantit le contrat d'exploitation — SIGTERM reçu par `main` =>
//! plus aucune acceptation, les requêtes en cours se terminent, la
//! future de service retourne (la deadline globale de 10 s reste dans
//! `main`, qui entoure l'attente d'un `select!`).

use axum::Router;
use std::io;
use tokio::net::TcpListener;
use tokio::sync::watch;

/// Sert l'application jusqu'à ce que `shutdown` passe à `true` : arrêt
/// gracieux axum — le listener cesse d'accepter, les réponses en vol
/// partent, puis la fonction retourne.
pub async fn serve_http(
    listener: TcpListener,
    app: Router,
    shutdown: watch::Receiver<bool>,
) -> io::Result<()> {
    axum::serve(listener, app)
        .with_graceful_shutdown(wait_for(shutdown))
        .await
        .map_err(io::Error::other)
}

/// Attend que le canal d'arrêt passe à `true`. Un émetteur disparu
/// (processus qui se replie) vaut « arrêt » : jamais de service zombie.
async fn wait_for(mut shutdown: watch::Receiver<bool>) {
    while !*shutdown.borrow_and_update() {
        if shutdown.changed().await.is_err() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ldap_scim_ldap::LdapMetrics;
    use ldap_scim_core::memory::InMemoryDirectory;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    /// Un serveur réel de la lib (app de production : /healthz sans
    /// auth), sur port éphémère — pas de mock, le seam est le réseau.
    async fn started() -> (
        tokio::task::JoinHandle<io::Result<()>>,
        watch::Sender<bool>,
        std::net::SocketAddr,
    ) {
        let metrics = Arc::new(crate::metrics::Metrics::new(Arc::new(
            LdapMetrics::new(),
        )));
        let app = crate::metrics::http_app(
            InMemoryDirectory::new(),
            "token-de-test",
            metrics,
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = watch::channel(false);
        let handle = tokio::spawn(serve_http(listener, app, rx));
        (handle, tx, addr)
    }

    /// Requête HTTP/1.1 brute (aucun client HTTP en dépendance) : renvoie
    /// la réponse entière (Connection: close).
    async fn raw_get(addr: std::net::SocketAddr, target: &str) -> String {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(
                format!("GET {target} HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
        let mut buf = String::new();
        stream.read_to_string(&mut buf).await.unwrap();
        buf
    }

    #[tokio::test]
    async fn le_serveur_http_sert_puis_rend_la_main_sur_arrêt() {
        let (handle, tx, addr) = started().await;

        // Le serveur vit : une probe /healthz passe (200, sans Bearer).
        let res = raw_get(addr, "/healthz").await;
        assert!(res.starts_with("HTTP/1.1 200"), "probe avant arrêt : {res}");
        assert!(res.contains("\"status\":\"ok\""));

        // Arrêt : la future de service termine promptement...
        tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(5), handle)
            .await
            .expect("arrêt gracieux sous 5 s")
            .unwrap()
            .expect("serve_http se termine sans erreur");

        // ...et le port est relâché (nouvelle connexion refusée), avec
        // une petite tolérance pour le CLOSE_WAIT du kernel.
        let refused = async {
            loop {
                if TcpStream::connect(addr).await.is_err() {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        assert!(
            tokio::time::timeout(Duration::from_secs(5), refused)
                .await
                .is_ok(),
            "le listener doit être refermé après l'arrêt"
        );
    }
}
