//! Configuration de la vue LDAP (décisions D1-D5 de SPEC.md).

use crate::metrics::LdapMetrics;
use std::net::SocketAddr;
use std::sync::Arc;

// ---------------------------------------------------------------------------
// M6 : TLS natif (décision D5 : LDAPS natif, HTTPS par un proxy).
// ---------------------------------------------------------------------------

/// Couple certificat + clé privée au format PEM, chargés au démarrage
/// pour le LDAPS (`serve_tls`). TLS dès la connexion (port LDAPS, RFC
/// 4513 §3.1.1) : pas de StartTLS (hors périmètre SPEC.md).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsConfig {
    /// Chemin du fichier PEM du certificat (chaîne incluse).
    pub cert_path: String,
    /// Chemin du fichier PEM de la clé privée.
    pub key_path: String,
}

/// Configuration du serveur LDAP v3 en lecture seule.
///
/// - `bind` : adresse d'écoute (défaut `0.0.0.0:1389`, port non privilégié) ;
/// - `base_dn` : racine de l'annuaire exposé (défaut `dc=example,dc=org`) ;
/// - `readonly_dn` / `readonly_password` : compte de service (D2 : aucun
///   accès anonyme, ce compte est le seul « utilisateur technique ») ;
/// - `max_results` : nombre maximal d'entrées renvoyées par recherche,
///   combiné au `sizeLimit` du client (défaut 100) ;
/// - `max_filter_depth` : profondeur d'imbrication maximale des filtres
///   (défaut 10) ; au-delà, `unwillingToPerform` ;
/// - `metrics` : hook optionnel (M6), `None` par défaut ;
/// - `tls` : configuration LDAPS optionnelle (M6, D5), `None` par défaut :
///   `serve()` reste PLAIN, `serve_tls` exige ce champ.
#[derive(Debug, Clone)]
pub struct LdapConfig {
    pub bind: SocketAddr,
    pub base_dn: String,
    pub readonly_dn: String,
    pub readonly_password: String,
    pub max_results: usize,
    pub max_filter_depth: usize,
    /// Compteurs incrémentés par la vue (M6) ; `None` = désactivé.
    pub metrics: Option<Arc<LdapMetrics>>,
    /// A3/P1 : échecs de bind tolérés (fenêtre glissante) par couple
    /// (compte normalisé, source) avant verrouillage de ce couple ; 0 =
    /// verrouillage entièrement désactivé (défaut 5, `LDAP_BIND_LOCKOUT_MAX`).
    pub bind_lockout_max: u32,
    /// A3 : fenêtre glissante des échecs, en secondes (défaut 60,
    /// `LDAP_BIND_LOCKOUT_WINDOW_SECS`).
    pub bind_lockout_window_secs: u64,
    /// A3 : durée du lockout, en secondes (défaut 300,
    /// `LDAP_BIND_LOCKOUT_SECONDS`).
    pub bind_lockout_seconds: u64,
    /// LDAPS natif (M6, D5) ; `None` = serveur PLAIN (défaut).
    pub tls: Option<TlsConfig>,
    /// P1 : échecs tolérés pour un compte, toutes sources confondues,
    /// avant verrouillage pour TOUTES les sources (défaut 50,
    /// `LDAP_BIND_LOCKOUT_MAX_GLOBAL`) ; 0 = palier global désactivé.
    /// `bind_lockout_max` devient le seuil par couple (compte, source).
    pub bind_lockout_max_global: u32,
    /// P2 : connexions simultanées par listener (défaut 10 000,
    /// `LDAP_MAX_CONNECTIONS`) ; au-delà, avis de déconnexion `busy`
    /// (PLAIN) puis fermeture. 0 = aucun plafond.
    pub max_connections: usize,
    /// P2 : fermeture d'une connexion sans opération en vol et sans
    /// requête reçue depuis ce délai, en secondes (défaut 300,
    /// `LDAP_IDLE_TIMEOUT_SECS`) ; 0 = jamais.
    pub idle_timeout_secs: u64,
    /// P2 : durée maximale du handshake LDAPS, en secondes (défaut 10,
    /// `LDAP_TLS_HANDSHAKE_TIMEOUT_SECS`) ; 0 = sans limite.
    pub tls_handshake_timeout_secs: u64,
    /// P2 : durée maximale de l'écriture d'un lot de réponses, en
    /// secondes (défaut 30, `LDAP_WRITE_TIMEOUT_SECS`) : un client qui ne
    /// lit plus est déconnecté au lieu de retenir la mémoire ; 0 = sans
    /// limite.
    pub write_timeout_secs: u64,
    /// P2 / R3 : opérations en vol par connexion (défaut 64,
    /// `LDAP_MAX_INFLIGHT`) ; au plafond, la session cesse de lire
    /// (contre-pression TCP). Une valeur nulle vaut 1.
    pub max_inflight: usize,
    /// P2 : durée maximale d'une recherche, en secondes (défaut 60,
    /// `LDAP_MAX_SEARCH_SECS`), combinée au `timeLimit` du client (le
    /// plus petit des deux) ; au-delà, `timeLimitExceeded`. 0 = seule la
    /// limite du client s'applique.
    pub max_search_secs: u64,
}

impl Default for LdapConfig {
    fn default() -> Self {
        Self {
            bind: SocketAddr::from(([0, 0, 0, 0], 1389)),
            base_dn: "dc=example,dc=org".to_string(),
            readonly_dn: "cn=readonly,dc=example,dc=org".to_string(),
            readonly_password: String::new(),
            max_results: 100,
            max_filter_depth: 10,
            metrics: None,
            tls: None,
            bind_lockout_max: 5,
            bind_lockout_window_secs: 60,
            bind_lockout_seconds: 300,
            bind_lockout_max_global: 50,
            max_connections: 10_000,
            idle_timeout_secs: 300,
            tls_handshake_timeout_secs: 10,
            write_timeout_secs: 30,
            max_inflight: 64,
            max_search_secs: 60,
        }
    }
}
