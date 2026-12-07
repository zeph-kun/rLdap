//! Configuration de la vue LDAP (décisions D1-D5 de SPEC.md).

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

// ---------------------------------------------------------------------------
// M6 : métriques. Hook additif : la vue LDAP incrémente des compteurs,
// le serveur principal les lit et les expose sur `/metrics`. `None` par
// défaut : aucun compteur n'est tenu tant que le hook n'est pas injecté.
// ---------------------------------------------------------------------------

/// Compteurs de la vue LDAP, incrémentés de façon lock-free (atomiques) :
/// - `ldap_binds_total{result="success"|"failure"}` ;
/// - `ldap_connections_total` (une par connexion TCP acceptée).
#[derive(Debug, Default)]
pub struct LdapMetrics {
    binds_success: AtomicU64,
    binds_failure: AtomicU64,
    connections: AtomicU64,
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

    /// Connexions TCP acceptées (PLAIN ou LDAPS).
    pub fn connections(&self) -> u64 {
        self.connections.load(Ordering::Relaxed)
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
}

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
    /// A3 : échecs de bind tolérés (fenêtre glissante) avant lockout du
    /// DN ; 0 = lockout désactivé (défaut 5, `LDAP_BIND_LOCKOUT_MAX`).
    pub bind_lockout_max: u32,
    /// A3 : fenêtre glissante des échecs, en secondes (défaut 60,
    /// `LDAP_BIND_LOCKOUT_WINDOW_SECS`).
    pub bind_lockout_window_secs: u64,
    /// A3 : durée du lockout, en secondes (défaut 300,
    /// `LDAP_BIND_LOCKOUT_SECONDS`).
    pub bind_lockout_seconds: u64,
    /// LDAPS natif (M6, D5) ; `None` = serveur PLAIN (défaut).
    pub tls: Option<TlsConfig>,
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
        }
    }
}
