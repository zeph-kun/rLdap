//! Configuration de la vue LDAP (décisions D1-D5 de SPEC.md).

use crate::metrics::LdapMetrics;
use serde::{Deserialize, Serialize};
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
    /// LDAPS natif (M6, D5) ; `None` = serveur PLAIN (défaut).
    pub tls: Option<TlsConfig>,
    /// Verrouillage du bind et plafonds de session (réglages d'exploitation,
    /// voir [`LdapLimits`]).
    pub limits: LdapLimits,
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
            limits: LdapLimits::default(),
        }
    }
}

/// Réglages d'exploitation de la vue LDAP : verrouillage du bind et
/// plafonds de session. Ils portent leurs défauts, leurs variables
/// d'environnement (`LDAP_*`) et leur validation : le binaire les embarque
/// tels quels (clés TOML à plat, `ldap_*`), il n'en recopie aucun champ.
///
/// Les durées en secondes valent « désactivé » à 0, sauf mention
/// contraire. `max_connections` et `max_inflight` doivent valoir au moins
/// 1 : un plafond nul bloquerait toute connexion ou toute opération, c'est
/// une erreur de configuration, pas un réglage ([`LdapLimits::validate`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LdapLimits {
    /// A3/P1 : échecs de bind tolérés (fenêtre glissante) par couple
    /// (compte normalisé, source) avant verrouillage de ce couple ; 0 =
    /// verrouillage entièrement désactivé (défaut 5,
    /// `LDAP_BIND_LOCKOUT_MAX`).
    #[serde(rename = "ldap_bind_lockout_max")]
    pub bind_lockout_max: u32,
    /// P1 : échecs tolérés pour un compte, toutes sources confondues,
    /// avant verrouillage pour TOUTES les sources (défaut 50,
    /// `LDAP_BIND_LOCKOUT_MAX_GLOBAL`) ; 0 = palier global désactivé.
    /// `bind_lockout_max` devient le seuil par couple (compte, source).
    #[serde(rename = "ldap_bind_lockout_max_global")]
    pub bind_lockout_max_global: u32,
    /// A3 : fenêtre glissante des échecs, en secondes (défaut 60,
    /// `LDAP_BIND_LOCKOUT_WINDOW_SECS`).
    #[serde(rename = "ldap_bind_lockout_window_secs")]
    pub bind_lockout_window_secs: u64,
    /// A3 : durée du lockout, en secondes (défaut 300,
    /// `LDAP_BIND_LOCKOUT_SECONDS`).
    #[serde(rename = "ldap_bind_lockout_seconds")]
    pub bind_lockout_seconds: u64,
    /// P2 : connexions simultanées par listener (défaut 10 000,
    /// `LDAP_MAX_CONNECTIONS`, au moins 1) ; au-delà, avis de déconnexion
    /// `busy` (PLAIN) puis fermeture.
    #[serde(rename = "ldap_max_connections")]
    pub max_connections: usize,
    /// P2 : fermeture d'une connexion sans opération en vol et sans
    /// requête reçue depuis ce délai, en secondes (défaut 300,
    /// `LDAP_IDLE_TIMEOUT_SECS`) ; 0 = jamais.
    #[serde(rename = "ldap_idle_timeout_secs")]
    pub idle_timeout_secs: u64,
    /// P2 : durée maximale du handshake LDAPS, en secondes (défaut 10,
    /// `LDAP_TLS_HANDSHAKE_TIMEOUT_SECS`) ; 0 = sans limite.
    #[serde(rename = "ldap_tls_handshake_timeout_secs")]
    pub tls_handshake_timeout_secs: u64,
    /// P2 : durée maximale de l'écriture d'un lot de réponses, en
    /// secondes (défaut 30, `LDAP_WRITE_TIMEOUT_SECS`) : un client qui ne
    /// lit plus est déconnecté au lieu de retenir la mémoire ; 0 = sans
    /// limite.
    #[serde(rename = "ldap_write_timeout_secs")]
    pub write_timeout_secs: u64,
    /// P2 / R3 : opérations en vol par connexion (défaut 64,
    /// `LDAP_MAX_INFLIGHT`, au moins 1) ; au plafond, la session cesse de
    /// lire (contre-pression TCP).
    #[serde(rename = "ldap_max_inflight")]
    pub max_inflight: usize,
    /// P2 : durée maximale d'une recherche, en secondes (défaut 60,
    /// `LDAP_MAX_SEARCH_SECS`), combinée au `timeLimit` du client (le
    /// plus petit des deux) ; au-delà, `timeLimitExceeded`. 0 = seule la
    /// limite du client s'applique.
    #[serde(rename = "ldap_max_search_secs")]
    pub max_search_secs: u64,
}

impl Default for LdapLimits {
    fn default() -> Self {
        Self {
            bind_lockout_max: 5,
            bind_lockout_max_global: 50,
            bind_lockout_window_secs: 60,
            bind_lockout_seconds: 300,
            max_connections: 10_000,
            idle_timeout_secs: 300,
            tls_handshake_timeout_secs: 10,
            write_timeout_secs: 30,
            max_inflight: 64,
            max_search_secs: 60,
        }
    }
}

impl LdapLimits {
    /// Applique les variables `LDAP_*` de ces réglages. `get` rend la
    /// valeur d'une variable (définie et non vide) ; une valeur mal formée
    /// ne replie PAS sur le défaut : elle est ajoutée à `errors`, que le
    /// binaire fait remonter au démarrage.
    pub fn apply_env(&mut self, get: &dyn Fn(&str) -> Option<String>, errors: &mut Vec<String>) {
        set_num(
            get,
            "LDAP_BIND_LOCKOUT_MAX",
            &mut self.bind_lockout_max,
            errors,
        );
        set_num(
            get,
            "LDAP_BIND_LOCKOUT_MAX_GLOBAL",
            &mut self.bind_lockout_max_global,
            errors,
        );
        set_num(
            get,
            "LDAP_BIND_LOCKOUT_WINDOW_SECS",
            &mut self.bind_lockout_window_secs,
            errors,
        );
        set_num(
            get,
            "LDAP_BIND_LOCKOUT_SECONDS",
            &mut self.bind_lockout_seconds,
            errors,
        );
        set_num(
            get,
            "LDAP_MAX_CONNECTIONS",
            &mut self.max_connections,
            errors,
        );
        set_num(
            get,
            "LDAP_IDLE_TIMEOUT_SECS",
            &mut self.idle_timeout_secs,
            errors,
        );
        set_num(
            get,
            "LDAP_TLS_HANDSHAKE_TIMEOUT_SECS",
            &mut self.tls_handshake_timeout_secs,
            errors,
        );
        set_num(
            get,
            "LDAP_WRITE_TIMEOUT_SECS",
            &mut self.write_timeout_secs,
            errors,
        );
        set_num(get, "LDAP_MAX_INFLIGHT", &mut self.max_inflight, errors);
        set_num(
            get,
            "LDAP_MAX_SEARCH_SECS",
            &mut self.max_search_secs,
            errors,
        );
    }

    /// Cohérence des réglages, message destiné à l'opérateur. Appelée par
    /// le serveur au démarrage : la bibliothèque et le binaire appliquent
    /// la même règle.
    pub fn validate(&self) -> Result<(), String> {
        if self.max_connections < 1 || self.max_inflight < 1 {
            return Err(
                "LDAP_MAX_CONNECTIONS et LDAP_MAX_INFLIGHT doivent valoir au \
                 moins 1 (défauts : 10000 et 64)."
                    .to_string(),
            );
        }
        Ok(())
    }
}

fn set_num<T: std::str::FromStr>(
    get: &dyn Fn(&str) -> Option<String>,
    key: &str,
    slot: &mut T,
    errors: &mut Vec<String>,
) {
    if let Some(raw) = get(key) {
        match raw.parse() {
            Ok(value) => *slot = value,
            Err(_) => errors.push(format!("{key}={raw:?} : valeur numérique invalide")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |key| map.get(key).cloned()
    }

    #[test]
    fn les_defauts_sont_ceux_du_contrat() {
        let l = LdapLimits::default();
        assert_eq!(
            (l.bind_lockout_max, l.bind_lockout_max_global),
            (5, 50),
            "paliers du verrouillage"
        );
        assert_eq!(
            (l.bind_lockout_window_secs, l.bind_lockout_seconds),
            (60, 300)
        );
        assert_eq!((l.max_connections, l.max_inflight), (10_000, 64));
        assert_eq!(
            (l.idle_timeout_secs, l.tls_handshake_timeout_secs),
            (300, 10)
        );
        assert_eq!((l.write_timeout_secs, l.max_search_secs), (30, 60));
        l.validate().unwrap();
    }

    #[test]
    fn l_environnement_ecrase_chaque_reglage() {
        let mut l = LdapLimits::default();
        let mut errors = Vec::new();
        l.apply_env(
            &env(&[
                ("LDAP_BIND_LOCKOUT_MAX", "3"),
                ("LDAP_BIND_LOCKOUT_MAX_GLOBAL", "20"),
                ("LDAP_BIND_LOCKOUT_WINDOW_SECS", "120"),
                ("LDAP_BIND_LOCKOUT_SECONDS", "600"),
                ("LDAP_MAX_CONNECTIONS", "500"),
                ("LDAP_IDLE_TIMEOUT_SECS", "0"),
                ("LDAP_TLS_HANDSHAKE_TIMEOUT_SECS", "5"),
                ("LDAP_WRITE_TIMEOUT_SECS", "15"),
                ("LDAP_MAX_INFLIGHT", "8"),
                ("LDAP_MAX_SEARCH_SECS", "120"),
            ]),
            &mut errors,
        );
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(
            l,
            LdapLimits {
                bind_lockout_max: 3,
                bind_lockout_max_global: 20,
                bind_lockout_window_secs: 120,
                bind_lockout_seconds: 600,
                max_connections: 500,
                idle_timeout_secs: 0,
                tls_handshake_timeout_secs: 5,
                write_timeout_secs: 15,
                max_inflight: 8,
                max_search_secs: 120,
            }
        );
    }

    #[test]
    fn une_valeur_mal_formee_est_signalee_sans_repli() {
        let mut l = LdapLimits::default();
        let mut errors = Vec::new();
        l.apply_env(&env(&[("LDAP_MAX_INFLIGHT", "-1")]), &mut errors);
        assert_eq!(l.max_inflight, 64, "le défaut reste en place");
        assert_eq!(errors.len(), 1);
        assert!(errors[0].contains("LDAP_MAX_INFLIGHT"), "{errors:?}");
    }

    #[test]
    fn un_plafond_nul_est_refuse() {
        for (connections, inflight, key) in [
            (0, 64, "LDAP_MAX_CONNECTIONS"),
            (10_000, 0, "LDAP_MAX_INFLIGHT"),
        ] {
            let limits = LdapLimits {
                max_connections: connections,
                max_inflight: inflight,
                ..LdapLimits::default()
            };
            let err = limits.validate().unwrap_err();
            assert!(err.contains(key), "{key} : {err}");
        }
    }

    #[test]
    fn les_delais_nuls_restent_acceptes() {
        let limits = LdapLimits {
            idle_timeout_secs: 0,
            tls_handshake_timeout_secs: 0,
            write_timeout_secs: 0,
            max_search_secs: 0,
            bind_lockout_max: 0,
            bind_lockout_max_global: 0,
            ..LdapLimits::default()
        };
        limits.validate().unwrap();
    }
}
