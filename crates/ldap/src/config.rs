//! Configuration de la vue LDAP (décisions D1-D4 de SPEC.md).

use std::net::SocketAddr;

/// Configuration du serveur LDAP v3 en lecture seule.
///
/// - `bind` : adresse d'écoute (défaut `0.0.0.0:1389`, port non privilégié) ;
/// - `base_dn` : racine de l'annuaire exposé (défaut `dc=example,dc=org`) ;
/// - `readonly_dn` / `readonly_password` : compte de service (D2 : aucun
///   accès anonyme, ce compte est le seul « utilisateur technique ») ;
/// - `max_results` : nombre maximal d'entrées renvoyées par recherche,
///   combiné au `sizeLimit` du client (défaut 100) ;
/// - `max_filter_depth` : profondeur d'imbrication maximale des filtres
///   (défaut 10) ; au-delà, `unwillingToPerform`.
#[derive(Debug, Clone)]
pub struct LdapConfig {
    pub bind: SocketAddr,
    pub base_dn: String,
    pub readonly_dn: String,
    pub readonly_password: String,
    pub max_results: usize,
    pub max_filter_depth: usize,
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
        }
    }
}
