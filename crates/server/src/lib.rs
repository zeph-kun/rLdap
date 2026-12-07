//! `ldap_scim_server` : le binaire unique qui sert les deux vues (SCIM
//! HTTP, LDAP TCP) autour du Core, plus tout ce que le binaire porte en
//! dehors de `main` : configuration (fichier TOML + environnement),
//! métriques Prometheus et service HTTP arrêtable (A4). Les tests du
//! binaire vivent ici, dans les modules — les tests d'intégration
//! HTTP/SCIM (M1-M3, M5) vivent dans `crates/server/tests`.

pub mod audit_retention;
pub mod config;
pub mod http;
pub mod metrics;
