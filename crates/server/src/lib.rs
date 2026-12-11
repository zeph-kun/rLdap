//! `ldap_scim_server` : le binaire unique qui sert les deux vues (SCIM
//! HTTP, LDAP TCP) autour du Core, plus tout ce que le binaire porte en
//! dehors de `main` : sous-commandes (`serve`, `migrate`, `healthcheck`),
//! configuration (fichier TOML + environnement), pool PostgreSQL,
//! métriques Prometheus, santé et service HTTP arrêtable (A4). Les tests
//! du binaire vivent ici, dans les modules — les tests d'intégration
//! HTTP/SCIM (M1-M3, M5) et ceux des sous-commandes vivent dans
//! `crates/server/tests`.

pub mod audit_retention;
pub mod cmd;
pub mod config;
pub mod db;
pub mod hardening;
pub mod health;
pub mod http;
pub mod http_metrics;
pub mod import;
pub mod ldif;
pub mod metrics;
pub mod process_metrics;
pub mod views;
