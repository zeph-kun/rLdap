//! `ldap_scim_ldap` : vue LDAP v3 en lecture seule (milestone M4, décision D1 :
//! `ldap3_proto`).
//!
//! Adaptateur TCP → Core : une seule donnée, deux vues (SPEC.md). Toutes les
//! demandes passent par le seam [`Directory`] du Core ; cette crate ne
//! connaît ni SQL, ni PostgreSQL, ni hachage.
//!
//! - **Bind** : simple bind uniquement — utilisateur `uid=<userName>,ou=people,<base>`
//!   (vérifié par le Core, argon2) ou compte de service `readonly_dn` ;
//!   l'anonyme et le mot de passe vide sont refusés (`unwillingToPerform`,
//!   RFC 4513 §5.1.2 et décision D2).
//! - **Recherche** : scopes `base`/`one`/`sub`, filtres égalité/présence/
//!   sous-chaîne/`&`/`|`/`!`, sélection d'attributs `*`/`+`/`1.1`/liste.
//! - **Écritures** : refusées (`unwillingToPerform`) — l'annuaire se modifie
//!   par la vue SCIM, jamais par LDAP.
//! - **Limites** : profondeur de filtres, nombre de résultats (tronqués avec
//!   `sizeLimitExceeded`), taille des messages plafonnée nativement par le
//!   codec BER de ldap3_proto (32 Kio), durée des recherches
//!   (`timeLimitExceeded`).
//! - **Session** (R3) : les opérations hors bind d'une même connexion
//!   s'exécutent en parallèle (`abandon` annule l'opération visée) ; le
//!   bind est exclusif. Plafonds réseau : connexions, opérations en vol,
//!   inactivité, handshake TLS, écriture.
//!
//! Le DN d'un utilisateur est calculé depuis `userName` ; l'identité stable
//! d'une entrée est son `entryUUID` (décision D4).

// Le catalogue unique des attributs et classes servis (schéma publié,
// planificateur, constructeurs d'entrées).
mod catalog;
pub mod config;
pub mod dn;
pub mod entry;
pub mod filter;
// P0 : entrées précalculées, index et planificateur de recherche.
mod index;
// A3/P1 : verrouillage du bind — état RAM par compte normalisé et par
// source (le chemin search n'en dépend pas).
mod bind_lockout;
mod metrics;
mod search;
mod server;
// Le seam de la recherche : l'index d'entrées en production, un adapter
// scripté pour les tests des sessions.
mod source;

pub use config::{LdapConfig, LdapLimits, TlsConfig};
pub use metrics::LdapMetrics;
#[cfg(feature = "test-support")]
pub use server::serve_scripted;
pub use server::{LdapServer, serve, serve_tls, serve_tls_with_shutdown, serve_with_shutdown};
#[cfg(feature = "test-support")]
pub use source::ScriptedSource;
