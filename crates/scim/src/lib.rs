//! Vue SCIM 2.0 (RFC 7643/7644) : adaptateur HTTP vers le Core.
//! Préfixe `/scim/v2`, type `application/scim+json`.

pub mod defs;
pub mod error;
/// Compat : le fake vit désormais dans le Core
/// (`ldap_scim_core::memory::InMemoryDirectory`) — la crate `scim` est un
pub mod messages;
pub mod payload;
mod projection;
pub mod router;

pub use router::{router, router_with_named_tokens};
