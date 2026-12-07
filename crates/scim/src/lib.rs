//! Vue SCIM 2.0 (RFC 7643/7644) : adaptateur HTTP vers le Core.
//! Préfixe `/scim/v2`, type `application/scim+json`.

pub mod defs;
pub mod error;
pub mod in_memory;
pub mod messages;
pub mod payload;
pub mod router;

pub use router::router;
