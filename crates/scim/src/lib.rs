//! Vue SCIM 2.0 (RFC 7643/7644) : adaptateur HTTP vers le Core.
//! Préfixe `/scim/v2`, type `application/scim+json`.

pub mod router;

pub use router::router;
