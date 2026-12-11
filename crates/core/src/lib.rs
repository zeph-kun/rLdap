//! `ldap_scim_core` : la source de vérité de l'annuaire.
//!
//! Le Core est le seul module qui accède à PostgreSQL. Les vues (SCIM, LDAP)
//! traduisent leurs protocoles vers [`Directory`] et n'ont aucune connaissance
//! du stockage. Le trait [`Directory`] est le seam du projet : deux adapters
//! (PostgreSQL pour la production, en mémoire pour les tests des vues).

pub mod actor;
pub mod audit_sink;
mod bind_policy;
pub mod cache;
pub mod directory;
pub mod error;
pub mod filter;
pub mod kdf;
pub mod memory;
pub mod model;
pub mod patch;
pub mod pg;
pub mod source;

pub use directory::{Directory, Page, PageReq};
pub use error::DirectoryError;
pub use filter::{AttrPath, ScimFilter, ScimValue};
pub use model::{
    Email, EnterpriseUser, Group, GroupInput, GroupRef, ManagerRef, MemberRef, Meta, Name, PatchOp,
    User, UserInput,
};
pub use pg::PgDirectory;
