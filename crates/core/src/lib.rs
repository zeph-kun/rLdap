//! `ldap_scim_core` : la source de vérité de l'annuaire.
//!
//! Le Core est le seul module qui accède à PostgreSQL. Les vues (SCIM, LDAP)
//! traduisent leurs protocoles vers [`Directory`] et n'ont aucune connaissance
//! du stockage. Le trait [`Directory`] est le seam du projet : deux adapters
//! (PostgreSQL pour la production, en mémoire pour les tests des vues).

pub mod directory;
pub mod error;
pub mod model;
pub mod pg;

pub use directory::{Directory, Page, PageReq};
pub use error::DirectoryError;
pub use model::{
    Email, EnterpriseUser, Group, GroupRef, ManagerRef, MemberRef, Meta, Name, User,
};
pub use pg::PgDirectory;
