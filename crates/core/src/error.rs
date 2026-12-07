//! Erreurs du Core, indépendantes des protocoles. Chaque vue les traduit
//! dans son format (SCIM : `urn:...:Error`, LDAP : resultCode).

use thiserror::Error;

#[derive(Debug, Error)]
pub enum DirectoryError {
    /// La ressource visée n'existe pas.
    #[error("not found")]
    NotFound,
    /// Violation d'unicité (`userName`, `Group.displayName`).
    #[error("uniqueness constraint violated: {0}")]
    Uniqueness(String),
    /// Requête invalide (attribut inconnu, filtre invalide, valeur illégale).
    #[error("invalid: {0}")]
    Invalid(String),
    /// Erreur de stockage ou interne. Le détail ne sort jamais du Core.
    #[error("internal error")]
    Internal(#[from] sqlx::Error),
}
