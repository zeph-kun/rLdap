//! Le seam du projet : tout ce que les vues peuvent demander au Core.
//!
//! Interface volontairement petite (deep module) : les vues ne connaissent
//! ni SQL, ni PostgreSQL, ni le hachage des mots de passe. Deux adapters
//! l'implémentent : PostgreSQL (production) et en mémoire (tests).

use crate::error::DirectoryError;
use crate::model::{Group, User};
use async_trait::async_trait;
use uuid::Uuid;

pub use crate::pg::PgDirectory;

/// Demande de page. `start_index` est base 1 (RFC 7644 §3.4.2) ; `count`
/// vaut 0 pour « aucune ressource renvoyée » mais `total_results` reste
/// calculé.
#[derive(Debug, Clone, Copy)]
pub struct PageReq {
    pub start_index: i64,
    pub count: i64,
}

impl PageReq {
    pub fn new(start_index: i64, count: i64) -> Self {
        Self {
            start_index,
            count,
        }
    }
}

/// Page de résultats : le nombre total est toujours connu, même au-delà
/// de la fin ou avec `count = 0`.
#[derive(Debug, Clone)]
pub struct Page<T> {
    pub total_results: i64,
    pub items: Vec<T>,
}

#[async_trait]
pub trait Directory: Send + Sync {
    /// Pagination des utilisateurs dans un ordre stable (par `user_name`).
    async fn list_users(&self, page: PageReq) -> Result<Page<User>, DirectoryError>;
    async fn get_user(&self, id: Uuid) -> Result<Option<User>, DirectoryError>;
    /// Pagination des groupes dans un ordre stable (par `display_name`).
    async fn list_groups(&self, page: PageReq) -> Result<Page<Group>, DirectoryError>;
    async fn get_group(&self, id: Uuid) -> Result<Option<Group>, DirectoryError>;
}
