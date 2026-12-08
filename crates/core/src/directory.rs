//! Le seam du projet : tout ce que les vues peuvent demander au Core.
//!
//! Interface volontairement petite (deep module) : les vues ne connaissent
//! ni SQL, ni PostgreSQL, ni le hachage des mots de passe. Deux adapters
//! l'implémentent : PostgreSQL (production) et en mémoire (tests).

use crate::cache::CacheObserver;
use crate::error::DirectoryError;
use crate::filter::ScimFilter;
use crate::model::{Group, GroupInput, PatchOp, PosixAccount, User, UserInput};
use async_trait::async_trait;
use std::sync::Arc;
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
        Self { start_index, count }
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

    // --- M2 : écritures et filtrage -------------------------------------
    // Implémentations par défaut refusantes : chaque adapter les remplace
    // (PostgreSQL en production, en mémoire dans les tests des vues).

    /// Liste filtrée : le filtre a été validé par `parse_filter`.
    async fn list_users_filtered(
        &self,
        _filter: &ScimFilter,
        _page: PageReq,
    ) -> Result<Page<User>, DirectoryError> {
        Err(DirectoryError::Invalid("filtrage non implémenté".into()))
    }

    async fn list_groups_filtered(
        &self,
        _filter: &ScimFilter,
        _page: PageReq,
    ) -> Result<Page<Group>, DirectoryError> {
        Err(DirectoryError::Invalid("filtrage non implémenté".into()))
    }

    /// Crée un utilisateur : `id`, `uidNumber`, `gidNumber`, `homeDirectory`
    /// attribués par le Core et persistés ; mot de passe haché (argon2id) ;
    /// `userName` en doublon (insensible à la casse) → `Uniqueness`.
    /// Émet un événement `tracing` avec la source (invariant SPEC.md).
    async fn create_user(&self, _input: UserInput) -> Result<User, DirectoryError> {
        Err(DirectoryError::Invalid("création non implémentée".into()))
    }

    /// Remplace : attribut modifiable omis = effacé, sauf `password` et
    /// `active` conservés quand `None`. `NotFound` si l'id n'existe pas.
    async fn replace_user(&self, _id: Uuid, _input: UserInput) -> Result<User, DirectoryError> {
        Err(DirectoryError::Invalid(
            "remplacement non implémenté".into(),
        ))
    }

    /// Applique des opérations PATCH de façon atomique (transaction) :
    /// toutes réussissent ou aucune n'est appliquée.
    async fn patch_user(&self, _id: Uuid, _ops: Vec<PatchOp>) -> Result<User, DirectoryError> {
        Err(DirectoryError::Invalid("patch non implémenté".into()))
    }

    /// `NotFound` si absent ; supprime aussi les appartenances.
    async fn delete_user(&self, _id: Uuid) -> Result<(), DirectoryError> {
        Err(DirectoryError::Invalid(
            "suppression non implémentée".into(),
        ))
    }

    /// Crée un groupe : `gidNumber` attribué ; `displayName` en doublon
    /// (insensible à la casse) → `Uniqueness`. Les membres référencent des
    /// utilisateurs existants ; un id inconnu → `Invalid`.
    async fn create_group(&self, _input: GroupInput) -> Result<Group, DirectoryError> {
        Err(DirectoryError::Invalid("création non implémentée".into()))
    }

    async fn replace_group(&self, _id: Uuid, _input: GroupInput) -> Result<Group, DirectoryError> {
        Err(DirectoryError::Invalid(
            "remplacement non implémenté".into(),
        ))
    }

    async fn patch_group(&self, _id: Uuid, _ops: Vec<PatchOp>) -> Result<Group, DirectoryError> {
        Err(DirectoryError::Invalid("patch non implémenté".into()))
    }

    async fn delete_group(&self, _id: Uuid) -> Result<(), DirectoryError> {
        Err(DirectoryError::Invalid(
            "suppression non implémentée".into(),
        ))
    }

    // --- M4 : vue LDAP (bind + attributs POSIX) ---------------------------
    // Implémentations par défaut refusantes, comme pour M2 : seuls les
    // adapters qui le supportent les remplacent.

    /// Utilisateur par `userName` (UNIQUE insensible à la casse, invariant).
    async fn get_user_by_user_name(
        &self,
        _user_name: &str,
    ) -> Result<Option<User>, DirectoryError> {
        Err(DirectoryError::Invalid("non implémenté".into()))
    }

    /// Attributs `posixAccount` (RFC 2307) d'un utilisateur : attribués par
    /// le Core à la création, persistés, stables. `None` si l'utilisateur
    /// n'existe pas ou n'a pas d'attributs POSIX.
    async fn get_posix_account(&self, _id: Uuid) -> Result<Option<PosixAccount>, DirectoryError> {
        Err(DirectoryError::Invalid("non implémenté".into()))
    }

    /// Attributs `posixGroup` (RFC 2307) d'un groupe : `gidNumber` attribué
    /// par le Core à la création, persisté, stable. `None` si le groupe
    /// n'existe pas ou n'a pas de `gidNumber`. (Ajout M4 : le modèle `Group`
    /// ne porte pas les attributs POSIX, la vue LDAP doit les demander.)
    async fn get_group_gid_number(&self, _id: Uuid) -> Result<Option<i64>, DirectoryError> {
        Err(DirectoryError::Invalid("non implémenté".into()))
    }

    /// Comptes POSIX d'un lot d'utilisateurs en une seule requête : la vue
    /// LDAP évite ainsi un N+1 sur les parcours paginés. Les ids absents de
    /// la carte sont des utilisateurs inconnus ou sans attributs POSIX.
    async fn get_posix_accounts(
        &self,
        _ids: &[Uuid],
    ) -> Result<std::collections::HashMap<Uuid, PosixAccount>, DirectoryError> {
        Err(DirectoryError::Invalid("non implémenté".into()))
    }

    /// `gidNumber` d'un lot de groupes en une seule requête.
    async fn get_group_gid_numbers(
        &self,
        _ids: &[Uuid],
    ) -> Result<std::collections::HashMap<Uuid, i64>, DirectoryError> {
        Err(DirectoryError::Invalid("non implémenté".into()))
    }

    /// Vérification d'un simple bind. `None` si l'utilisateur est inconnu,
    /// si le mot de passe est erroné ou vide, si le compte est inactif ou
    /// sans mot de passe. `Some(user)` si le hachage argon2 vérifie et que
    /// le compte est actif. Aucune erreur ne distingue « utilisateur
    /// inconnu » de « mot de passe erroné » : rien n'est divulgué.
    async fn verify_bind(
        &self,
        _user_name: &str,
        _password: &str,
    ) -> Result<Option<User>, DirectoryError> {
        Err(DirectoryError::Invalid("non implémenté".into()))
    }

    // --- P0 : index dérivés des vues ----------------------------------------

    /// Abonne un index dérivé à l'index RAM de l'adapter et renvoie
    /// l'observateur effectivement abonné sous sa clé. `None` : l'adapter
    /// n'a pas d'index RAM, la vue parcourt alors l'annuaire.
    async fn observe(&self, _observer: Arc<dyn CacheObserver>) -> Option<Arc<dyn CacheObserver>> {
        None
    }

    // --- M6 : audit -------------------------------------------------------
    // Ajout additif : les adapters sans journal d'audit gardent cette no-op.

    /// Journalise la tentative de bind d'un compte de service (ex. le
    /// readonly LDAP, qui n'est PAS un utilisateur de l'annuaire et ne
    /// passe donc pas par [`Directory::verify_bind`]). Le Core est le seul
    /// à écrire dans `audit_log` ; `actor` est le DN tenté,
    /// `resource_id` reste `None` (choix M6 documenté).
    async fn audit_service_bind(&self, _actor: &str, _success: bool) -> Result<(), DirectoryError> {
        Ok(())
    }

    /// A3 : journalise une tentative de bind rejetée AVANT vérification du
    /// mot de passe (lockout LDAP) — ce rejet saute [`Directory::verify_bind`]
    /// et donc son propre audit. `dn` est le DN brut envoyé par le client,
    /// `detail` la raison (ex. `"locked"`). La réponse au client reste
    /// inchangée (invalidCredentials identique à un échec ordinaire).
    ///
    /// Invariant sécurité : AUCUN secret ne transite par cette ligne (le
    /// mot de passe n'y paraît jamais). Le Core est le seul à écrire dans
    /// `audit_log`. No-op par défaut : les adapters sans journal (fake en
    /// mémoire) gardent ce comportement.
    async fn audit_bind_attempt(
        &self,
        _dn: &str,
        _success: bool,
        _detail: &str,
    ) -> Result<(), DirectoryError> {
        Ok(())
    }
}
