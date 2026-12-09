//! Acteur ambiant des écritures : « qui » et « depuis quelle source » pour
//! le journal d'audit (SPEC.md M6), sans le faire transiter par chaque
//! signature du trait [`crate::Directory`].
//!
//! La vue qui traite une requête enveloppe son traitement dans
//! [`scope`] ; le Core lit [`current`] au moment d'écrire l'audit. Hors de
//! tout `scope`, l'acteur vaut [`Actor::default`] : source SCIM, nom
//! `scim-client` (le comportement historique, avant les tokens nommés).
//!
//! Portée : une variable locale à la TÂCHE tokio. Elle suit le futur
//! enveloppé à travers ses `.await`, mais pas un `tokio::spawn` lancé
//! depuis ce futur : une tâche détachée qui écrit doit être enveloppée à
//! son tour.

use std::future::Future;

/// Protocole par lequel l'écriture est arrivée (colonne `audit_log.source`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Scim,
    Ldap,
    /// Import en masse (`import-ldif`).
    Import,
}

impl Source {
    /// Valeur persistée dans `audit_log.source`.
    pub fn as_str(self) -> &'static str {
        match self {
            Source::Scim => "scim",
            Source::Ldap => "ldap",
            Source::Import => "import",
        }
    }
}

/// Auteur d'une écriture : sa source et son nom (ex. le nom du token SCIM
/// utilisé). Jamais de secret ici : le nom finit dans `audit_log.actor`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Actor {
    pub source: Source,
    pub name: String,
}

impl Actor {
    /// Nom de l'acteur par défaut, hors de tout [`scope`].
    pub const DEFAULT_NAME: &'static str = "scim-client";

    pub fn scim(name: impl Into<String>) -> Self {
        Self {
            source: Source::Scim,
            name: name.into(),
        }
    }

    pub fn import(name: impl Into<String>) -> Self {
        Self {
            source: Source::Import,
            name: name.into(),
        }
    }

    pub fn ldap(name: impl Into<String>) -> Self {
        Self {
            source: Source::Ldap,
            name: name.into(),
        }
    }
}

impl Default for Actor {
    fn default() -> Self {
        Self::scim(Self::DEFAULT_NAME)
    }
}

tokio::task_local! {
    static CURRENT: Actor;
}

/// Exécute `fut` avec `actor` comme acteur ambiant : toute écriture faite
/// par ce futur (dans la même tâche) est auditée sous ce nom.
pub async fn scope<F: Future>(actor: Actor, fut: F) -> F::Output {
    CURRENT.scope(actor, fut).await
}

/// Acteur ambiant de la tâche courante, ou [`Actor::default`] hors de
/// tout [`scope`].
pub fn current() -> Actor {
    CURRENT.try_with(Actor::clone).unwrap_or_default()
}
