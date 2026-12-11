//! Le seam de la recherche LDAP : d'où la vue lit ses entrées.
//!
//! La vue ne connaît de la recherche que cette interface : parcourir une
//! branche (utilisateurs ou groupes) avec un filtre préparé, reprendre
//! après un curseur, lire une entrée par son nom. Filtre, planification,
//! index et ordre de service sont l'affaire de l'adapter.
//!
//! Deux adapters :
//! - [`EntryIndex`](crate::index::EntryIndex) : la production. Entrées
//!   précalculées, tenues par le cache du Core (`CacheObserver`), avec leur
//!   planificateur ;
//! - [`ScriptedSource`] (feature `test-support`) : les tests des sessions
//!   (concurrence, abandon, plafonds, arrêt). Elle ne sert aucune entrée
//!   mais retient ou fait paniquer une recherche, sans PostgreSQL.

use crate::catalog::Kind;
use crate::entry::LdapEntry;
use crate::filter::PreparedFilter;
use crate::index::Cursor;
use std::sync::Arc;

#[async_trait::async_trait]
pub(crate) trait EntrySource: Send + Sync {
    /// Ajoute à `out`, dans l'ordre des noms, les entrées de la branche qui
    /// satisfont le filtre et suivent `after`, jusqu'à `limit + 1` entrées
    /// au total (la surnuméraire signale la troncature).
    async fn search(
        &self,
        kind: Kind,
        filter: &PreparedFilter,
        after: Option<Cursor>,
        limit: usize,
        out: &mut Vec<Arc<LdapEntry>>,
    );

    /// L'utilisateur (`uid`) ou le groupe (`cn`) de ce nom, sans la casse.
    fn by_name(&self, kind: Kind, name: &str) -> Option<Arc<LdapEntry>>;
}

#[cfg(feature = "test-support")]
pub use scripted::ScriptedSource;

#[cfg(feature = "test-support")]
mod scripted {
    use super::*;
    use crate::dn::Dn;
    use crate::entry::LdapAttr;
    use tokio::sync::Notify;

    enum Action {
        Hold(Arc<Notify>),
        Panic,
    }

    /// Source sans entrées dont certaines recherches sont scriptées.
    ///
    /// Une règle vise un `uid` : toute recherche de la branche
    /// utilisateurs dont le filtre sélectionnerait une entrée portant ce
    /// seul `uid` la déclenche (par exemple `(uid=slow)`).
    #[derive(Default)]
    pub struct ScriptedSource {
        rules: Vec<(LdapEntry, Action)>,
    }

    impl ScriptedSource {
        pub fn new() -> Self {
            Self::default()
        }

        /// La recherche attend `gate.notify_one()` avant de répondre.
        pub fn hold(mut self, uid: &str, gate: Arc<Notify>) -> Self {
            self.rules.push((probe(uid), Action::Hold(gate)));
            self
        }

        /// La recherche panique, après avoir cédé la main une fois
        /// (l'opération est alors dans sa propre tâche).
        pub fn panic_on(mut self, uid: &str) -> Self {
            self.rules.push((probe(uid), Action::Panic));
            self
        }
    }

    /// Entrée-sonde : seul son `uid` compte, le filtre préparé dit s'il la
    /// sélectionnerait.
    fn probe(uid: &str) -> LdapEntry {
        LdapEntry {
            dn: Dn::parse("dc=probe").expect("DN de la sonde"),
            attrs: vec![LdapAttr {
                name: "uid",
                vals: vec![uid.as_bytes().to_vec()],
                operational: false,
            }],
        }
    }

    #[async_trait::async_trait]
    impl EntrySource for ScriptedSource {
        async fn search(
            &self,
            kind: Kind,
            filter: &PreparedFilter,
            _after: Option<Cursor>,
            _limit: usize,
            _out: &mut Vec<Arc<LdapEntry>>,
        ) {
            if kind != Kind::User {
                return;
            }
            for (probe, action) in &self.rules {
                if !filter.matches(probe) {
                    continue;
                }
                match action {
                    Action::Hold(gate) => gate.notified().await,
                    Action::Panic => {
                        tokio::task::yield_now().await;
                        panic!("panic volontaire du test");
                    }
                }
            }
        }

        fn by_name(&self, _kind: Kind, _name: &str) -> Option<Arc<LdapEntry>> {
            None
        }
    }
}
