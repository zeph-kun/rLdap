//! Adaptateur `Directory` entièrement en mémoire : deuxième implémentation
//! légitime du seam (RFC du projet : PostgreSQL en production, mémoire pour
//! les tests des vues). Aucun SQL, aucune E/S — juste les règles du trait.
//!
//! Les listes respectent l'ordre stable documenté dans `ldap_scim_core` :
//! utilisateurs par `user_name`, groupes par `display_name`. `count <= 0`
//! renvoie une page vide avec `total_results` exact (RFC 7644 §3.4.2).

use std::sync::RwLock;

use async_trait::async_trait;
use ldap_scim_core::{Directory, DirectoryError, Group, Page, PageReq, User};
use uuid::Uuid;

/// Annuaire volatil, sûr pour un usage concurrent (`RwLock`).
#[derive(Debug, Default)]
pub struct InMemoryDirectory {
    users: RwLock<Vec<User>>,
    groups: RwLock<Vec<Group>>,
}

impl InMemoryDirectory {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_user(&self, user: User) {
        self.users.write().expect("in_memory lock poisoned").push(user);
    }

    pub fn add_group(&self, group: Group) {
        self.groups
            .write()
            .expect("in_memory lock poisoned")
            .push(group);
    }
}

fn page<T: Clone>(sorted: &[T], req: PageReq) -> Page<T> {
    let total_results = sorted.len() as i64;
    // Défensif : la vue clampe déjà, mais le trait n'impose rien — on
    // normalise ici aussi (base 1, count négatif ≡ 0).
    let start = req.start_index.max(1) as usize - 1;
    let items = if req.count <= 0 {
        Vec::new()
    } else {
        sorted
            .iter()
            .skip(start)
            .take(req.count as usize)
            .cloned()
            .collect()
    };
    Page { total_results, items }
}

#[async_trait]
impl Directory for InMemoryDirectory {
    async fn list_users(&self, req: PageReq) -> Result<Page<User>, DirectoryError> {
        let mut users = self.users.read().expect("in_memory lock poisoned").clone();
        users.sort_by_key(|a| a.user_name.to_lowercase());
        Ok(page(&users, req))
    }

    async fn get_user(&self, id: Uuid) -> Result<Option<User>, DirectoryError> {
        let users = self.users.read().expect("in_memory lock poisoned");
        Ok(users.iter().find(|u| u.id == id).cloned())
    }

    async fn list_groups(&self, req: PageReq) -> Result<Page<Group>, DirectoryError> {
        let mut groups = self.groups.read().expect("in_memory lock poisoned").clone();
        groups.sort_by(|a, b| a.display_name.cmp(&b.display_name));
        Ok(page(&groups, req))
    }

    async fn get_group(&self, id: Uuid) -> Result<Option<Group>, DirectoryError> {
        let groups = self.groups.read().expect("in_memory lock poisoned");
        Ok(groups.iter().find(|g| g.id == id).cloned())
    }
}
