//! Adaptateur `Directory` entièrement en mémoire : deuxième implémentation
//! légitime du seam (SPEC.md : PostgreSQL en production, mémoire pour les
//! tests des vues). Aucun SQL, aucune E/S — juste les règles du trait.
//!
//! Ce module est un FAKE au service des vues : il n'essaie pas d'égaler
//! le SQL de `pg` ligne à ligne, mais il en reproduit les sémantiques
//! observables par HTTP :
//! - unicité `userName` / `Group.displayName` insensible à la casse ;
//! - `id` manquant → `NotFound` ; référence (manager, membre) inconnue →
//!   `Invalid` (équivalent de la violation de clé étrangère) ;
//! - `PUT` efface l'omis SAUF `password`/`active` (conservés si `None`) ;
//! - `PATCH` atomique : les opérations s'appliquent sur une copie, l'état
//!   n'est écrit qu'au succès complet ;
//! - `User.groups` et `Group.members[].display` sont recalculés à la
//!   lecture depuis l'appartenance (invariant SPEC.md).
//!
//! Le mot de passe est conservé dans un champ hors modèle de sortie : il
//! n'apparaît dans aucune ressource sérialisée. Pas d'allocation
//! `uidNumber`/`gidNumber` : champs hors modèle, hors périmètre du fake.

use std::collections::HashSet;
use std::sync::RwLock;

use crate::directory::{Directory, Page, PageReq};
use crate::error::DirectoryError;
use crate::filter::{ScimFilter, eval};
use crate::model::{
    Email, EnterpriseUser, Group, GroupInput, GroupRef, ManagerRef, MemberRef, Meta, Name, PatchOp,
    User, UserInput,
};
use crate::patch;
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use uuid::Uuid;

/// Enregistrement `users` : tout ce qu'une ligne PostgreSQL porte, sauf
/// les champs POSIX (hors modèle) et l'id (dans le vecteur).
#[derive(Debug, Clone)]
struct UserRecord {
    id: Uuid,
    external_id: Option<String>,
    user_name: String,
    name: Option<Name>,
    display_name: Option<String>,
    emails: Vec<Email>,
    active: bool,
    /// Hors modèle de sortie : jamais sérialisé, jamais renvoyé.
    password: Option<String>,
    employee_number: Option<String>,
    department: Option<String>,
    manager_id: Option<Uuid>,
    created: DateTime<Utc>,
    last_modified: DateTime<Utc>,
    /// `meta.version` : 1 à la création, +1 à chaque écriture.
    version: i64,
}

/// Enregistrement `groups` : l'appartenance vit ici (elle ne se modifie
/// que par `Group.members`, invariant SPEC.md).
#[derive(Debug, Clone)]
struct GroupRecord {
    id: Uuid,
    external_id: Option<String>,
    display_name: String,
    /// L'appartenance vit ici. Le `display` des fixtures `add_group` est
    /// inséré tel quel ; les écritures de l'API le recalculent depuis le
    /// userName (comme le LEFT JOIN de `pg.rs`).
    members: Vec<MemberRef>,
    created: DateTime<Utc>,
    last_modified: DateTime<Utc>,
    /// `meta.version` : 1 à la création, +1 à chaque écriture.
    version: i64,
}

/// Annuaire volatil, sûr pour un usage concurrent (`RwLock`). Ordre de
/// verrouillage constant (users puis groups) : pas d'interblocement.
#[derive(Debug, Default)]
pub struct InMemoryDirectory {
    users: RwLock<Vec<UserRecord>>,
    groups: RwLock<Vec<GroupRecord>>,
}

impl InMemoryDirectory {
    pub fn new() -> Self {
        Self::default()
    }

    /// Insère une ressource `User` telle quelle (fixture de test).
    /// `groups` est ignoré : recalculé depuis l'appartenance réelle.
    pub fn add_user(&self, user: User) {
        let rec = UserRecord {
            id: user.id,
            external_id: user.external_id,
            user_name: user.user_name,
            name: user.name,
            display_name: user.display_name,
            emails: user.emails,
            active: user.active,
            password: None,
            employee_number: user
                .enterprise
                .as_ref()
                .and_then(|e| e.employee_number.clone()),
            department: user.enterprise.as_ref().and_then(|e| e.department.clone()),
            manager_id: user
                .enterprise
                .as_ref()
                .and_then(|e| e.manager.as_ref().map(|m| m.value)),
            created: user.meta.created,
            last_modified: user.meta.last_modified,
            version: user.meta.version,
        };
        self.users
            .write()
            .expect("in_memory lock poisoned")
            .push(rec);
    }

    /// Insère une ressource `Group` telle quelle (fixture de test).
    pub fn add_group(&self, group: Group) {
        let rec = GroupRecord {
            id: group.id,
            external_id: group.external_id,
            display_name: group.display_name,
            members: group.members,
            created: group.meta.created,
            last_modified: group.meta.last_modified,
            version: group.meta.version,
        };
        self.groups
            .write()
            .expect("in_memory lock poisoned")
            .push(rec);
    }

    /// Mot de passe stocké pour un utilisateur (jamais exposé par HTTP ;
    /// helper de test pour vérifier la sémantique PUT/PATCH du fake).
    pub fn password_of(&self, id: Uuid) -> Option<String> {
        self.users
            .read()
            .expect("in_memory lock poisoned")
            .iter()
            .find(|u| u.id == id)
            .and_then(|u| u.password.clone())
    }
}

// ------------------------------------------------------------- lectures

fn user_meta(rec: &UserRecord) -> Meta {
    Meta {
        resource_type: "User".to_string(),
        created: rec.created,
        last_modified: rec.last_modified,
        location: None,
        version: rec.version,
    }
}

fn group_meta(rec: &GroupRecord) -> Meta {
    Meta {
        resource_type: "Group".to_string(),
        created: rec.created,
        last_modified: rec.last_modified,
        location: None,
        version: rec.version,
    }
}

/// `User.groups` : recalculé depuis l'appartenance, trié par displayName.
fn groups_of(groups: &[GroupRecord], user_id: Uuid) -> Vec<GroupRef> {
    let mut refs: Vec<GroupRef> = groups
        .iter()
        .filter(|g| g.members.iter().any(|m| m.value == user_id))
        .map(|g| GroupRef {
            value: g.id,
            display: Some(g.display_name.clone()),
            ref_: None,
        })
        .collect();
    refs.sort_by(|a, b| a.display.cmp(&b.display));
    refs
}

/// `Group.members` : tels que stockés (le display des écritures API est
/// déjà le userName, cf. `resolve_members`), filtrés sur les utilisateurs
/// existants, triés par display.
fn members_of(users: &[UserRecord], group: &GroupRecord) -> Vec<MemberRef> {
    let mut members: Vec<MemberRef> = group
        .members
        .iter()
        .filter(|m| users.iter().any(|u| u.id == m.value))
        .cloned()
        .collect();
    members.sort_by(|a, b| a.display.cmp(&b.display));
    members
}

/// Extension enterprise d'un enregistrement (None si tout est vide).
fn enterprise_of(rec: &UserRecord, users: &[UserRecord]) -> Option<EnterpriseUser> {
    let manager = rec.manager_id.map(|value| ManagerRef {
        value,
        display: users
            .iter()
            .find(|u| u.id == value)
            .map(|u| u.user_name.clone()),
    });
    if rec.employee_number.is_none() && rec.department.is_none() && manager.is_none() {
        None
    } else {
        Some(EnterpriseUser {
            employee_number: rec.employee_number.clone(),
            department: rec.department.clone(),
            manager,
        })
    }
}

/// Modèle `User` complet (lecture seule sur les verrous).
fn user_model(rec: &UserRecord, groups: &[GroupRecord], users: &[UserRecord]) -> User {
    User {
        id: rec.id,
        external_id: rec.external_id.clone(),
        user_name: rec.user_name.clone(),
        name: rec.name.clone(),
        display_name: rec.display_name.clone(),
        emails: rec.emails.clone(),
        active: rec.active,
        groups: groups_of(groups, rec.id),
        enterprise: enterprise_of(rec, users),
        meta: user_meta(rec),
    }
}

/// Modèle `Group` complet.
fn group_model(rec: &GroupRecord, users: &[UserRecord]) -> Group {
    Group {
        id: rec.id,
        external_id: rec.external_id.clone(),
        display_name: rec.display_name.clone(),
        members: members_of(users, rec),
        meta: group_meta(rec),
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
    Page {
        total_results,
        items,
    }
}

// ------------------------------------------------------------ validation

fn invalid(msg: &str) -> DirectoryError {
    DirectoryError::Invalid(msg.to_string())
}

/// Équivaut mémoire de la contrainte `users_user_name_ci` : unicité
/// insensible à la casse, en excluant l'id visé (PUT/PATCH).
fn check_user_name(
    users: &[UserRecord],
    user_name: &str,
    except: Option<Uuid>,
) -> Result<(), DirectoryError> {
    if users
        .iter()
        .any(|u| Some(u.id) != except && u.user_name.eq_ignore_ascii_case(user_name))
    {
        return Err(DirectoryError::Uniqueness("users_user_name_ci".into()));
    }
    Ok(())
}

/// Équivalent mémoire de la contrainte `groups_display_name_ci`.
fn check_display_name(
    groups: &[GroupRecord],
    display_name: &str,
    except: Option<Uuid>,
) -> Result<(), DirectoryError> {
    if groups
        .iter()
        .any(|g| Some(g.id) != except && g.display_name.eq_ignore_ascii_case(display_name))
    {
        return Err(DirectoryError::Uniqueness("groups_display_name_ci".into()));
    }
    Ok(())
}

/// Équivalent mémoire de la clé étrangère `manager_id`.
fn check_manager(users: &[UserRecord], manager: Option<Uuid>) -> Result<(), DirectoryError> {
    if let Some(id) = manager {
        if !users.iter().any(|u| u.id == id) {
            return Err(invalid("référence manager inexistante"));
        }
    }
    Ok(())
}

/// Équivalent mémoire de la clé étrangère `memberships.user_id` : un
/// membre inconnu invalide l'écriture entière. Dédoublonne en conservant
/// l'ordre (comme `dedup_members` du Core).
fn resolve_members(
    users: &[UserRecord],
    members: &[MemberRef],
) -> Result<Vec<MemberRef>, DirectoryError> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for m in members {
        let Some(user) = users.iter().find(|u| u.id == m.value) else {
            return Err(invalid("référence membre inexistante"));
        };
        if seen.insert(m.value) {
            out.push(MemberRef {
                value: m.value,
                display: Some(user.user_name.clone()),
                ref_: None,
            });
        }
    }
    Ok(out)
}

/// Les trois attributs scalaires d'un `UserInput.enterprise`.
fn enterprise_parts(
    enterprise: &Option<EnterpriseUser>,
) -> (Option<String>, Option<String>, Option<Uuid>) {
    match enterprise {
        None => (None, None, None),
        Some(e) => (
            e.employee_number.clone(),
            e.department.clone(),
            e.manager.as_ref().map(|m| m.value),
        ),
    }
}

#[async_trait]
impl Directory for InMemoryDirectory {
    /// A3 : le fake en mémoire ne journalise pas d'audit (comme
    /// `audit_service_bind` avant lui) — no-op explicite, le trait fournit
    /// déjà ce défaut.
    async fn audit_bind_attempt(
        &self,
        _dn: &str,
        _success: bool,
        _detail: &str,
    ) -> Result<(), DirectoryError> {
        Ok(())
    }

    async fn list_users(&self, req: PageReq) -> Result<Page<User>, DirectoryError> {
        let users = self.users.read().expect("in_memory lock poisoned").clone();
        let groups = self.groups.read().expect("in_memory lock poisoned").clone();
        let mut sorted = users.clone();
        sorted.sort_by_key(|u| u.user_name.to_lowercase());
        let items = sorted
            .iter()
            .map(|rec| user_model(rec, &groups, &users))
            .collect::<Vec<_>>();
        Ok(page(&items, req))
    }

    async fn get_user(&self, id: Uuid) -> Result<Option<User>, DirectoryError> {
        let users = self.users.read().expect("in_memory lock poisoned");
        let Some(rec) = users.iter().find(|u| u.id == id) else {
            return Ok(None);
        };
        let groups = self.groups.read().expect("in_memory lock poisoned");
        Ok(Some(user_model(rec, &groups, &users)))
    }

    async fn list_groups(&self, req: PageReq) -> Result<Page<Group>, DirectoryError> {
        let users = self.users.read().expect("in_memory lock poisoned").clone();
        let groups = self.groups.read().expect("in_memory lock poisoned").clone();
        let mut sorted = groups.clone();
        sorted.sort_by(|a, b| a.display_name.cmp(&b.display_name));
        let items = sorted
            .iter()
            .map(|rec| group_model(rec, &users))
            .collect::<Vec<_>>();
        Ok(page(&items, req))
    }

    async fn get_group(&self, id: Uuid) -> Result<Option<Group>, DirectoryError> {
        let users = self.users.read().expect("in_memory lock poisoned");
        let groups = self.groups.read().expect("in_memory lock poisoned");
        let Some(rec) = groups.iter().find(|g| g.id == id) else {
            return Ok(None);
        };
        Ok(Some(group_model(rec, &users)))
    }

    /// Liste filtrée : le filtre a été validé par `parse_filter`. Les
    /// erreurs d'évaluation (attribut inconnu, type invalide) remontent
    /// en `Invalid` — la vue les traduit en 400 invalidFilter.
    async fn list_users_filtered(
        &self,
        filter: &ScimFilter,
        req: PageReq,
    ) -> Result<Page<User>, DirectoryError> {
        let users = self.users.read().expect("in_memory lock poisoned").clone();
        let groups = self.groups.read().expect("in_memory lock poisoned").clone();
        // Évaluation sur le modèle de sortie — ce que HTTP observe — par
        // l'évaluateur GÉNÉRIQUE du Core (même liste blanche et mêmes
        // sémantiques que le compilateur SQL : plus de duplication).
        let mut matched = Vec::new();
        for rec in &users {
            let model = user_model(rec, &groups, &users);
            if eval::eval_user(filter, &model)? {
                matched.push(model);
            }
        }
        matched.sort_by_key(|u| u.user_name.to_lowercase());
        Ok(page(&matched, req))
    }

    async fn list_groups_filtered(
        &self,
        filter: &ScimFilter,
        req: PageReq,
    ) -> Result<Page<Group>, DirectoryError> {
        let users = self.users.read().expect("in_memory lock poisoned").clone();
        let groups = self.groups.read().expect("in_memory lock poisoned").clone();
        // Même évaluateur générique que les utilisateurs (`filter::eval`).
        let mut matched = Vec::new();
        for rec in &groups {
            let model = group_model(rec, &users);
            if eval::eval_group(filter, &model)? {
                matched.push(model);
            }
        }
        matched.sort_by(|a, b| a.display_name.cmp(&b.display_name));
        Ok(page(&matched, req))
    }

    // --- M2 : écritures --------------------------------------------------

    async fn create_user(&self, input: UserInput) -> Result<User, DirectoryError> {
        let mut users = self.users.write().expect("in_memory lock poisoned");
        check_user_name(&users, &input.user_name, None)?;
        let (employee_number, department, manager_id) = enterprise_parts(&input.enterprise);
        check_manager(&users, manager_id)?;
        let now = Utc::now();
        let rec = UserRecord {
            id: Uuid::new_v4(),
            external_id: input.external_id,
            user_name: input.user_name,
            name: input.name,
            display_name: input.display_name,
            emails: input.emails,
            active: input.active.unwrap_or(true),
            password: input.password,
            employee_number,
            department,
            manager_id,
            created: now,
            last_modified: now,
            version: 1,
        };
        tracing::info!(resource = "User", id = %rec.id, source = "scim", operation = "create", "utilisateur créé");
        users.push(rec.clone());
        let groups = self.groups.read().expect("in_memory lock poisoned").clone();
        Ok(user_model(&rec, &groups, &users))
    }

    async fn create_group(&self, input: GroupInput) -> Result<Group, DirectoryError> {
        let users = self.users.read().expect("in_memory lock poisoned").clone();
        let mut groups = self.groups.write().expect("in_memory lock poisoned");
        check_display_name(&groups, &input.display_name, None)?;
        let members = resolve_members(&users, &input.members)?;
        let now = Utc::now();
        let rec = GroupRecord {
            id: Uuid::new_v4(),
            external_id: input.external_id,
            display_name: input.display_name,
            members,
            created: now,
            last_modified: now,
            version: 1,
        };
        tracing::info!(resource = "Group", id = %rec.id, source = "scim", operation = "create", "groupe créé");
        groups.push(rec.clone());
        Ok(group_model(&rec, &users))
    }

    /// RFC 7644 §3.5.1 : remplacement. Tout attribut modifiable omis est
    /// effacé, SAUF `password` et `active` conservés quand ils valent
    /// `None` (sémantique Core/SPEC M2). `NotFound` si l'id n'existe pas.
    async fn replace_user(&self, id: Uuid, input: UserInput) -> Result<User, DirectoryError> {
        let mut users = self.users.write().expect("in_memory lock poisoned");
        let Some(existing) = users.iter().find(|u| u.id == id).cloned() else {
            return Err(DirectoryError::NotFound);
        };
        check_user_name(&users, &input.user_name, Some(id))?;
        let (employee_number, department, manager_id) = enterprise_parts(&input.enterprise);
        check_manager(&users, manager_id)?;
        let rec = UserRecord {
            id,
            external_id: input.external_id,
            user_name: input.user_name,
            name: input.name,
            display_name: input.display_name,
            emails: input.emails,
            active: input.active.unwrap_or(existing.active),
            password: input.password.or(existing.password),
            employee_number,
            department,
            manager_id,
            created: existing.created,
            last_modified: Utc::now(),
            version: existing.version + 1,
        };
        *users.iter_mut().find(|u| u.id == id).expect("déjà vérifié") = rec.clone();
        tracing::info!(resource = "User", id = %id, source = "scim", operation = "replace", "utilisateur remplacé");
        let groups = self.groups.read().expect("in_memory lock poisoned").clone();
        Ok(user_model(&rec, &groups, &users))
    }

    async fn replace_group(&self, id: Uuid, input: GroupInput) -> Result<Group, DirectoryError> {
        let users = self.users.read().expect("in_memory lock poisoned").clone();
        let mut groups = self.groups.write().expect("in_memory lock poisoned");
        let Some(existing) = groups.iter().find(|g| g.id == id).cloned() else {
            return Err(DirectoryError::NotFound);
        };
        check_display_name(&groups, &input.display_name, Some(id))?;
        let members = resolve_members(&users, &input.members)?;
        let rec = GroupRecord {
            id,
            external_id: input.external_id,
            display_name: input.display_name,
            members,
            created: existing.created,
            last_modified: Utc::now(),
            version: existing.version + 1,
        };
        *groups
            .iter_mut()
            .find(|g| g.id == id)
            .expect("déjà vérifié") = rec.clone();
        tracing::info!(resource = "Group", id = %id, source = "scim", operation = "replace", "groupe remplacé");
        Ok(group_model(&rec, &users))
    }

    /// `NotFound` si absent ; supprime aussi les appartenances (équivalent
    /// du ON DELETE CASCADE, invariant « User.groups dérive de members »).
    async fn delete_user(&self, id: Uuid) -> Result<(), DirectoryError> {
        let mut users = self.users.write().expect("in_memory lock poisoned");
        let before = users.len();
        users.retain(|u| u.id != id);
        if users.len() == before {
            return Err(DirectoryError::NotFound);
        }
        // Comme PostgreSQL : les personnes encadrées perdent leur manager
        // et les groupes un membre, leurs versions croissent.
        let now = Utc::now();
        for u in users.iter_mut().filter(|u| u.manager_id == Some(id)) {
            u.manager_id = None;
            u.version += 1;
            u.last_modified = now;
        }
        drop(users);
        let mut groups = self.groups.write().expect("in_memory lock poisoned");
        for g in groups.iter_mut() {
            let members = g.members.len();
            g.members.retain(|m| m.value != id);
            if g.members.len() != members {
                g.version += 1;
                g.last_modified = now;
            }
        }
        tracing::info!(resource = "User", id = %id, source = "scim", operation = "delete", "utilisateur supprimé");
        Ok(())
    }

    async fn delete_group(&self, id: Uuid) -> Result<(), DirectoryError> {
        let mut groups = self.groups.write().expect("in_memory lock poisoned");
        let before = groups.len();
        groups.retain(|g| g.id != id);
        if groups.len() == before {
            return Err(DirectoryError::NotFound);
        }
        tracing::info!(resource = "Group", id = %id, source = "scim", operation = "delete", "groupe supprimé");
        Ok(())
    }

    /// PATCH atomique : les opérations s'appliquent via
    /// `ldap_scim_core::patch` — LA source de vérité des sémantiques
    /// RFC 7644 §3.5.2, partagée avec l'adapter PostgreSQL — sur un état
    /// chargé de l'enregistrement ; l'enregistrement n'est réécrit qu'au
    /// succès complet (équivalent de la transaction + FOR UPDATE du Core).
    async fn patch_user(&self, id: Uuid, ops: Vec<PatchOp>) -> Result<User, DirectoryError> {
        let mut users = self.users.write().expect("in_memory lock poisoned");
        let Some(existing) = users.iter().find(|u| u.id == id).cloned() else {
            return Err(DirectoryError::NotFound);
        };
        let mut state = patch::UserState {
            external_id: existing.external_id.clone(),
            user_name: existing.user_name.clone(),
            name: existing.name.clone(),
            display_name: existing.display_name.clone(),
            emails: existing.emails.clone(),
            active: existing.active,
            password: patch::PasswordChange::Unchanged,
            employee_number: existing.employee_number.clone(),
            department: existing.department.clone(),
            manager_id: existing.manager_id,
        };
        patch::apply_user_ops(&mut state, &ops)?;
        // Contraintes vérifiées au commit, comme en base : unicité du
        // userName (insensible à la casse) et FK manager.
        check_user_name(&users, &state.user_name, Some(id))?;
        check_manager(&users, state.manager_id)?;
        let rec = UserRecord {
            id,
            external_id: state.external_id,
            user_name: state.user_name,
            name: state.name,
            display_name: state.display_name,
            emails: state.emails,
            active: state.active,
            // Le fake ne hache pas : stocké tel quel, jamais renvoyé
            // (pg.rs hacherait la même valeur à ce point).
            password: match state.password {
                patch::PasswordChange::Unchanged => existing.password,
                patch::PasswordChange::Removed => None,
                patch::PasswordChange::Set(plain) => Some(plain),
            },
            employee_number: state.employee_number,
            department: state.department,
            manager_id: state.manager_id,
            created: existing.created,
            last_modified: Utc::now(),
            // Un PATCH sans opération n'écrit rien (comme PostgreSQL).
            version: existing.version + i64::from(!ops.is_empty()),
        };
        *users.iter_mut().find(|u| u.id == id).expect("déjà vérifié") = rec.clone();
        tracing::info!(resource = "User", id = %id, source = "scim", operation = "patch", ops = ops.len(), "utilisateur patché");
        let groups = self.groups.read().expect("in_memory lock poisoned").clone();
        Ok(user_model(&rec, &groups, &users))
    }

    async fn patch_group(&self, id: Uuid, ops: Vec<PatchOp>) -> Result<Group, DirectoryError> {
        let users = self.users.read().expect("in_memory lock poisoned").clone();
        let mut groups = self.groups.write().expect("in_memory lock poisoned");
        let Some(existing) = groups.iter().find(|g| g.id == id).cloned() else {
            return Err(DirectoryError::NotFound);
        };
        // Même source de vérité que PostgreSQL : `ldap_scim_core::patch`.
        let mut state = patch::GroupState {
            external_id: existing.external_id.clone(),
            display_name: existing.display_name.clone(),
            members: existing.members.iter().map(|m| m.value).collect(),
        };
        patch::apply_group_ops(&mut state, &ops)?;
        let members: Vec<MemberRef> = state
            .members
            .into_iter()
            .map(|value| MemberRef {
                value,
                display: None,
                ref_: None,
            })
            .collect();
        // FK membres (un membre inconnu invalide le PATCH entier) et
        // display recalculé depuis le userName, comme à l'écriture.
        let rec = GroupRecord {
            id,
            external_id: state.external_id,
            display_name: state.display_name,
            members: resolve_members(&users, &members)?,
            created: existing.created,
            last_modified: Utc::now(),
            // Un PATCH sans opération n'écrit rien (comme PostgreSQL).
            version: existing.version + i64::from(!ops.is_empty()),
        };
        check_display_name(&groups, &rec.display_name, Some(id))?;
        *groups
            .iter_mut()
            .find(|g| g.id == id)
            .expect("déjà vérifié") = rec.clone();
        tracing::info!(resource = "Group", id = %id, source = "scim", operation = "patch", ops = ops.len(), "groupe patché");
        Ok(group_model(&rec, &users))
    }
}
