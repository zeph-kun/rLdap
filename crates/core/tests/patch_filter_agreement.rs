//! Accord PATCH ↔ lecture : un même filtre de valeur doit désigner les
//! mêmes éléments quand il sélectionne la cible d'un PATCH
//! (`emails[value eq "…"]`) et quand il filtre une lecture
//! (`emails.value eq "…"`). Les deux chemins comparent en caseIgnore ;
//! une dérive (ASCII d'un côté, Unicode de l'autre) rend ce test rouge.
//!
//! Pas de PostgreSQL : `patch` et `filter::eval` sont purs.

use chrono::Utc;
use ldap_scim_core::filter::{eval::eval_user, parse_filter, parse_path};
use ldap_scim_core::model::{Email, Meta, PatchOp, User};
use ldap_scim_core::patch::{PasswordChange, UserState, apply_user_ops};
use uuid::Uuid;

const EMAIL: &str = "é.dupont@exemple.fr";

fn emails() -> Vec<Email> {
    vec![Email {
        value: EMAIL.to_string(),
        email_type: Some("Work".to_string()),
        primary: Some(true),
    }]
}

fn state() -> UserState {
    UserState {
        external_id: None,
        user_name: "dupont".into(),
        name: None,
        display_name: None,
        emails: emails(),
        active: true,
        password: PasswordChange::Unchanged,
        employee_number: None,
        department: None,
        manager_id: None,
    }
}

fn user() -> User {
    let now = Utc::now();
    User {
        id: Uuid::new_v4(),
        external_id: None,
        user_name: "dupont".into(),
        name: None,
        display_name: None,
        emails: emails(),
        active: true,
        groups: vec![],
        enterprise: None,
        meta: Meta {
            resource_type: "User".into(),
            created: now,
            last_modified: now,
            location: None,
            version: 1,
        },
    }
}

/// `true` quand le PATCH `remove emails[<cond>]` retire l'élément.
fn patch_selects(cond: &str) -> bool {
    let mut s = state();
    let path = parse_path(&format!("emails[{cond}]")).unwrap();
    apply_user_ops(&mut s, &[PatchOp::Remove { path: Some(path) }]).unwrap();
    s.emails.is_empty()
}

/// `true` quand le GET `emails.<cond>` retient l'utilisateur.
fn get_selects(cond: &str) -> bool {
    let filter = parse_filter(&format!("emails.{cond}")).unwrap();
    eval_user(&filter, &user()).unwrap()
}

#[test]
fn patch_et_lecture_s_accordent_sur_la_casse() {
    let conditions = [
        // La casse ASCII seule.
        r#"value eq "É.DUPONT@exemple.fr""#,
        r#"value eq "é.dupont@EXEMPLE.fr""#,
        // Le non-ASCII : c'est ici que `eq` dérivait.
        r#"value eq "É.dupont@exemple.fr""#,
        r#"value eq "É.DUPONT@EXEMPLE.FR""#,
        r#"value co "É.DUP""#,
        r#"value sw "É.""#,
        r#"type eq "WORK""#,
        // Négatifs : les deux doivent refuser.
        r#"value eq "e.dupont@exemple.fr""#,
        r#"value co "autre""#,
        r#"value sw "dupont""#,
    ];
    for cond in conditions {
        assert_eq!(
            patch_selects(cond),
            get_selects(cond),
            "PATCH et GET divergent sur `{cond}`"
        );
    }
}

#[test]
fn eq_non_ascii_selectionne_dans_patch() {
    assert!(patch_selects(r#"value eq "É.dupont@exemple.fr""#));
}
