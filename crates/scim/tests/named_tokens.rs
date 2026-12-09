//! Tokens SCIM nommés : le nom du token est l'acteur d'audit des écritures
//! faites avec lui ; un token de la liste simple garde `scim-client`.

use async_trait::async_trait;
use axum::body::Body;
use ldap_scim_core::actor;
use ldap_scim_core::memory::InMemoryDirectory;
use ldap_scim_core::{
    Directory, DirectoryError, Group, Page, PageReq, ScimFilter, User, UserInput,
};
use ldap_scim_scim::router_with_named_tokens;
use std::sync::{Arc, Mutex};
use tower::util::ServiceExt;
use uuid::Uuid;

/// Annuaire en mémoire qui note l'acteur ambiant de chaque création.
#[derive(Clone, Default)]
struct Spy {
    inner: Arc<InMemoryDirectory>,
    actors: Arc<Mutex<Vec<String>>>,
}

#[async_trait]
impl Directory for Spy {
    async fn list_users(&self, page: PageReq) -> Result<Page<User>, DirectoryError> {
        self.inner.list_users(page).await
    }
    async fn get_user(&self, id: Uuid) -> Result<Option<User>, DirectoryError> {
        self.inner.get_user(id).await
    }
    async fn list_groups(&self, page: PageReq) -> Result<Page<Group>, DirectoryError> {
        self.inner.list_groups(page).await
    }
    async fn get_group(&self, id: Uuid) -> Result<Option<Group>, DirectoryError> {
        self.inner.get_group(id).await
    }
    async fn list_users_filtered(
        &self,
        filter: &ScimFilter,
        page: PageReq,
    ) -> Result<Page<User>, DirectoryError> {
        self.inner.list_users_filtered(filter, page).await
    }
    async fn create_user(&self, input: UserInput) -> Result<User, DirectoryError> {
        self.actors.lock().unwrap().push(actor::current().name);
        self.inner.create_user(input).await
    }
}

async fn send(app: &axum::Router, token: Option<&str>, user_name: &str) -> u16 {
    let mut request = axum::http::Request::builder()
        .method("POST")
        .uri("/scim/v2/Users")
        .header("content-type", "application/scim+json");
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    let body = format!(
        r#"{{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"{user_name}"}}"#
    );
    app.clone()
        .oneshot(request.body(Body::from(body)).unwrap())
        .await
        .unwrap()
        .status()
        .as_u16()
}

#[tokio::test]
async fn le_nom_du_token_est_l_acteur_de_l_ecriture() {
    let spy = Spy::default();
    let named = [
        ("okta".to_string(), "secret-okta".to_string()),
        ("rh".to_string(), "secret-rh".to_string()),
    ];
    let app = router_with_named_tokens(spy.clone(), "ancien-token", &named);

    assert_eq!(send(&app, Some("secret-okta"), "a").await, 201);
    assert_eq!(send(&app, Some("secret-rh"), "b").await, 201);
    assert_eq!(send(&app, Some("ancien-token"), "c").await, 201);
    assert_eq!(send(&app, Some("secret-okta"), "d").await, 201);
    assert_eq!(
        *spy.actors.lock().unwrap(),
        ["okta", "rh", actor::Actor::DEFAULT_NAME, "okta"]
    );

    // Token inconnu ou absent : refusé, rien d'écrit.
    assert_eq!(send(&app, Some("secret-oktA"), "e").await, 401);
    assert_eq!(send(&app, None, "f").await, 401);
    assert_eq!(spy.actors.lock().unwrap().len(), 4);
}

#[tokio::test]
async fn des_tokens_nommes_suffisent_sans_liste_simple() {
    let spy = Spy::default();
    let named = [("okta".to_string(), "secret-okta".to_string())];
    let app = router_with_named_tokens(spy.clone(), "", &named);
    assert_eq!(send(&app, Some("secret-okta"), "a").await, 201);
    // Un secret vide ne laisse pas entrer un `Bearer ` vide.
    let vide = [("x".to_string(), String::new())];
    let app = router_with_named_tokens(spy, "", &vide);
    assert_eq!(send(&app, Some(""), "b").await, 401);
}
