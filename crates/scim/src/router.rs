use axum::Router;

/// Router SCIM monté sous `/scim/v2`. Implémenté en M1.
pub fn router<D: ldap_scim_core::Directory + 'static>(_dir: D) -> Router {
    Router::new()
}
