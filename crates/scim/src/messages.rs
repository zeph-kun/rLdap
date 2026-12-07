//! Enveloppes de messages SCIM communes aux endpoints de liste
//! (RFC 7644 §3.4.2) : ListResponse avec `totalResults`, `startIndex`,
//! `itemsPerPage` (nombre d'items réellement renvoyés) et `Resources`.

use serde::Serialize;

pub(crate) const LIST_RESPONSE: &str =
    "urn:ietf:params:scim:api:messages:2.0:ListResponse";

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ListResponse<T> {
    schemas: [&'static str; 1],
    pub(crate) total_results: i64,
    pub(crate) start_index: i64,
    pub(crate) items_per_page: usize,
    /// La RFC écrit `Resources` avec un R majuscule, hors de portée du
    /// `rename_all = "camelCase"` appliqué au reste de l'enveloppe.
    #[serde(rename = "Resources")]
    pub(crate) resources: Vec<T>,
}

impl<T> ListResponse<T> {
    pub(crate) fn new(
        total_results: i64,
        start_index: i64,
        items: Vec<T>,
    ) -> Self {
        let items_per_page = items.len();
        Self {
            schemas: [LIST_RESPONSE],
            total_results,
            start_index,
            items_per_page,
            resources: items,
        }
    }
}
