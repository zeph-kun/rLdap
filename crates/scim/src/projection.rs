//! Paramètres `attributes` et `excludedAttributes` (RFC 7644 §3.4.2.5 et
//! §3.9) : la réponse ne porte que les attributs demandés, ou tous sauf
//! ceux exclus. Les IdP (Entra ID, Okta) demandent `excludedAttributes=members`
//! sur `/Groups` pour ne pas recevoir les 10 000 membres d'un gros groupe.
//!
//! La projection s'applique à la ressource sérialisée. `id` et `schemas`
//! sont toujours rendus (RFC 7643 §3.1 : `returned: always`). `attributes`
//! l'emporte sur `excludedAttributes` s'ils sont présents ensemble. Sans
//! paramètre, rien ne change et la ressource n'est pas convertie.

use crate::defs;
use crate::error::ScimError;
use serde::Serialize;
use serde_json::{Map, Value};

/// Attributs toujours rendus (RFC 7643 §3.1).
const ALWAYS: [&str; 2] = ["id", "schemas"];

/// `urn:…:User:manager.value` : extension éventuelle, attribut, sous-attribut.
/// Noms en minuscules (insensibles à la casse, RFC 7643 §2.1).
#[derive(Debug, PartialEq)]
struct Path {
    /// URN d'extension (`None` : attribut du schéma de base).
    extension: Option<&'static str>,
    /// Vide : toute l'extension.
    attr: String,
    sub: Option<String>,
}

enum Mode {
    All,
    Only(Vec<Path>),
    Except(Vec<Path>),
}

pub(crate) struct Projection(Mode);

impl Projection {
    /// Lit `attributes` et `excludedAttributes` dans la query (clés déjà en
    /// minuscules). Un nom inconnu n'est pas une erreur : il ne désigne rien.
    pub(crate) fn from_params(params: &[(String, String)]) -> Projection {
        let last = |key: &str| {
            params
                .iter()
                .filter(|(k, v)| k == key && !v.trim().is_empty())
                .map(|(_, v)| v.as_str())
                .next_back()
        };
        if let Some(raw) = last("attributes") {
            Projection(Mode::Only(parse_paths(raw)))
        } else if let Some(raw) = last("excludedattributes") {
            Projection(Mode::Except(parse_paths(raw)))
        } else {
            Projection(Mode::All)
        }
    }

    pub(crate) fn is_all(&self) -> bool {
        matches!(self.0, Mode::All)
    }

    /// La ressource sérialisée et projetée.
    pub(crate) fn render<T: Serialize>(&self, resource: &T) -> Result<Value, ScimError> {
        let mut value = serde_json::to_value(resource).map_err(|e| {
            ScimError::new(
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                format!("serialization failed: {e}"),
            )
        })?;
        self.apply(&mut value);
        Ok(value)
    }

    fn apply(&self, resource: &mut Value) {
        let Value::Object(object) = resource else {
            return;
        };
        match &self.0 {
            Mode::All => {}
            Mode::Only(paths) => keep_only(object, paths),
            Mode::Except(paths) => remove(object, paths),
        }
    }
}

fn parse_paths(raw: &str) -> Vec<Path> {
    raw.split(',')
        .filter_map(|p| parse_path(p.trim()))
        .collect()
}

fn parse_path(raw: &str) -> Option<Path> {
    if raw.is_empty() {
        return None;
    }
    let lower = raw.to_ascii_lowercase();
    let (extension, rest) = if lower.starts_with("urn:") {
        // Le schéma de base se confond avec une absence de préfixe.
        let (urn, rest) = [defs::URN_ENTERPRISE, defs::URN_USER, defs::URN_GROUP]
            .into_iter()
            .find_map(|urn| {
                let rest = lower.strip_prefix(&urn.to_ascii_lowercase())?;
                Some((urn, rest.strip_prefix(':').unwrap_or(rest)))
            })?;
        (
            (urn == defs::URN_ENTERPRISE).then_some(urn),
            rest.to_string(),
        )
    } else {
        (None, lower)
    };
    let (attr, sub) = match rest.split_once('.') {
        Some((attr, sub)) => (attr.to_string(), Some(sub.to_string())),
        None => (rest, None),
    };
    // Un schéma de base seul (`urn:…:User`) ne désigne rien de précis.
    if attr.is_empty() && extension.is_none() {
        return None;
    }
    Some(Path {
        extension,
        attr,
        sub,
    })
}

/// L'extension que désigne cette clé de premier niveau, si c'en est une.
fn extension_of(key: &str) -> Option<&'static str> {
    key.eq_ignore_ascii_case(defs::URN_ENTERPRISE)
        .then_some(defs::URN_ENTERPRISE)
}

fn keep_only(object: &mut Map<String, Value>, paths: &[Path]) {
    object.retain(|key, value| {
        if ALWAYS.iter().any(|a| key.eq_ignore_ascii_case(a)) {
            return true;
        }
        if let Some(urn) = extension_of(key) {
            let wanted: Vec<&Path> = paths.iter().filter(|p| p.extension == Some(urn)).collect();
            if wanted.iter().any(|p| p.attr.is_empty()) {
                return true;
            }
            if let Value::Object(inner) = value {
                inner.retain(|k, v| select(k, v, &wanted));
                return !inner.is_empty();
            }
            return false;
        }
        let wanted: Vec<&Path> = paths.iter().filter(|p| p.extension.is_none()).collect();
        select(key, value, &wanted)
    });
}

/// Garde `key` si un chemin la vise ; un sous-attribut ne garde que lui.
fn select(key: &str, value: &mut Value, wanted: &[&Path]) -> bool {
    let matching: Vec<&&Path> = wanted
        .iter()
        .filter(|p| p.attr.eq_ignore_ascii_case(key))
        .collect();
    if matching.is_empty() {
        return false;
    }
    if matching.iter().any(|p| p.sub.is_none()) {
        return true;
    }
    let subs: Vec<&str> = matching.iter().filter_map(|p| p.sub.as_deref()).collect();
    for_each_object(value, |o| {
        o.retain(|k, _| subs.iter().any(|s| s.eq_ignore_ascii_case(k)));
    });
    true
}

fn remove(object: &mut Map<String, Value>, paths: &[Path]) {
    for path in paths {
        if path.extension.is_some() {
            let Some(inner) = object
                .iter_mut()
                .find(|(k, _)| extension_of(k) == path.extension)
                .map(|(_, v)| v)
            else {
                continue;
            };
            if path.attr.is_empty() {
                object.retain(|k, _| extension_of(k) != path.extension);
            } else if let Value::Object(inner) = inner {
                drop_attr(inner, &path.attr, path.sub.as_deref());
            }
        } else {
            drop_attr(object, &path.attr, path.sub.as_deref());
        }
    }
}

/// Retire l'attribut, ou son seul sous-attribut. Jamais `id` ni `schemas`.
fn drop_attr(object: &mut Map<String, Value>, attr: &str, sub: Option<&str>) {
    if ALWAYS.iter().any(|a| a.eq_ignore_ascii_case(attr)) {
        return;
    }
    match sub {
        None => object.retain(|k, _| !k.eq_ignore_ascii_case(attr)),
        Some(sub) => {
            for (_, value) in object
                .iter_mut()
                .filter(|(k, _)| k.eq_ignore_ascii_case(attr))
            {
                for_each_object(value, |o| o.retain(|k, _| !k.eq_ignore_ascii_case(sub)));
            }
        }
    }
}

/// Un objet, ou chaque objet d'un tableau (attribut multivalué).
fn for_each_object(value: &mut Value, mut f: impl FnMut(&mut Map<String, Value>)) {
    match value {
        Value::Object(o) => f(o),
        Value::Array(items) => {
            for item in items {
                if let Value::Object(o) = item {
                    f(o);
                }
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn user() -> Value {
        json!({
            "schemas": [defs::URN_USER, defs::URN_ENTERPRISE],
            "id": "1",
            "userName": "alice",
            "name": {"givenName": "Alice", "familyName": "Martin"},
            "emails": [{"value": "a@x", "type": "work"}, {"value": "b@x"}],
            "meta": {"resourceType": "User"},
            defs::URN_ENTERPRISE: {"department": "R&D", "manager": {"value": "2"}},
        })
    }

    fn project(query: &str) -> Value {
        let params: Vec<(String, String)> = query
            .split('&')
            .filter_map(|p| p.split_once('='))
            .map(|(k, v)| (k.to_ascii_lowercase(), v.to_string()))
            .collect();
        let mut value = user();
        let projection = Projection::from_params(&params);
        projection.apply(&mut value);
        value
    }

    #[test]
    fn sans_parametre_rien_ne_change() {
        assert_eq!(project(""), user());
        assert_eq!(project("attributes="), user());
    }

    #[test]
    fn attributes_garde_id_schemas_et_la_demande() {
        assert_eq!(
            project("attributes=userName"),
            json!({"schemas": [defs::URN_USER, defs::URN_ENTERPRISE], "id": "1", "userName": "alice"})
        );
        let v = project("attributes=NAME.givenName,emails.value");
        assert_eq!(v["name"], json!({"givenName": "Alice"}));
        assert_eq!(v["emails"], json!([{"value": "a@x"}, {"value": "b@x"}]));
        assert!(v.get("userName").is_none());
    }

    #[test]
    fn attributes_vise_l_extension_par_son_urn() {
        let v = project(&format!("attributes={}:department", defs::URN_ENTERPRISE));
        assert_eq!(v[defs::URN_ENTERPRISE], json!({"department": "R&D"}));
        assert!(v.get("name").is_none());
        let v = project(&format!("attributes={}", defs::URN_ENTERPRISE));
        assert_eq!(v[defs::URN_ENTERPRISE], user()[defs::URN_ENTERPRISE]);
        // Un attribut de l'extension sans son URN ne désigne rien.
        assert!(
            project("attributes=department")
                .get(defs::URN_ENTERPRISE)
                .is_none()
        );
    }

    #[test]
    fn excluded_attributes_retire_sans_toucher_id_ni_schemas() {
        let v = project("excludedAttributes=name,emails.type,id,schemas");
        assert!(v.get("name").is_none());
        assert_eq!(v["emails"], json!([{"value": "a@x"}, {"value": "b@x"}]));
        assert_eq!(v["id"], "1");
        assert!(v.get("schemas").is_some());
        assert_eq!(v["userName"], "alice");
    }

    #[test]
    fn excluded_attributes_retire_dans_l_extension() {
        let v = project(&format!(
            "excludedAttributes={}:manager",
            defs::URN_ENTERPRISE
        ));
        assert_eq!(v[defs::URN_ENTERPRISE], json!({"department": "R&D"}));
        let v = project(&format!("excludedAttributes={}", defs::URN_ENTERPRISE));
        assert!(v.get(defs::URN_ENTERPRISE).is_none());
    }

    #[test]
    fn attributes_l_emporte_sur_excluded_attributes() {
        let v = project("attributes=userName&excludedAttributes=userName");
        assert_eq!(v["userName"], "alice");
        assert!(v.get("name").is_none());
    }
}
