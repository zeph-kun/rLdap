//! Configuration du binaire unique (M6) : fichier TOML optionnel +
//! variables d'environnement.
//!
//! Ordre de priorité (12-factor : l'environnement l'emporte sur le
//! fichier, le fichier sur les défauts) :
//!
//! 1. défauts (ports non privilégiés, `dc=example,dc=org`, ...) ;
//! 2. fichier TOML dont le chemin est donné par `LDAP_SCIM_CONFIG` ;
//! 3. variables d'environnement (`DATABASE_URL`, `SCIM_BIND`,
//!    `SCIM_BEARER_TOKEN`, `LDAP_BIND`, `LDAP_READONLY_DN`,
//!    `LDAP_READONLY_PASSWORD`, `RUST_LOG`, ...), une variable définie
//!    et non vide écrase le fichier.
//!
//! Invariant sécurité SPEC.md : les secrets viennent de l'environnement
//! (ou du fichier, hors du dépôt) ; absence de token SCIM ou de mot de
//! passe readonly => erreur de démarrage claire.

use ldap_scim_core::kdf::{Kdf, KdfParams};
use serde::{Deserialize, Serialize};

/// Erreur de configuration : message destiné à l'opérateur au démarrage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError(pub String);

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "configuration invalide : {}", self.0)
    }
}

impl std::error::Error for ConfigError {}

/// Applique une variable d'environnement numérique (A3) : définie et non
/// vide => analyse et écrase ; mal formée => l'erreur est enregistrée dans
/// `config_errors` et `validate` refuse le démarrage (pas de repli
/// silencieux sur le défaut : l'opérateur doit l'apprendre).
fn set_num<T: std::str::FromStr + Copy>(
    get: &dyn Fn(&str) -> Option<String>,
    key: &str,
    slot: &mut T,
    errors: &mut Vec<String>,
) {
    if let Some(raw) = get(key) {
        match raw.parse() {
            Ok(value) => *slot = value,
            Err(_) => errors.push(format!("{key}={raw:?} : valeur numérique invalide")),
        }
    }
}

// ===========================================================================
// Exploitation : pool PostgreSQL (`DB_*`) et durcissement HTTP SCIM
// (`SCIM_*` hors secrets).
//
// Section regroupée : les champs vivent dans deux sous-structures aplaties
// dans `Config` (`#[serde(flatten)]`), les clés TOML restent à plat
// (`db_max_connections`, `scim_max_body_bytes`...). Chaque sous-structure
// porte ses défauts, son application de l'environnement et sa validation.
// ===========================================================================

/// Pool PostgreSQL du binaire.
///
/// Les défauts visent une instance de production : 32 connexions (les
/// lectures sont servies depuis la RAM, le pool ne sert qu'aux écritures,
/// à l'audit et à la synchro), un timeout d'acquisition court (5 s : un
/// pool saturé ou une base injoignable échoue vite au lieu d'empiler les
/// requêtes 30 s) et un `statement_timeout` serveur posé à chaque
/// connexion (30 s) contre les requêtes qui ne rendent jamais la main.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DbPoolConfig {
    /// `DB_MAX_CONNECTIONS` : taille maximale du pool (défaut 32).
    #[serde(rename = "db_max_connections")]
    pub max_connections: u32,
    /// `DB_MIN_CONNECTIONS` : connexions gardées ouvertes (défaut 2).
    #[serde(rename = "db_min_connections")]
    pub min_connections: u32,
    /// `DB_ACQUIRE_TIMEOUT_SECS` : attente maximale d'une connexion libre
    /// (défaut 5 s).
    #[serde(rename = "db_acquire_timeout_secs")]
    pub acquire_timeout_secs: u64,
    /// `DB_STATEMENT_TIMEOUT_MS` : `statement_timeout` PostgreSQL posé à
    /// chaque nouvelle connexion (défaut 30 000 ms ; 0 = désactivé, comme
    /// dans PostgreSQL).
    #[serde(rename = "db_statement_timeout_ms")]
    pub statement_timeout_ms: u64,
}

impl Default for DbPoolConfig {
    fn default() -> Self {
        Self {
            max_connections: 32,
            min_connections: 2,
            acquire_timeout_secs: 5,
            statement_timeout_ms: 30_000,
        }
    }
}

impl DbPoolConfig {
    /// Applique les variables `DB_*` (mêmes règles que les autres
    /// variables numériques : erreur enregistrée, jamais de repli).
    fn apply_env(&mut self, get: &dyn Fn(&str) -> Option<String>, errors: &mut Vec<String>) {
        set_num(get, "DB_MAX_CONNECTIONS", &mut self.max_connections, errors);
        set_num(get, "DB_MIN_CONNECTIONS", &mut self.min_connections, errors);
        set_num(
            get,
            "DB_ACQUIRE_TIMEOUT_SECS",
            &mut self.acquire_timeout_secs,
            errors,
        );
        set_num(
            get,
            "DB_STATEMENT_TIMEOUT_MS",
            &mut self.statement_timeout_ms,
            errors,
        );
    }

    /// Cohérence du pool : messages destinés à l'opérateur.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.max_connections < 1 {
            return Err(ConfigError(
                "DB_MAX_CONNECTIONS doit valoir au moins 1 (défaut : 32).".to_string(),
            ));
        }
        if self.min_connections > self.max_connections {
            return Err(ConfigError(format!(
                "DB_MIN_CONNECTIONS ({}) dépasse DB_MAX_CONNECTIONS ({}).",
                self.min_connections, self.max_connections
            )));
        }
        if self.acquire_timeout_secs < 1 {
            return Err(ConfigError(
                "DB_ACQUIRE_TIMEOUT_SECS doit valoir au moins 1 seconde (défaut : 5).".to_string(),
            ));
        }
        // PostgreSQL borne statement_timeout à INT_MAX millisecondes.
        if self.statement_timeout_ms > i32::MAX as u64 {
            return Err(ConfigError(format!(
                "DB_STATEMENT_TIMEOUT_MS dépasse le maximum de PostgreSQL ({} ms).",
                i32::MAX
            )));
        }
        Ok(())
    }

    /// Timeout d'acquisition d'une connexion du pool.
    pub fn acquire_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.acquire_timeout_secs)
    }

    /// `statement_timeout` à poser sur chaque connexion (`None` : 0,
    /// désactivé).
    pub fn statement_timeout(&self) -> Option<std::time::Duration> {
        (self.statement_timeout_ms > 0)
            .then(|| std::time::Duration::from_millis(self.statement_timeout_ms))
    }
}

/// Limites de la vue HTTP SCIM : chaque dépassement répond au format
/// d'erreur SCIM (`urn:ietf:params:scim:api:messages:2.0:Error`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ScimHttpConfig {
    /// `SCIM_REQUEST_TIMEOUT_SECS` : durée maximale d'une requête, corps
    /// compris (défaut 30 s ; au-delà : 504).
    #[serde(rename = "scim_request_timeout_secs")]
    pub request_timeout_secs: u64,
    /// `SCIM_MAX_BODY_BYTES` : taille maximale d'un corps de requête
    /// (défaut 1 Mio ; au-delà : 413).
    #[serde(rename = "scim_max_body_bytes")]
    pub max_body_bytes: usize,
    /// `SCIM_MAX_CONCURRENCY` : requêtes SCIM traitées simultanément
    /// (défaut 512 ; au-delà : délestage immédiat en 503, sans file).
    #[serde(rename = "scim_max_concurrency")]
    pub max_concurrency: usize,
}

/// Plancher de `SCIM_MAX_BODY_BYTES` : en dessous, même un `PATCH`
/// minimal ne passe plus (garde-fou contre une unité oubliée).
pub const SCIM_MIN_BODY_BYTES: usize = 1024;

impl Default for ScimHttpConfig {
    fn default() -> Self {
        Self {
            request_timeout_secs: 30,
            max_body_bytes: 1024 * 1024,
            max_concurrency: 512,
        }
    }
}

impl ScimHttpConfig {
    /// Applique les variables `SCIM_*` numériques.
    fn apply_env(&mut self, get: &dyn Fn(&str) -> Option<String>, errors: &mut Vec<String>) {
        set_num(
            get,
            "SCIM_REQUEST_TIMEOUT_SECS",
            &mut self.request_timeout_secs,
            errors,
        );
        set_num(get, "SCIM_MAX_BODY_BYTES", &mut self.max_body_bytes, errors);
        set_num(
            get,
            "SCIM_MAX_CONCURRENCY",
            &mut self.max_concurrency,
            errors,
        );
    }

    /// Cohérence des limites : messages destinés à l'opérateur.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.request_timeout_secs < 1 {
            return Err(ConfigError(
                "SCIM_REQUEST_TIMEOUT_SECS doit valoir au moins 1 seconde (défaut : 30)."
                    .to_string(),
            ));
        }
        if self.max_body_bytes < SCIM_MIN_BODY_BYTES {
            return Err(ConfigError(format!(
                "SCIM_MAX_BODY_BYTES doit valoir au moins {SCIM_MIN_BODY_BYTES} octets \
                 (défaut : 1048576, soit 1 Mio)."
            )));
        }
        if self.max_concurrency < 1 || self.max_concurrency > tokio::sync::Semaphore::MAX_PERMITS {
            return Err(ConfigError(format!(
                "SCIM_MAX_CONCURRENCY doit être compris entre 1 et {} (défaut : 512).",
                tokio::sync::Semaphore::MAX_PERMITS
            )));
        }
        Ok(())
    }

    /// Timeout de requête.
    pub fn request_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.request_timeout_secs)
    }
}

#[cfg(test)]
mod exploitation_tests {
    use super::*;
    use std::collections::HashMap;

    fn with_env(pairs: &[(&str, &str)]) -> Config {
        let mut config = Config {
            database_url: "postgresql://factice@h/db".into(),
            scim_bearer_token: "tok".into(),
            ldap_readonly_password: "pw".into(),
            ..Config::default()
        };
        let env: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        config.apply_env_overrides(|k| env.get(k).cloned());
        config
    }

    #[test]
    fn pool_et_http_ont_les_defauts_du_contrat() {
        let config = Config::default();
        assert_eq!(config.db.max_connections, 32, "DB_MAX_CONNECTIONS");
        assert_eq!(config.db.min_connections, 2, "DB_MIN_CONNECTIONS");
        assert_eq!(config.db.acquire_timeout_secs, 5, "DB_ACQUIRE_TIMEOUT_SECS");
        assert_eq!(
            config.db.statement_timeout_ms, 30_000,
            "DB_STATEMENT_TIMEOUT_MS"
        );
        assert_eq!(
            config.scim_http.request_timeout_secs, 30,
            "SCIM_REQUEST_TIMEOUT_SECS"
        );
        assert_eq!(
            config.scim_http.max_body_bytes,
            1024 * 1024,
            "SCIM_MAX_BODY_BYTES"
        );
        assert_eq!(
            config.scim_http.max_concurrency, 512,
            "SCIM_MAX_CONCURRENCY"
        );
        assert_eq!(
            config.db.statement_timeout(),
            Some(std::time::Duration::from_secs(30))
        );
        assert_eq!(
            config.db.acquire_timeout(),
            std::time::Duration::from_secs(5)
        );
        with_env(&[]).validate().expect("les défauts démarrent");
    }

    #[test]
    fn l_environnement_configure_pool_et_http() {
        let config = with_env(&[
            ("DB_MAX_CONNECTIONS", "64"),
            ("DB_MIN_CONNECTIONS", "4"),
            ("DB_ACQUIRE_TIMEOUT_SECS", "2"),
            ("DB_STATEMENT_TIMEOUT_MS", "0"),
            ("SCIM_REQUEST_TIMEOUT_SECS", "10"),
            ("SCIM_MAX_BODY_BYTES", "65536"),
            ("SCIM_MAX_CONCURRENCY", "64"),
        ]);
        config.validate().unwrap();
        assert_eq!(config.db.max_connections, 64);
        assert_eq!(config.db.min_connections, 4);
        assert_eq!(config.db.acquire_timeout_secs, 2);
        assert_eq!(config.db.statement_timeout(), None, "0 = désactivé");
        assert_eq!(config.scim_http.request_timeout_secs, 10);
        assert_eq!(config.scim_http.max_body_bytes, 65_536);
        assert_eq!(config.scim_http.max_concurrency, 64);
    }

    #[test]
    fn le_fichier_toml_configure_pool_et_http_a_plat() {
        let config = Config::from_toml_str(
            "database_url = \"postgresql://factice@h/db\"\n\
             db_max_connections = 8\n\
             db_statement_timeout_ms = 1500\n\
             scim_max_concurrency = 16\n",
        )
        .unwrap();
        assert_eq!(config.db.max_connections, 8);
        assert_eq!(config.db.min_connections, 2, "absent => défaut");
        assert_eq!(config.db.statement_timeout_ms, 1500);
        assert_eq!(config.scim_http.max_concurrency, 16);
        assert_eq!(config.scim_http.max_body_bytes, 1024 * 1024);
    }

    #[test]
    fn valeurs_mal_formees_refusent_le_demarrage() {
        for (key, raw) in [
            ("DB_MAX_CONNECTIONS", "beaucoup"),
            ("DB_MIN_CONNECTIONS", "-1"),
            ("DB_ACQUIRE_TIMEOUT_SECS", "5s"),
            ("DB_STATEMENT_TIMEOUT_MS", "30 000"),
            ("SCIM_REQUEST_TIMEOUT_SECS", "1.5"),
            ("SCIM_MAX_BODY_BYTES", "1Mio"),
            ("SCIM_MAX_CONCURRENCY", "illimité"),
        ] {
            let err = with_env(&[(key, raw)]).validate().unwrap_err();
            assert!(err.0.contains(key), "{key}={raw} : message {err}");
        }
    }

    #[test]
    fn valeurs_hors_bornes_refusent_le_demarrage() {
        for (pairs, key) in [
            (vec![("DB_MAX_CONNECTIONS", "0")], "DB_MAX_CONNECTIONS"),
            (
                vec![("DB_MAX_CONNECTIONS", "4"), ("DB_MIN_CONNECTIONS", "5")],
                "DB_MIN_CONNECTIONS",
            ),
            (
                vec![("DB_ACQUIRE_TIMEOUT_SECS", "0")],
                "DB_ACQUIRE_TIMEOUT_SECS",
            ),
            (
                vec![("DB_STATEMENT_TIMEOUT_MS", "2147483648")],
                "DB_STATEMENT_TIMEOUT_MS",
            ),
            (
                vec![("SCIM_REQUEST_TIMEOUT_SECS", "0")],
                "SCIM_REQUEST_TIMEOUT_SECS",
            ),
            (vec![("SCIM_MAX_BODY_BYTES", "1023")], "SCIM_MAX_BODY_BYTES"),
            (vec![("SCIM_MAX_CONCURRENCY", "0")], "SCIM_MAX_CONCURRENCY"),
        ] {
            let err = with_env(&pairs).validate().unwrap_err();
            assert!(err.0.contains(key), "{pairs:?} : message {err}");
        }
    }
}

/// Configuration complète du binaire (SCIM + LDAP + LDAPS).
///
/// Sérialisable : un `config.toml` minimal ne fixe que les champs
/// voulus, les autres gardent leurs défauts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// PostgreSQL (secret d'accès : `DATABASE_URL`).
    #[serde(skip_serializing)]
    pub database_url: String,
    /// Pool PostgreSQL (`DB_*`), clés TOML à plat.
    #[serde(flatten)]
    pub db: DbPoolConfig,
    /// Adresse d'écoute de la vue SCIM (défaut `0.0.0.0:8888`).
    pub scim_bind: String,
    /// Adresse d'écoute de la vue LDAP PLAIN (défaut `0.0.0.0:1389`).
    pub ldap_bind: String,
    /// Adresse d'écoute LDAPS (défaut `0.0.0.0:1636`, non privilégié ;
    /// le port standard 636 exige des privilèges ou `CAP_NET_BIND_SERVICE`).
    pub ldap_tls_bind: String,
    /// Racine de l'annuaire (défaut `dc=example,dc=org`).
    pub ldap_base_dn: String,
    /// DN du compte de service en lecture seule (défaut
    /// `cn=readonly,dc=example,dc=org`, décision D2).
    pub ldap_readonly_dn: String,
    /// Mot de passe du compte readonly. Secret.
    #[serde(skip_serializing)]
    pub ldap_readonly_password: String,
    /// Token Bearer exigé sur toute la vue SCIM (M3). Secret.
    ///
    /// A3 : LISTE séparée par des virgules — rotation sans coupure
    /// (l'ancien et le nouveau token acceptés simultanément, l'ancien
    /// retiré au redémarrage suivant).
    #[serde(skip_serializing)]
    pub scim_bearer_token: String,
    /// Tokens SCIM nommés, `nom:secret` séparés par des virgules (ex.
    /// `okta:s3cr3t,rh:autre`). Le nom est l'acteur du journal d'audit des
    /// écritures faites avec le token (sinon `scim-client`). S'ajoute à
    /// `scim_bearer_token`, qui peut alors rester vide. Secret.
    #[serde(skip_serializing)]
    pub scim_named_tokens: String,
    /// Limites HTTP de la vue SCIM (`SCIM_*` numériques), clés à plat.
    #[serde(flatten)]
    pub scim_http: ScimHttpConfig,
    /// Nombre d'échecs de bind qui déclenchent le lockout (A3).
    pub ldap_bind_lockout_max: u32,
    /// Fenêtre glissante (secondes) dans laquelle les échecs comptent (A3).
    pub ldap_bind_lockout_window_secs: u64,
    /// Durée du lockout une fois déclenché, en secondes (A3).
    pub ldap_bind_lockout_seconds: u64,
    /// Rétention du journal d'audit, en jours (A3, purge quotidienne).
    pub audit_retention_days: i64,
    /// KDF des mots de passe (A2) : mémoire argon2id en Kio (défaut
    /// 19 456). Changer un paramètre re-hache chaque compte à son
    /// prochain bind réussi.
    pub password_argon2_m_kib: u32,
    /// KDF : nombre de passes argon2id (défaut 2).
    pub password_argon2_t: u32,
    /// KDF : parallélisme interne d'un calcul argon2id (défaut 1).
    pub password_argon2_p: u32,
    /// KDF : calculs simultanés au plus sur le pool bloquant ; 0 = auto
    /// (`max(1, cœurs / 2)`).
    pub password_kdf_max_parallel: usize,
    /// Certificat PEM du LDAPS : `Some` avec `ldap_tls_key` => LDAPS actif.
    pub ldap_tls_cert: Option<String>,
    /// Clé privée PEM du LDAPS.
    pub ldap_tls_key: Option<String>,
    /// Niveau de log (`RUST_LOG`, ex. `ldap_scim=debug,tower_http=info`).
    pub log_level: Option<String>,
    /// Erreurs de parsing rencontrées dans les variables d'environnement
    /// numériques (A3) : la signature de `apply_env_overrides` reste
    /// stable, `validate` fait remonter ces erreurs au démarrage.
    #[serde(skip)]
    pub config_errors: Vec<String>,
    /// Logs JSON (`LOG_JSON=1`) pour les collecteurs de logs en prod ;
    /// défaut : format texte inchangé.
    #[serde(default)]
    pub log_json: bool,
    /// P1 : échecs de bind tolérés pour un compte, toutes sources
    /// confondues, avant verrouillage pour toutes les sources
    /// (`LDAP_BIND_LOCKOUT_MAX_GLOBAL`, défaut 50 ; 0 = palier désactivé).
    pub ldap_bind_lockout_max_global: u32,
    /// P2 : connexions LDAP simultanées par listener
    /// (`LDAP_MAX_CONNECTIONS`, défaut 10 000).
    pub ldap_max_connections: usize,
    /// P2 : inactivité tolérée d'une connexion LDAP, en secondes
    /// (`LDAP_IDLE_TIMEOUT_SECS`, défaut 300 ; 0 = jamais fermée).
    pub ldap_idle_timeout_secs: u64,
    /// P2 : durée maximale du handshake LDAPS, en secondes
    /// (`LDAP_TLS_HANDSHAKE_TIMEOUT_SECS`, défaut 10 ; 0 = sans limite).
    pub ldap_tls_handshake_timeout_secs: u64,
    /// P2 : durée maximale d'écriture d'un lot de réponses LDAP, en
    /// secondes (`LDAP_WRITE_TIMEOUT_SECS`, défaut 30 ; 0 = sans limite).
    pub ldap_write_timeout_secs: u64,
    /// P2 / R3 : opérations LDAP en vol par connexion
    /// (`LDAP_MAX_INFLIGHT`, défaut 64).
    pub ldap_max_inflight: usize,
    /// P2 : durée maximale d'une recherche LDAP, en secondes
    /// (`LDAP_MAX_SEARCH_SECS`, défaut 60 ; 0 = seule la limite du client).
    pub ldap_max_search_secs: u64,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            database_url: String::new(),
            db: DbPoolConfig::default(),
            scim_bind: "0.0.0.0:8888".to_string(),
            ldap_bind: "0.0.0.0:1389".to_string(),
            ldap_tls_bind: "0.0.0.0:1636".to_string(),
            ldap_base_dn: "dc=example,dc=org".to_string(),
            ldap_readonly_dn: "cn=readonly,dc=example,dc=org".to_string(),
            ldap_readonly_password: String::new(),
            scim_bearer_token: String::new(),
            scim_named_tokens: String::new(),
            scim_http: ScimHttpConfig::default(),
            ldap_bind_lockout_max: 5,
            ldap_bind_lockout_window_secs: 60,
            ldap_bind_lockout_seconds: 300,
            audit_retention_days: 90,
            password_argon2_m_kib: KdfParams::default().m_kib,
            password_argon2_t: KdfParams::default().t,
            password_argon2_p: KdfParams::default().p,
            password_kdf_max_parallel: 0,
            ldap_tls_cert: None,
            ldap_tls_key: None,
            log_level: None,
            log_json: false,
            config_errors: Vec::new(),
            ldap_bind_lockout_max_global: 50,
            ldap_max_connections: 10_000,
            ldap_idle_timeout_secs: 300,
            ldap_tls_handshake_timeout_secs: 10,
            ldap_write_timeout_secs: 30,
            ldap_max_inflight: 64,
            ldap_max_search_secs: 60,
        }
    }
}

impl Config {
    /// Analyse un document TOML (les clés en `snake_case`).
    pub fn from_toml_str(raw: &str) -> Result<Self, ConfigError> {
        toml::from_str(raw).map_err(|e| ConfigError(format!("TOML illisible : {e}")))
    }

    /// Charge le fichier TOML du chemin donné (secret : chemin fixé par
    /// l'opérateur via `LDAP_SCIM_CONFIG`, jamais commis dans le dépôt).
    pub fn from_toml_file(path: &str) -> Result<Self, ConfigError> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| ConfigError(format!("lecture de {path} impossible : {e}")))?;
        Self::from_toml_str(&raw)
    }

    /// Applique les variables d'environnement PAR-DESSUS la configuration
    /// courante. `get` retourne la valeur d'une variable : définie et non
    /// vide => écrase ; indéfinie ou vide => la valeur du fichier reste.
    /// `get` est un paramètre pour que les tests injectent leur table
    /// sans toucher à l'environnement du processus.
    pub fn apply_env_overrides(&mut self, get: impl Fn(&str) -> Option<String>) {
        // Une variable d'environnement définie mais vide est ignorée :
        // elle ne doit pas écraser une valeur venue du fichier.
        let get = |key: &str| get(key).filter(|v| !v.is_empty());
        let set = |key: &str, slot: &mut String| {
            if let Some(v) = get(key) {
                *slot = v;
            }
        };
        set("DATABASE_URL", &mut self.database_url);
        set("SCIM_BIND", &mut self.scim_bind);
        set("LDAP_BIND", &mut self.ldap_bind);
        set("LDAP_TLS_BIND", &mut self.ldap_tls_bind);
        set("LDAP_BASE_DN", &mut self.ldap_base_dn);
        set("LDAP_READONLY_DN", &mut self.ldap_readonly_dn);
        set("LDAP_READONLY_PASSWORD", &mut self.ldap_readonly_password);
        set("SCIM_BEARER_TOKEN", &mut self.scim_bearer_token);
        set("SCIM_NAMED_TOKENS", &mut self.scim_named_tokens);
        // Exploitation : pool PostgreSQL et limites HTTP SCIM.
        self.db.apply_env(&get, &mut self.config_errors);
        self.scim_http.apply_env(&get, &mut self.config_errors);
        if let Some(v) = get("LDAP_TLS_CERT") {
            self.ldap_tls_cert = Some(v);
        }
        if let Some(v) = get("LDAP_TLS_KEY") {
            self.ldap_tls_key = Some(v);
        }
        if let Some(v) = get("RUST_LOG") {
            self.log_level = Some(v);
        }
        // A4 : contrat figé — seule la valeur « 1 » active le JSON.
        if let Some("1") = get("LOG_JSON").as_deref() {
            self.log_json = true;
        }
        // A3 : variables numériques du durcissement. Un valeur mal formée
        // ne replie PAS silencieusement sur le défaut : elle est
        // enregistrée ici et rejetée par `validate` au démarrage.
        set_num(
            &get,
            "LDAP_BIND_LOCKOUT_MAX",
            &mut self.ldap_bind_lockout_max,
            &mut self.config_errors,
        );
        set_num(
            &get,
            "LDAP_BIND_LOCKOUT_WINDOW_SECS",
            &mut self.ldap_bind_lockout_window_secs,
            &mut self.config_errors,
        );
        set_num(
            &get,
            "LDAP_BIND_LOCKOUT_SECONDS",
            &mut self.ldap_bind_lockout_seconds,
            &mut self.config_errors,
        );
        set_num(
            &get,
            "AUDIT_RETENTION_DAYS",
            &mut self.audit_retention_days,
            &mut self.config_errors,
        );
        // P1/P2 : verrouillage par palier et plafonds de session LDAP.
        set_num(
            &get,
            "LDAP_BIND_LOCKOUT_MAX_GLOBAL",
            &mut self.ldap_bind_lockout_max_global,
            &mut self.config_errors,
        );
        set_num(
            &get,
            "LDAP_MAX_CONNECTIONS",
            &mut self.ldap_max_connections,
            &mut self.config_errors,
        );
        set_num(
            &get,
            "LDAP_IDLE_TIMEOUT_SECS",
            &mut self.ldap_idle_timeout_secs,
            &mut self.config_errors,
        );
        set_num(
            &get,
            "LDAP_TLS_HANDSHAKE_TIMEOUT_SECS",
            &mut self.ldap_tls_handshake_timeout_secs,
            &mut self.config_errors,
        );
        set_num(
            &get,
            "LDAP_WRITE_TIMEOUT_SECS",
            &mut self.ldap_write_timeout_secs,
            &mut self.config_errors,
        );
        set_num(
            &get,
            "LDAP_MAX_INFLIGHT",
            &mut self.ldap_max_inflight,
            &mut self.config_errors,
        );
        set_num(
            &get,
            "LDAP_MAX_SEARCH_SECS",
            &mut self.ldap_max_search_secs,
            &mut self.config_errors,
        );
        // A2 : paramètres du KDF des mots de passe.
        set_num(
            &get,
            "PASSWORD_ARGON2_M_KIB",
            &mut self.password_argon2_m_kib,
            &mut self.config_errors,
        );
        set_num(
            &get,
            "PASSWORD_ARGON2_T",
            &mut self.password_argon2_t,
            &mut self.config_errors,
        );
        set_num(
            &get,
            "PASSWORD_ARGON2_P",
            &mut self.password_argon2_p,
            &mut self.config_errors,
        );
        set_num(
            &get,
            "PASSWORD_KDF_MAX_PARALLEL",
            &mut self.password_kdf_max_parallel,
            &mut self.config_errors,
        );
    }

    /// Paramètres du KDF (A2) ; `password_kdf_max_parallel = 0` => défaut
    /// `max(1, cœurs / 2)`.
    pub fn kdf_params(&self) -> KdfParams {
        KdfParams {
            m_kib: self.password_argon2_m_kib,
            t: self.password_argon2_t,
            p: self.password_argon2_p,
            max_parallel: match self.password_kdf_max_parallel {
                0 => ldap_scim_core::kdf::default_max_parallel(),
                n => n,
            },
        }
    }

    /// Chargement complet : défauts, puis fichier `LDAP_SCIM_CONFIG`
    /// s'il est défini, puis variables d'environnement, puis validation.
    pub fn load() -> Result<Self, ConfigError> {
        let config = Config::load_unvalidated()?;
        config.validate()?;
        Ok(config)
    }

    /// Défauts, fichier puis environnement, SANS validation : chaque
    /// sous-commande du binaire valide ce dont elle a besoin (`migrate`
    /// n'exige pas les secrets des vues, `healthcheck` ne lit que
    /// `SCIM_BIND`).
    pub fn load_unvalidated() -> Result<Self, ConfigError> {
        let mut config = Config::default();
        match std::env::var("LDAP_SCIM_CONFIG") {
            Ok(path) if !path.is_empty() => config = Config::from_toml_file(&path)?,
            _ => {}
        }
        config.apply_env_overrides(|key| std::env::var(key).ok().filter(|v| !v.is_empty()));
        Ok(config)
    }

    /// Invariants d'un accès à la base (sous-commande `migrate`, et
    /// premier volet de [`Config::validate`]) : variables numériques bien
    /// formées, `DATABASE_URL` défini, pool cohérent.
    pub fn validate_database(&self) -> Result<(), ConfigError> {
        // A3 : une variable numérique mal formée (LDAP_BIND_LOCKOUT_MAX=cinq)
        // est arrivée jusqu'ici : refus net, sans repli silencieux.
        if !self.config_errors.is_empty() {
            return Err(ConfigError(self.config_errors.join(" ; ")));
        }
        if self.database_url.is_empty() {
            return Err(ConfigError(
                "DATABASE_URL n'est pas défini : le Core exige une base \
                 PostgreSQL (fichier LDAP_SCIM_CONFIG ou environnement)."
                    .to_string(),
            ));
        }
        self.db.validate()
    }

    /// Tokens SCIM nommés `(nom, secret)`. Le nom (lettres, chiffres,
    /// `.`, `_`, `-`) finit dans `audit_log.actor` : jamais de secret
    /// dedans. Noms et secrets sont uniques, et un nom ne vaut pas
    /// `scim-client` (l'acteur des tokens anonymes).
    pub fn named_tokens(&self) -> Result<Vec<(String, String)>, ConfigError> {
        let mut out: Vec<(String, String)> = Vec::new();
        for entry in self.scim_named_tokens.split(',').map(str::trim) {
            if entry.is_empty() {
                continue;
            }
            let invalid = |why: &str| {
                ConfigError(format!(
                    "SCIM_NAMED_TOKENS : une entrée {why} (attendu : \
                     nom:secret, séparées par des virgules, ex. \
                     \"okta:s3cr3t,rh:autre-secret\")."
                ))
            };
            let (name, secret) = entry
                .split_once(':')
                .ok_or_else(|| invalid("n'a pas la forme nom:secret"))?;
            if name.is_empty()
                || !name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
            {
                return Err(invalid(
                    "a un nom vide ou hors lettres, chiffres, « . », « _ » et « - »",
                ));
            }
            if secret.is_empty() {
                return Err(invalid("a un secret vide"));
            }
            if name == ldap_scim_core::actor::Actor::DEFAULT_NAME {
                return Err(invalid("porte le nom réservé scim-client"));
            }
            if out.iter().any(|(n, _)| n == name) {
                return Err(invalid("répète un nom"));
            }
            if out.iter().any(|(_, s)| s == secret) {
                return Err(invalid("répète un secret"));
            }
            out.push((name.to_string(), secret.to_string()));
        }
        Ok(out)
    }

    /// Invariants de démarrage : secrets obligatoires (comportement
    /// conservé depuis M3/M4), cohérence du couple TLS. Les messages
    /// sont rédigés pour l'opérateur.
    pub fn validate(&self) -> Result<(), ConfigError> {
        // Variables mal formées, DATABASE_URL et pool PostgreSQL.
        self.validate_database()?;
        // Exploitation : limites HTTP SCIM.
        self.scim_http.validate()?;
        // A3 : SCIM_BEARER_TOKEN est une LISTE (rotation) — avec les tokens
        // nommés, elle doit contenir au moins un token exploitable.
        let named = self.named_tokens()?;
        if named.is_empty()
            && self
                .scim_bearer_token
                .split(',')
                .map(str::trim)
                .all(|t| t.is_empty())
        {
            return Err(ConfigError(
                "SCIM_BEARER_TOKEN ne contient aucun token valide : impossible \
                 de démarrer la vue SCIM (une liste de tokens séparés par des \
                 virgules est attendue, ex. \"ancien-token,nouveau-token\", \
                 ou des tokens nommés dans SCIM_NAMED_TOKENS)."
                    .to_string(),
            ));
        }
        if self.audit_retention_days < 1 {
            return Err(ConfigError(
                "AUDIT_RETENTION_DAYS doit valoir au moins 1 jour (défaut : \
                 90) : la purge du journal d'audit ne peut pas être configurée \
                 pour tout supprimer ou reculer dans le temps."
                    .to_string(),
            ));
        }
        // A2 : des paramètres argon2 invalides (m < 8 × p, t = 0…) sont
        // refusés au démarrage plutôt qu'au premier bind.
        if let Err(err) = Kdf::new(self.kdf_params()) {
            return Err(ConfigError(format!(
                "PASSWORD_ARGON2_M_KIB / _T / _P : {err} (défauts : 19456, 2, 1)"
            )));
        }
        if self.ldap_readonly_password.is_empty() {
            return Err(ConfigError(
                "LDAP_READONLY_PASSWORD n'est pas défini : la vue LDAP exige \
                 le mot de passe du compte de service readonly (D2, hors du \
                 dépôt)."
                    .to_string(),
            ));
        }
        // P2 : un plafond nul bloquerait toute connexion ou toute
        // opération — c'est une erreur de configuration, pas un réglage.
        if self.ldap_max_connections < 1 || self.ldap_max_inflight < 1 {
            return Err(ConfigError(
                "LDAP_MAX_CONNECTIONS et LDAP_MAX_INFLIGHT doivent valoir au \
                 moins 1 (défauts : 10000 et 64)."
                    .to_string(),
            ));
        }
        match (&self.ldap_tls_cert, &self.ldap_tls_key) {
            (Some(_), None) => {
                return Err(ConfigError(
                    "LDAP_TLS_CERT est défini sans LDAP_TLS_KEY : le LDAPS \
                     exige le couple certificat + clé privée."
                        .to_string(),
                ));
            }
            (None, Some(_)) => {
                return Err(ConfigError(
                    "LDAP_TLS_KEY est défini sans LDAP_TLS_CERT : le LDAPS \
                     exige le couple certificat + clé privée."
                        .to_string(),
                ));
            }
            _ => {}
        }
        Ok(())
    }

    /// Le LDAPS est-il configuré ? (couplet cert + clé complet)
    pub fn tls_enabled(&self) -> bool {
        self.ldap_tls_cert.is_some() && self.ldap_tls_key.is_some()
    }
}

// ---------------------------------------------------------------------------
// Tests unitaires : valeurs factices uniquement, aucun secret réel.
// L'environnement du processus n'est jamais manipulé — `apply_env_overrides`
// reçoit une table de test.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn valid() -> Config {
        Config {
            database_url: "postgresql://factice:factice@localhost:55432/factice".into(),
            scim_bearer_token: "token-factice".into(),
            ldap_readonly_password: "pw-factice".into(),
            ..Config::default()
        }
    }

    #[test]
    fn toml_minimal_garde_les_defauts() {
        let raw = r#"
            database_url = "postgresql://factice@h/db"
            scim_bearer_token = "tok"
            ldap_readonly_password = "pw"
        "#;
        let config = Config::from_toml_str(raw).unwrap();
        assert_eq!(config.scim_bind, "0.0.0.0:8888", "champ absent => défaut");
        assert_eq!(config.ldap_bind, "0.0.0.0:1389");
        assert_eq!(config.ldap_tls_bind, "0.0.0.0:1636");
        assert_eq!(config.ldap_base_dn, "dc=example,dc=org");
        assert_eq!(config.ldap_readonly_dn, "cn=readonly,dc=example,dc=org");
        assert!(
            !config.tls_enabled(),
            "cert + clé absents => LDAPS désactivé"
        );
        config.validate().unwrap();
    }

    #[test]
    fn toml_complet_est_charge() {
        let raw = r#"
            database_url = "postgresql://factice@h/db2"
            scim_bind = "127.0.0.1:9000"
            ldap_bind = "127.0.0.1:2389"
            ldap_tls_bind = "127.0.0.1:2636"
            ldap_base_dn = "dc=acme,dc=fr"
            ldap_readonly_dn = "cn=ro,dc=acme,dc=fr"
            ldap_readonly_password = "pw"
            scim_bearer_token = "tok"
            ldap_tls_cert = "/etc/ssl/cert.pem"
            ldap_tls_key = "/etc/ssl/key.pem"
            log_level = "debug"
        "#;
        let config = Config::from_toml_str(raw).unwrap();
        assert_eq!(config.scim_bind, "127.0.0.1:9000");
        assert_eq!(config.ldap_base_dn, "dc=acme,dc=fr");
        assert_eq!(config.ldap_tls_cert.as_deref(), Some("/etc/ssl/cert.pem"));
        assert!(config.tls_enabled(), "cert + clé => LDAPS configuré");
        assert_eq!(config.log_level.as_deref(), Some("debug"));
    }

    #[test]
    fn l_environnement_ecrase_le_fichier() {
        let mut config = valid();
        config.scim_bind = "127.0.0.1:9000".into(); // valeur « fichier »
        let env: HashMap<&str, String> = [
            ("SCIM_BIND", "127.0.0.1:9999".to_string()),
            ("SCIM_BEARER_TOKEN", "env-token".to_string()),
            ("RUST_LOG", "debug".to_string()),
        ]
        .into_iter()
        .collect();
        config.apply_env_overrides(|k| env.get(k).cloned());
        assert_eq!(config.scim_bind, "127.0.0.1:9999", "env > fichier");
        assert_eq!(config.scim_bearer_token, "env-token");
        assert_eq!(config.log_level.as_deref(), Some("debug"));
    }

    #[test]
    fn une_variable_vide_ou_absente_ne_touche_pas_le_fichier() {
        let mut config = valid();
        let env: HashMap<&str, String> = [("SCIM_BIND", String::new())].into_iter().collect();
        config.apply_env_overrides(|k| env.get(k).cloned());
        assert_eq!(
            config.scim_bind, "0.0.0.0:8888",
            "variable vide => ignorée, la valeur du fichier (défaut ici) reste"
        );
        assert_eq!(
            config.database_url,
            valid().database_url,
            "absente => intact"
        );
    }

    #[test]
    fn toml_illisible_est_une_erreur_claire() {
        let err = Config::from_toml_str("pas = du toml {{{").unwrap_err();
        assert!(err.0.contains("TOML"), "message explicite : {err}");
    }

    #[test]
    fn secrets_manquants_refusent_le_demarrage() {
        valid().validate().expect("une config complète démarre");

        // Sans token SCIM.
        let mut config = valid();
        config.scim_bearer_token.clear();
        let err = config.validate().unwrap_err();
        assert!(err.0.contains("SCIM_BEARER_TOKEN"), "message : {err}");

        // Sans mot de passe readonly.
        let mut config = valid();
        config.ldap_readonly_password.clear();
        let err = config.validate().unwrap_err();
        assert!(err.0.contains("LDAP_READONLY_PASSWORD"), "message : {err}");

        // Sans DATABASE_URL.
        let mut config = valid();
        config.database_url.clear();
        let err = config.validate().unwrap_err();
        assert!(err.0.contains("DATABASE_URL"), "message : {err}");
    }

    #[test]
    fn tls_incoherent_refuse_le_demarrage() {
        let mut config = valid();
        config.ldap_tls_cert = Some("/x/cert.pem".into());
        assert!(config.validate().is_err(), "cert sans clé => refus");
        let mut config = valid();
        config.ldap_tls_key = Some("/x/key.pem".into());
        assert!(config.validate().is_err(), "clé sans cert => refus");
    }

    #[test]
    fn la_serialisation_ne_fuit_pas_les_secrets() {
        let json = serde_json::to_string(&valid()).unwrap();
        assert!(!json.contains("token-factice"), "token absent : {json}");
        assert!(!json.contains("pw-factice"), "mot de passe absent : {json}");
        assert!(!json.contains("factice@h"), "DSN absente : {json}");
    }

    // ------------------------------------------------------- A4 : LOG_JSON

    #[test]
    fn log_json_desactive_par_defaut_active_par_1() {
        assert!(!valid().log_json, "défaut : logs texte, inchangé");

        // LOG_JSON=1 => true (le fichier peut aussi le fixer).
        let mut config = valid();
        let env: HashMap<&str, String> = [("LOG_JSON", "1".to_string())].into_iter().collect();
        config.apply_env_overrides(|k| env.get(k).cloned());
        assert!(config.log_json, "LOG_JSON=1 => logs JSON");

        // Une autre valeur ne modifie rien (contrat figé : « 1 » active).
        let mut config = valid();
        let env: HashMap<&str, String> = [("LOG_JSON", "0".to_string())].into_iter().collect();
        config.apply_env_overrides(|k| env.get(k).cloned());
        assert!(!config.log_json, "LOG_JSON=0 => reste texte");

        // Le fichier TOML aussi peut l'activer, l'env écrase.
        let config = Config::from_toml_str(
            "database_url = \"postgresql://factice@h/db\"\n\
             scim_bearer_token = \"tok\"\n\
             ldap_readonly_password = \"pw\"\n\
             log_json = true\n",
        )
        .unwrap();
        assert!(config.log_json, "log_json = true dans le fichier");
    }

    #[test]
    fn from_toml_file_lit_un_fichier_reel() {
        let path = std::env::temp_dir().join(format!(
            "ldap_scim_config_test_{}.toml",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::write(
            &path,
            "database_url = \"postgresql://factice@h/db\"\n\
             scim_bearer_token = \"tok\"\n\
             ldap_readonly_password = \"pw\"\n",
        )
        .unwrap();
        let config = Config::from_toml_file(path.to_str().unwrap()).unwrap();
        config.validate().unwrap();
        assert_eq!(config.scim_bind, "0.0.0.0:8888");
        let _ = std::fs::remove_file(&path);
    }

    // ------------------------------------------------- A3 : durcissement

    #[test]
    fn lockout_et_retention_ont_les_defauts_du_contrat() {
        let config = Config::default();
        assert_eq!(config.ldap_bind_lockout_max, 5, "LDAP_BIND_LOCKOUT_MAX");
        assert_eq!(
            config.ldap_bind_lockout_window_secs, 60,
            "LDAP_BIND_LOCKOUT_WINDOW_SECS"
        );
        assert_eq!(
            config.ldap_bind_lockout_seconds, 300,
            "LDAP_BIND_LOCKOUT_SECONDS"
        );
        assert_eq!(config.audit_retention_days, 90, "AUDIT_RETENTION_DAYS");
    }

    #[test]
    fn l_environnement_configure_lockout_et_retention() {
        let mut config = valid();
        let env: HashMap<&str, String> = [
            ("LDAP_BIND_LOCKOUT_MAX", "3".to_string()),
            ("LDAP_BIND_LOCKOUT_WINDOW_SECS", "120".to_string()),
            ("LDAP_BIND_LOCKOUT_SECONDS", "600".to_string()),
            ("AUDIT_RETENTION_DAYS", "30".to_string()),
            ("SCIM_BEARER_TOKEN", "ancien,nouveau".to_string()),
        ]
        .into_iter()
        .collect();
        config.apply_env_overrides(|k| env.get(k).cloned());
        assert_eq!(config.ldap_bind_lockout_max, 3);
        assert_eq!(config.ldap_bind_lockout_window_secs, 120);
        assert_eq!(config.ldap_bind_lockout_seconds, 600);
        assert_eq!(config.audit_retention_days, 30);
        config.validate().unwrap();
    }

    #[test]
    fn valeur_numerique_invalide_est_une_erreur_claire() {
        let mut config = valid();
        let env: HashMap<&str, String> = [("LDAP_BIND_LOCKOUT_MAX", "beaucoup".to_string())]
            .into_iter()
            .collect();
        config.apply_env_overrides(|k| env.get(k).cloned());
        let err = config.validate().unwrap_err();
        assert!(err.0.contains("LDAP_BIND_LOCKOUT_MAX"), "message : {err}");

        let mut config = valid();
        let env: HashMap<&str, String> = [("AUDIT_RETENTION_DAYS", "vingt".to_string())]
            .into_iter()
            .collect();
        config.apply_env_overrides(|k| env.get(k).cloned());
        let err = config.validate().unwrap_err();
        assert!(err.0.contains("AUDIT_RETENTION_DAYS"), "message : {err}");
    }

    #[test]
    fn l_environnement_configure_le_kdf_et_refuse_des_parametres_invalides() {
        // Défauts : argon2id m = 19 MiB, t = 2, p = 1, parallélisme auto.
        let config = valid();
        let params = config.kdf_params();
        assert_eq!((params.m_kib, params.t, params.p), (19_456, 2, 1));
        assert_eq!(
            params.max_parallel,
            ldap_scim_core::kdf::default_max_parallel()
        );

        let mut config = valid();
        let env: HashMap<&str, String> = [
            ("PASSWORD_ARGON2_M_KIB", "65536".to_string()),
            ("PASSWORD_ARGON2_T", "3".to_string()),
            ("PASSWORD_ARGON2_P", "2".to_string()),
            ("PASSWORD_KDF_MAX_PARALLEL", "4".to_string()),
        ]
        .into_iter()
        .collect();
        config.apply_env_overrides(|k| env.get(k).cloned());
        config.validate().unwrap();
        let params = config.kdf_params();
        assert_eq!(
            (params.m_kib, params.t, params.p, params.max_parallel),
            (65_536, 3, 2, 4)
        );

        // m < 8 × p : argon2 refuse, le démarrage aussi (message clair).
        let mut config = valid();
        config.password_argon2_m_kib = 8;
        config.password_argon2_p = 4;
        let err = config.validate().unwrap_err();
        assert!(err.0.contains("PASSWORD_ARGON2"), "message : {err}");
    }

    #[test]
    fn tokens_scim_nommes() {
        let mut config = valid();
        config.scim_named_tokens = " okta:s3cr3t , rh:autre:avec-deux-points ,".into();
        assert_eq!(
            config.named_tokens().unwrap(),
            [
                ("okta".to_string(), "s3cr3t".to_string()),
                ("rh".to_string(), "autre:avec-deux-points".to_string()),
            ]
        );
        // Des tokens nommés suffisent à démarrer.
        config.scim_bearer_token.clear();
        config.validate().unwrap();

        for invalide in [
            "sans-secret",
            ":Zx9hush",
            "okta:",
            "o k:Zx9hush",
            "scim-client:Zx9hush",
            "a:Zx9hush,a:y",
            "a:Zx9hush,b:Zx9hush",
        ] {
            let mut config = valid();
            config.scim_named_tokens = invalide.into();
            let err = config.validate().unwrap_err();
            assert!(err.0.contains("SCIM_NAMED_TOKENS"), "{invalide} : {err}");
            // Le message n'écho pas les secrets.
            assert!(!err.0.contains("Zx9hush"), "{invalide} : {err}");
        }
    }

    #[test]
    fn tokens_scim_nommes_lus_dans_l_environnement() {
        let mut config = valid();
        config.apply_env_overrides(|k| (k == "SCIM_NAMED_TOKENS").then(|| "okta:s3cr3t".into()));
        assert_eq!(config.named_tokens().unwrap().len(), 1);
    }

    #[test]
    fn token_scim_sans_aucun_element_valide_refuse_le_demarrage() {
        // SCIM_BEARER_TOKEN est une LISTE : une valeur qui ne contient
        // aucun token exploitable ne peut pas démarrer « à l'aveugle ».
        for vide in ["   ", " , , "] {
            let mut config = valid();
            config.scim_bearer_token = vide.into();
            let err = config.validate().unwrap_err();
            assert!(err.0.contains("SCIM_BEARER_TOKEN"), "message : {err}");
        }
        // ... mais une liste de rotation valide démarre.
        let mut config = valid();
        config.scim_bearer_token = "ancien , nouveau".into();
        config.validate().unwrap();
    }

    #[test]
    fn retention_nulle_ou_negative_refuse_le_demarrage() {
        for jours in [0, -1] {
            let mut config = valid();
            config.audit_retention_days = jours;
            let err = config.validate().unwrap_err();
            assert!(err.0.contains("AUDIT_RETENTION_DAYS"), "message : {err}");
        }
    }

    // ------------------------------------------- P1/P2 : session LDAP

    #[test]
    fn plafonds_ldap_ont_les_defauts_du_contrat() {
        let config = Config::default();
        assert_eq!(config.ldap_bind_lockout_max_global, 50);
        assert_eq!(config.ldap_max_connections, 10_000);
        assert_eq!(config.ldap_idle_timeout_secs, 300);
        assert_eq!(config.ldap_tls_handshake_timeout_secs, 10);
        assert_eq!(config.ldap_write_timeout_secs, 30);
        assert_eq!(config.ldap_max_inflight, 64);
        assert_eq!(config.ldap_max_search_secs, 60);
    }

    #[test]
    fn l_environnement_configure_les_plafonds_ldap() {
        let mut config = valid();
        let env: HashMap<&str, String> = [
            ("LDAP_BIND_LOCKOUT_MAX_GLOBAL", "20".to_string()),
            ("LDAP_MAX_CONNECTIONS", "500".to_string()),
            ("LDAP_IDLE_TIMEOUT_SECS", "0".to_string()),
            ("LDAP_TLS_HANDSHAKE_TIMEOUT_SECS", "5".to_string()),
            ("LDAP_WRITE_TIMEOUT_SECS", "15".to_string()),
            ("LDAP_MAX_INFLIGHT", "8".to_string()),
            ("LDAP_MAX_SEARCH_SECS", "120".to_string()),
        ]
        .into_iter()
        .collect();
        config.apply_env_overrides(|k| env.get(k).cloned());
        config.validate().unwrap();
        assert_eq!(config.ldap_bind_lockout_max_global, 20);
        assert_eq!(config.ldap_max_connections, 500);
        assert_eq!(config.ldap_idle_timeout_secs, 0, "0 = désactivé");
        assert_eq!(config.ldap_tls_handshake_timeout_secs, 5);
        assert_eq!(config.ldap_write_timeout_secs, 15);
        assert_eq!(config.ldap_max_inflight, 8);
        assert_eq!(config.ldap_max_search_secs, 120);
    }

    #[test]
    fn plafonds_ldap_invalides_refusent_le_demarrage() {
        let mut config = valid();
        let env: HashMap<&str, String> = [("LDAP_MAX_INFLIGHT", "-1".to_string())]
            .into_iter()
            .collect();
        config.apply_env_overrides(|k| env.get(k).cloned());
        let err = config.validate().unwrap_err();
        assert!(err.0.contains("LDAP_MAX_INFLIGHT"), "message : {err}");

        for (key, value) in [("LDAP_MAX_CONNECTIONS", "0"), ("LDAP_MAX_INFLIGHT", "0")] {
            let mut config = valid();
            let env: HashMap<&str, String> = [(key, value.to_string())].into_iter().collect();
            config.apply_env_overrides(|k| env.get(k).cloned());
            let err = config.validate().unwrap_err();
            assert!(err.0.contains(key), "{key} : {err}");
        }
    }
}
