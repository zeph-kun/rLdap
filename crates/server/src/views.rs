//! Assemblage des deux vues autour d'UN `CachedDirectory` : tout ce que le
//! binaire fait entre « pool PostgreSQL ouvert » et « listeners à ouvrir ».
//!
//! `serve::run` ouvre les ports et arrête proprement ; les tests
//! d'intégration montent les mêmes vues par la même fonction, sur un port
//! éphémère ou sans port du tout (le router SCIM se sollicite en
//! `oneshot`). Un câblage modifié ici l'est donc pour la production ET
//! pour les tests, sans copie à tenir d'accord.

use crate::config::Config;
use crate::health::{AlwaysFresh, Readiness};
use crate::metrics::{HttpOptions, Metrics, http_app_with};
use axum::Router;
use ldap_scim_core::audit_sink::{AuditSink, AuditSinkConfig};
use ldap_scim_core::cache::{CachedDirectory, WatchHandle};
use ldap_scim_core::directory::PgDirectory;
use ldap_scim_core::kdf::Kdf;
use ldap_scim_ldap::{LdapConfig, LdapMetrics};
use sqlx::PgPool;
use std::sync::Arc;

/// Les deux vues assemblées, listeners non ouverts.
pub struct Views {
    /// L'annuaire que les deux vues partagent : une écriture SCIM est
    /// visible tout de suite côté LDAP, sans repasser par PostgreSQL.
    pub directory: CachedDirectory,
    /// Métriques (`/metrics`), déjà branchées sur le cache et le pool.
    pub metrics: Arc<Metrics>,
    /// Écrivain asynchrone de l'audit des binds : à vider avant de fermer
    /// le pool.
    pub audit: AuditSink,
    /// Écoute `ldap_scim_cache` : garder le handle tant que les vues
    /// servent (son abandon arrête la synchro entre instances).
    pub cache_watch: WatchHandle,
    /// Vue SCIM durcie, avec `/metrics`, `/healthz` et `/readyz`.
    pub scim: Router,
    /// Configuration de la vue LDAP, `bind` compris (un test le remplace
    /// par un port éphémère).
    pub ldap: LdapConfig,
}

impl Views {
    /// Charge le cache depuis `pool`, branche l'audit, les métriques et la
    /// synchro multi-instances, puis construit les deux vues.
    ///
    /// Ne valide pas `config` (c'est `Config::load` qui s'en charge au
    /// démarrage) et n'ouvre aucun port.
    pub async fn assemble(
        pool: &PgPool,
        config: &Config,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        // Hook métriques partagé : la vue LDAP incrémente, /metrics lit.
        let ldap_metrics = Arc::new(LdapMetrics::new());

        // Index en RAM (comme OpenDJ) : les lectures des deux vues sont
        // servies depuis les index B-tree/HashMap du CachedDirectory ;
        // PostgreSQL reste la source de vérité, chaque écriture y passe
        // (write-through). Le clone PARTAGE l'état : une écriture SCIM est
        // visible immédiatement côté LDAP. Cohérent par construction tant
        // que tout passe par ce processus.
        //
        // A2 : KDF des mots de passe sur pool bloquant borné (paramètres
        // PASSWORD_ARGON2_* validés par Config::validate) ; audit des binds
        // par l'écrivain asynchrone, dont on garde un handle pour le vider
        // à l'arrêt.
        let kdf = Kdf::new(config.kdf_params())?;
        tracing::info!(params = ?kdf.params(), "KDF des mots de passe : argon2id");
        let audit = AuditSink::new(pool.clone(), AuditSinkConfig::default());
        let metrics =
            Arc::new(Metrics::new(Arc::clone(&ldap_metrics)).with_core(kdf.clone(), audit.clone()));
        let directory =
            CachedDirectory::load(PgDirectory::with_parts(pool.clone(), kdf, audit.clone()))
                .await?;
        tracing::info!("directory cache loaded");
        metrics.attach_cache(directory.clone());
        metrics.attach_pool(pool.clone());

        // A2 (sync multi-instances) : écoute ldap_scim_cache — une écriture
        // commitée par une AUTRE instance met à jour notre index en temps
        // réel (~1–6 ms mesurés). LISTEN d'abord, snapshot ensuite (aucun
        // trou au branchement ; une instance démarrée en retard est
        // resynchronisée par son eager load).
        let cache_watch = directory.watch(pool.clone()).await?;

        // Vue SCIM (HTTP) + /metrics + /healthz + /readyz (endpoints
        // d'infrastructure, sans Bearer : voir metrics.rs). Readiness :
        // PostgreSQL (SELECT 1 < 1 s) ; la fraîcheur du cache est un seam —
        // AlwaysFresh tant que le cache n'expose pas son âge de synchro.
        let options = HttpOptions {
            limits: config.scim_http.clone(),
            readiness: Readiness::postgres(pool.clone()).with_freshness(AlwaysFresh),
            named_tokens: config.named_tokens()?,
        };
        let scim = http_app_with(
            directory.clone(),
            &config.scim_bearer_token,
            Arc::clone(&metrics),
            options,
        );

        // Vue LDAP (D2 : compte de service readonly exigé). Verrouillage du
        // bind et plafonds de session : validés au démarrage.
        let ldap = LdapConfig {
            bind: config
                .ldap_bind
                .parse()
                .map_err(|e| format!("LDAP_BIND invalide ({}) : {e}", config.ldap_bind))?,
            base_dn: config.ldap_base_dn.clone(),
            readonly_dn: config.ldap_readonly_dn.clone(),
            readonly_password: config.ldap_readonly_password.clone(),
            metrics: Some(ldap_metrics),
            limits: config.ldap_limits.clone(),
            ..LdapConfig::default()
        };

        Ok(Self {
            directory,
            metrics,
            audit,
            cache_watch,
            scim,
            ldap,
        })
    }
}
