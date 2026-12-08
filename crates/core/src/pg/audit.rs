//! Audit des binds LDAP (M6) : chaque tentative (réussie OU échouée) est
//! journalisée ; aucune donnée secrète ne transite par l'audit (invariant
//! sécurité SPEC.md) — le mot de passe n'y paraît jamais. L'audit des
//! écritures (`audit_write`) vit dans `write.rs`, dans la même transaction
//! que l'écriture.
//!
//! A2 (R1) : les lignes de bind partent par l'écrivain asynchrone
//! ([`crate::audit_sink`]) — plus aucun `INSERT` synchrone sur le chemin
//! du bind ; une ligne est visible en base au plus ~50 ms après le bind,
//! immédiatement après [`PgDirectory::flush_audit`].
//!
//! Rétention (A3, partitionnée en A2) : `audit_log` est partitionnée par
//! mois (migration 0006) ; la purge supprime d'un coup les partitions
//! entièrement périmées et ne fait de `DELETE` par lots que sur la
//! partition à cheval sur la date de coupure (et la partition par défaut).

use crate::audit_sink::AuditRecord;
use crate::error::DirectoryError;
use chrono::{DateTime, Utc};
use uuid::Uuid;

use super::PgDirectory;

impl PgDirectory {
    /// Journalise une tentative de bind (source `ldap`, M6). L'actor est le
    /// userName tenté : le Core ne connaît pas le DN, la vue LDAP calcule
    /// le userName depuis le DN avant de l'appeler. `resource_type` est
    /// 'user' quand la cible existe, NULL sinon. Le mot de passe n'y
    /// transite jamais.
    pub(crate) async fn audit_bind(
        &self,
        actor: &str,
        success: bool,
        resource_id: Option<Uuid>,
    ) -> Result<(), DirectoryError> {
        self.audit
            .record(AuditRecord {
                occurred_at: Utc::now(),
                source: "ldap",
                actor: actor.to_owned(),
                action: bind_action(success),
                resource_type: resource_id.map(|_| "user"),
                resource_id,
                detail: None,
            })
            .await
    }
}

fn bind_action(success: bool) -> &'static str {
    if success {
        "bind_success"
    } else {
        "bind_failure"
    }
}

pub(super) async fn audit_service_bind(
    dir: &PgDirectory,
    actor: &str,
    success: bool,
) -> Result<(), DirectoryError> {
    // Bind d'un compte de service (readonly LDAP) : le compte n'est pas
    // un utilisateur du Core, l'événement est quand même journalisé
    // avec resource_id NULL (choix M6 documenté dans SPEC/README).
    dir.audit_bind(actor, success, None).await
}

/// A3 : journalise une tentative de bind rejetée AVANT vérification du mot
/// de passe (lockout) — ce rejet saute `verify_bind` et donc son audit.
/// `actor` = DN brut envoyé par le client (NON résolu : resource_type et
/// resource_id restent NULL, rien n'est divulgué), `detail` = raison en
/// jsonb (chaîne JSON, ex. `"locked"`). AUCUN secret ne transite : jamais
/// de mot de passe, jamais de hash.
pub(super) async fn audit_bind_attempt(
    dir: &PgDirectory,
    dn: &str,
    success: bool,
    detail: &str,
) -> Result<(), DirectoryError> {
    dir.audit
        .record(AuditRecord {
            occurred_at: Utc::now(),
            source: "ldap",
            actor: dn.to_owned(),
            action: bind_action(success),
            resource_type: None,
            resource_id: None,
            detail: Some(serde_json::Value::String(detail.to_owned())),
        })
        .await
}

// ------------------------------------------------- rétention partitionnée

/// Une partition d'`audit_log`, telle que décrite par la fonction SQL
/// `audit_log_partitions()` (migration 0006).
#[derive(sqlx::FromRow)]
struct AuditPartition {
    name: String,
    upper_bound: Option<DateTime<Utc>>,
    is_default: bool,
}

impl PgDirectory {
    /// Taille d'un lot de purge (A3) : bornée pour ne jamais tenir une
    /// transaction géante ni verrouiller longtemps des lignes. 10 000
    /// lignes ≈ quelques millisecondes.
    const AUDIT_PURGE_BATCH: i64 = 10_000;

    /// Mois créés à l'avance au-delà du mois courant (A2) : l'écrivain
    /// d'audit n'écrit jamais dans la partition par défaut en temps normal.
    pub const AUDIT_PARTITIONS_AHEAD: i32 = 2;

    /// Crée les partitions mensuelles d'`audit_log` du mois courant
    /// jusqu'à `mois courant + AUDIT_PARTITIONS_AHEAD` (idempotent ; les
    /// lignes de ces mois égarées dans la partition par défaut y sont
    /// déplacées). Appelée au démarrage puis chaque jour par la tâche de
    /// rétention. Retourne le nombre de partitions créées.
    pub async fn ensure_audit_partitions(&self) -> Result<i32, DirectoryError> {
        self.ensure_audit_partitions_between(
            Utc::now(),
            Utc::now() + chrono::Months::new(Self::AUDIT_PARTITIONS_AHEAD as u32),
        )
        .await
    }

    /// Crée les partitions mensuelles (UTC) couvrant `[from, to]` : même
    /// mécanique que [`Self::ensure_audit_partitions`], sur une plage
    /// arbitraire (import d'historique, tests).
    pub async fn ensure_audit_partitions_between(
        &self,
        from: DateTime<Utc>,
        to: DateTime<Utc>,
    ) -> Result<i32, DirectoryError> {
        let (created,): (i32,) = sqlx::query_as("SELECT audit_log_ensure_partitions($1, $2)")
            .bind(from)
            .bind(to)
            .fetch_one(&self.pool)
            .await?;
        Ok(created)
    }

    /// Purge du journal d'audit : supprime toutes les lignes dont
    /// `occurred_at` est antérieure à `cutoff` et retourne leur nombre.
    ///
    /// 1. Chaque partition mensuelle ENTIÈREMENT antérieure à `cutoff` est
    ///    supprimée d'un bloc (`DROP TABLE`) : coût indépendant du volume,
    ///    ni WAL ligne à ligne ni VACUUM. Ses lignes sont comptées juste
    ///    avant (lecture seule, la partition est figée par un verrou
    ///    `SHARE` qui ne gêne que les écritures dans ce mois révolu).
    /// 2. La partition à cheval sur `cutoff` et la partition par défaut
    ///    sont purgées par `DELETE` en lots bornés (comportement A3) : un
    ///    lot, une transaction courte, jusqu'au dernier lot partiel.
    ///
    /// Le `DROP` exige brièvement un verrou exclusif sur `audit_log` : il
    /// attend au plus `lock_timeout` (2 s) que les transactions en cours
    /// sur la table se terminent ; au-delà, la partition est purgée par
    /// lots à l'étape 2 (même résultat, plus lent). Les lignes insérées
    /// PENDANT la purge (toujours récentes, donc ≥ cutoff) ne sont jamais
    /// touchées.
    ///
    /// La tâche de rétention du serveur l'appelle avec
    /// `now() - AUDIT_RETENTION_DAYS`, au démarrage puis toutes les 24 h.
    pub async fn purge_audit_older_than(
        &self,
        cutoff: DateTime<Utc>,
    ) -> Result<u64, DirectoryError> {
        let mut total: u64 = 0;
        let partitions: Vec<AuditPartition> = sqlx::query_as(
            "SELECT name, upper_bound, is_default FROM audit_log_partitions() \
             ORDER BY upper_bound NULLS LAST",
        )
        .fetch_all(&self.pool)
        .await?;
        for part in partitions {
            let expired = !part.is_default && part.upper_bound.is_some_and(|upper| upper <= cutoff);
            if !expired {
                continue;
            }
            match self.drop_audit_partition(&part.name).await {
                Ok(rows) => {
                    tracing::info!(partition = %part.name, rows, "audit : partition supprimée");
                    total += rows;
                }
                // Repli : la partition reste attachée, ses lignes partent
                // par lots ci-dessous.
                Err(err) => tracing::warn!(
                    partition = %part.name, error = %err,
                    "audit : suppression de partition impossible, purge par lots"
                ),
            }
        }
        loop {
            // Le filtre externe sur `occurred_at` élague les partitions
            // récentes : seuls la partition à cheval et le défaut sont lus.
            let result = sqlx::query(
                "DELETE FROM audit_log WHERE occurred_at < $1 AND (id, occurred_at) IN \
                 (SELECT id, occurred_at FROM audit_log WHERE occurred_at < $1 LIMIT $2)",
            )
            .bind(cutoff)
            .bind(Self::AUDIT_PURGE_BATCH)
            .execute(&self.pool)
            .await?;
            let deleted = result.rows_affected();
            total += deleted;
            if deleted < Self::AUDIT_PURGE_BATCH as u64 {
                return Ok(total); // dernier lot, éventuellement vide
            }
        }
    }

    /// Compte puis supprime une partition périmée, dans une transaction.
    async fn drop_audit_partition(&self, name: &str) -> Result<u64, DirectoryError> {
        // Le nom vient du catalogue (fonction de la migration 0006) ; il
        // est revérifié avant toute interpolation : `audit_log_p` + AAAAMM.
        let valid = name
            .strip_prefix("audit_log_p")
            .is_some_and(|ym| ym.len() == 6 && ym.bytes().all(|b| b.is_ascii_digit()));
        if !valid {
            return Err(DirectoryError::Invalid(format!(
                "nom de partition d'audit inattendu : {name}"
            )));
        }
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET LOCAL lock_timeout = '2s'")
            .execute(&mut *tx)
            .await?;
        sqlx::query(&format!("LOCK TABLE {name} IN SHARE MODE"))
            .execute(&mut *tx)
            .await?;
        let (rows,): (i64,) = sqlx::query_as(&format!("SELECT count(*) FROM {name}"))
            .fetch_one(&mut *tx)
            .await?;
        sqlx::query(&format!("DROP TABLE {name}"))
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(rows as u64)
    }
}
