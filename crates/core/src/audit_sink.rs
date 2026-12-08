//! Écrivain d'audit asynchrone tamponné (A2, décision R1).
//!
//! Le chemin du bind n'écrit plus d'`INSERT` synchrone : chaque ligne
//! d'audit de bind part dans un canal borné ; une tâche de fond les écrit
//! par lots (`INSERT … SELECT FROM unnest(…)`), toutes les
//! [`AuditSinkConfig::flush_interval`] (50 ms) ou dès
//! [`AuditSinkConfig::batch_max`] lignes (1 000). Une panne PostgreSQL ne
//! fait donc plus échouer les binds, et 1 000 binds/s coûtent 20 requêtes/s
//! au lieu de 1 000. Les audits d'ÉCRITURE ne passent pas par ici : ils
//! restent dans la transaction de l'écriture (atomicité, `pg::write`).
//!
//! # Jamais de perte silencieuse
//!
//! - **Contre-pression** : canal plein => l'appelant ATTEND une place ;
//!   aucune ligne n'est jetée pour faire de la place.
//! - **Réessais** : un lot refusé par PostgreSQL (connexion perdue,
//!   bascule, pool épuisé) est rejoué avec un backoff exponentiel (100 ms
//!   à 5 s), sans limite : la ligne attend que la base revienne.
//! - **Rejet explicite** : seule une erreur de DONNÉES (SQLSTATE 22xxx ou
//!   23xxx), qui échouerait à l'identique à chaque essai, isole la ligne
//!   fautive (le lot est rejoué ligne à ligne) ; elle est alors journalisée
//!   en `error` avec son contenu (sans secret, il n'y en a jamais dans
//!   l'audit) et comptée dans `rejected`. Les octets NUL, que PostgreSQL
//!   refuse dans un `text`, sont remplacés en amont (un DN malveillant ne
//!   peut pas empoisonner un lot).
//! - **Arrêt** : [`AuditSink::flush`] et [`AuditSink::shutdown`] rendent la
//!   main quand tout ce qui a été accepté AVANT eux est écrit. Après
//!   l'arrêt, une ligne tardive est écrite directement (un `INSERT`
//!   synchrone), jamais ignorée.
//!
//! Garantie « au moins une fois » : si la connexion tombe APRÈS que
//! PostgreSQL a commité un lot mais avant l'accusé de réception, le lot
//! est rejoué et ses lignes apparaissent deux fois. Doublon plutôt que
//! perte : choix assumé pour un journal d'audit.
//!
//! L'horodatage (`occurred_at`) est pris à l'acceptation de la ligne
//! (horloge du serveur applicatif), pas à son écriture : un lot retardé
//! par une panne garde l'heure réelle des binds.

use crate::error::DirectoryError;
use chrono::{DateTime, Utc};
use serde_json::Value;
use sqlx::PgPool;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;
use uuid::Uuid;

/// Une ligne d'`audit_log`. Les champs énumérés (`source`, `action`,
/// `resource_type`) sont des constantes du Core ; `actor` vient du client
/// (userName ou DN tenté) ; `detail` ne porte jamais de secret.
#[derive(Debug, Clone, PartialEq)]
pub struct AuditRecord {
    pub occurred_at: DateTime<Utc>,
    pub source: &'static str,
    pub actor: String,
    pub action: &'static str,
    pub resource_type: Option<&'static str>,
    pub resource_id: Option<Uuid>,
    pub detail: Option<Value>,
}

/// Réglages de l'écrivain. Les défauts conviennent à la production ; les
/// tests raccourcissent les délais.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditSinkConfig {
    /// Lignes en attente au plus avant contre-pression (~200 octets
    /// chacune : 64 Ki lignes ≈ 13 Mo, une minute de binds à 1 000/s).
    pub capacity: usize,
    /// Lignes par `INSERT` au plus.
    pub batch_max: usize,
    /// Délai maximal entre l'acceptation d'une ligne et son écriture
    /// (hors panne).
    pub flush_interval: Duration,
    /// Premier délai de réessai après un échec, doublé à chaque échec…
    pub retry_min: Duration,
    /// …jusqu'à ce plafond.
    pub retry_max: Duration,
}

impl Default for AuditSinkConfig {
    fn default() -> Self {
        Self {
            capacity: 65_536,
            batch_max: 1_000,
            flush_interval: Duration::from_millis(50),
            retry_min: Duration::from_millis(100),
            retry_max: Duration::from_secs(5),
        }
    }
}

/// Compteurs cumulés depuis le démarrage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AuditSinkStats {
    /// Lignes acceptées.
    pub enqueued: u64,
    /// Lignes écrites dans `audit_log`.
    pub written: u64,
    /// Essais d'écriture échoués (chaque réessai compte).
    pub failures: u64,
    /// Lignes refusées définitivement par PostgreSQL (journalisées).
    pub rejected: u64,
}

impl AuditSinkStats {
    /// Lignes acceptées mais pas encore écrites (en file ou en vol).
    pub fn pending(&self) -> u64 {
        self.enqueued
            .saturating_sub(self.written)
            .saturating_sub(self.rejected)
    }
}

#[derive(Default)]
struct Counters {
    enqueued: AtomicU64,
    written: AtomicU64,
    failures: AtomicU64,
    rejected: AtomicU64,
}

enum Msg {
    Record(AuditRecord),
    /// Accusé quand tout ce qui précède est écrit.
    Flush(oneshot::Sender<()>),
    /// Comme `Flush`, puis fermeture du canal et fin de la tâche.
    Shutdown(oneshot::Sender<()>),
}

/// Handle clonable de l'écrivain : tous les clones alimentent la même file.
///
/// La tâche de fond démarre au premier usage (il faut un runtime tokio,
/// toujours présent dans une méthode `async`) : construire un
/// `PgDirectory` reste une opération synchrone et sans effet de bord.
/// Quand le dernier handle disparaît, la tâche écrit ce qui reste puis
/// s'arrête d'elle-même.
#[derive(Clone)]
pub struct AuditSink {
    inner: Arc<Inner>,
}

struct Inner {
    pool: PgPool,
    config: AuditSinkConfig,
    tx: mpsc::Sender<Msg>,
    /// Récepteur en attente du premier usage ; `None` une fois la tâche
    /// lancée, ou après un arrêt sans démarrage.
    rx: Mutex<Option<mpsc::Receiver<Msg>>>,
    started: AtomicBool,
    counters: Arc<Counters>,
}

impl std::fmt::Debug for AuditSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditSink")
            .field("config", &self.inner.config)
            .field("stats", &self.stats())
            .finish()
    }
}

impl AuditSink {
    pub fn new(pool: PgPool, config: AuditSinkConfig) -> Self {
        let config = AuditSinkConfig {
            capacity: config.capacity.max(1),
            batch_max: config.batch_max.max(1),
            ..config
        };
        let (tx, rx) = mpsc::channel(config.capacity);
        Self {
            inner: Arc::new(Inner {
                pool,
                config,
                tx,
                rx: Mutex::new(Some(rx)),
                started: AtomicBool::new(false),
                counters: Arc::new(Counters::default()),
            }),
        }
    }

    pub fn config(&self) -> AuditSinkConfig {
        self.inner.config
    }

    pub fn stats(&self) -> AuditSinkStats {
        let c = &self.inner.counters;
        AuditSinkStats {
            enqueued: c.enqueued.load(Ordering::Relaxed),
            written: c.written.load(Ordering::Relaxed),
            failures: c.failures.load(Ordering::Relaxed),
            rejected: c.rejected.load(Ordering::Relaxed),
        }
    }

    /// Lance la tâche de fond au premier usage (idempotent).
    fn ensure_started(&self) {
        if self.inner.started.load(Ordering::Acquire) {
            return;
        }
        // `started` change SOUS le verrou : `shutdown` lit les deux d'un
        // même coup d'œil.
        let mut guard = self.inner.rx.lock().expect("verrou du récepteur");
        if let Some(rx) = guard.take() {
            self.inner.started.store(true, Ordering::Release);
            drop(guard);
            tokio::spawn(run_writer(
                self.inner.pool.clone(),
                self.inner.config,
                Arc::clone(&self.inner.counters),
                rx,
            ));
        }
    }

    /// Accepte une ligne : rend la main dès qu'elle est en file (ou, file
    /// pleine, dès qu'une place se libère — contre-pression). Après
    /// [`AuditSink::shutdown`], la ligne est écrite directement ; l'erreur
    /// de cette écriture-là est la seule que renvoie cette méthode.
    pub async fn record(&self, record: AuditRecord) -> Result<(), DirectoryError> {
        self.ensure_started();
        let counters = &self.inner.counters;
        counters.enqueued.fetch_add(1, Ordering::Relaxed);
        match self.inner.tx.send(Msg::Record(record)).await {
            Ok(()) => Ok(()),
            Err(mpsc::error::SendError(msg)) => {
                // Écrivain arrêté : écriture directe, synchrone.
                let Msg::Record(record) = msg else {
                    unreachable!("le message renvoyé est celui envoyé")
                };
                let result = insert_batch(&self.inner.pool, std::slice::from_ref(&record)).await;
                match result {
                    Ok(()) => {
                        counters.written.fetch_add(1, Ordering::Relaxed);
                        Ok(())
                    }
                    Err(err) => {
                        counters.enqueued.fetch_sub(1, Ordering::Relaxed);
                        counters.failures.fetch_add(1, Ordering::Relaxed);
                        Err(err.into())
                    }
                }
            }
        }
    }

    /// Attend que toutes les lignes acceptées AVANT cet appel soient
    /// écrites (pendant une panne, attend le retour de PostgreSQL).
    pub async fn flush(&self) {
        self.request(Msg::Flush).await;
    }

    /// Vide la file puis arrête la tâche de fond (arrêt gracieux du
    /// binaire). Idempotent. Les lignes acceptées ensuite sont écrites
    /// directement (voir [`AuditSink::record`]).
    pub async fn shutdown(&self) {
        {
            let mut guard = self.inner.rx.lock().expect("verrou du récepteur");
            if !self.inner.started.load(Ordering::Acquire) {
                // Jamais démarré : rien en file. Lâcher le récepteur ferme
                // le canal — et interdit un démarrage tardif.
                guard.take();
                return;
            }
        }
        self.request(Msg::Shutdown).await;
    }

    async fn request(&self, make: fn(oneshot::Sender<()>) -> Msg) {
        if !self.inner.started.load(Ordering::Acquire) {
            return; // rien n'a jamais été accepté par la file
        }
        let (ack, done) = oneshot::channel();
        if self.inner.tx.send(make(ack)).await.is_ok() {
            // Erreur = tâche disparue (runtime arrêté) : rien à attendre.
            let _ = done.await;
        }
        // Envoi refusé = canal fermé par un arrêt précédent, qui a déjà
        // tout écrit avant de fermer.
    }
}

/// La tâche de fond : constitue des lots, les écrit, accuse les `flush`.
async fn run_writer(
    pool: PgPool,
    config: AuditSinkConfig,
    counters: Arc<Counters>,
    mut rx: mpsc::Receiver<Msg>,
) {
    let mut batch: Vec<AuditRecord> = Vec::with_capacity(config.batch_max);
    let mut acks: Vec<oneshot::Sender<()>> = Vec::new();
    let mut stopping = false;
    loop {
        // Premier message du lot : attente sans échéance (file vide = rien
        // à faire, aucune requête émise).
        let Some(first) = rx.recv().await else {
            break; // tous les handles ont disparu, file vide
        };
        stopping |= absorb(first, &mut batch, &mut acks);
        // Le lot se complète jusqu'à `batch_max` lignes, l'échéance, ou
        // une demande de flush/arrêt.
        let deadline = Instant::now() + config.flush_interval;
        while !stopping && acks.is_empty() && batch.len() < config.batch_max {
            tokio::select! {
                msg = rx.recv() => match msg {
                    Some(msg) => stopping |= absorb(msg, &mut batch, &mut acks),
                    None => break,
                },
                _ = tokio::time::sleep_until(deadline) => break,
            }
        }
        if stopping {
            // Plus rien n'entre ; ce qui est déjà en file est écrit avec le
            // reste (les envois tardifs passeront par l'écriture directe).
            rx.close();
            while let Some(msg) = rx.recv().await {
                absorb(msg, &mut batch, &mut acks);
            }
        }
        for chunk in batch.chunks(config.batch_max) {
            write_with_retry(&pool, &config, &counters, chunk).await;
        }
        batch.clear();
        for ack in acks.drain(..) {
            let _ = ack.send(());
        }
        if stopping {
            break;
        }
    }
}

/// Range un message ; `true` si c'est une demande d'arrêt.
fn absorb(msg: Msg, batch: &mut Vec<AuditRecord>, acks: &mut Vec<oneshot::Sender<()>>) -> bool {
    match msg {
        Msg::Record(record) => {
            batch.push(record);
            false
        }
        Msg::Flush(ack) => {
            acks.push(ack);
            false
        }
        Msg::Shutdown(ack) => {
            acks.push(ack);
            true
        }
    }
}

/// Erreur de DONNÉES (SQLSTATE 22xxx : valeur invalide ; 23xxx :
/// contrainte) : rejouer le même lot échouerait à l'identique.
fn is_data_error(err: &sqlx::Error) -> bool {
    match err {
        sqlx::Error::Database(db) => db
            .code()
            .is_some_and(|code| code.starts_with("22") || code.starts_with("23")),
        _ => false,
    }
}

/// Écrit un lot, en réessayant tant que l'erreur est transitoire.
async fn write_with_retry(
    pool: &PgPool,
    config: &AuditSinkConfig,
    counters: &Counters,
    chunk: &[AuditRecord],
) {
    let mut delay = config.retry_min;
    loop {
        match insert_batch(pool, chunk).await {
            Ok(()) => {
                counters
                    .written
                    .fetch_add(chunk.len() as u64, Ordering::Relaxed);
                return;
            }
            Err(err) if is_data_error(&err) && chunk.len() > 1 => {
                // Une ligne fautive ne doit pas bloquer les autres : le
                // lot est rejoué ligne à ligne.
                counters.failures.fetch_add(1, Ordering::Relaxed);
                for record in chunk {
                    Box::pin(write_with_retry(
                        pool,
                        config,
                        counters,
                        std::slice::from_ref(record),
                    ))
                    .await;
                }
                return;
            }
            Err(err) if is_data_error(&err) => {
                counters.failures.fetch_add(1, Ordering::Relaxed);
                counters.rejected.fetch_add(1, Ordering::Relaxed);
                tracing::error!(
                    error = %err,
                    record = ?chunk[0],
                    "audit : ligne refusée par PostgreSQL, non écrite"
                );
                return;
            }
            Err(err) => {
                counters.failures.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(
                    error = %err,
                    lines = chunk.len(),
                    retry_in_ms = delay.as_millis() as u64,
                    "audit : écriture impossible, nouvel essai"
                );
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(config.retry_max);
            }
        }
    }
}

/// PostgreSQL refuse l'octet NUL dans un `text` (SQLSTATE 22021) : il est
/// remplacé par U+FFFD plutôt que de faire échouer la ligne.
fn sanitize(text: &str) -> std::borrow::Cow<'_, str> {
    if text.contains('\0') {
        text.replace('\0', "\u{FFFD}").into()
    } else {
        text.into()
    }
}

/// Un `INSERT` pour tout le lot : sept tableaux dépliés par `unnest`
/// (l'ordre des lignes, donc des `id`, suit l'ordre d'acceptation).
async fn insert_batch(pool: &PgPool, records: &[AuditRecord]) -> Result<(), sqlx::Error> {
    let mut occurred_at = Vec::with_capacity(records.len());
    let mut source = Vec::with_capacity(records.len());
    let mut actor = Vec::with_capacity(records.len());
    let mut action = Vec::with_capacity(records.len());
    let mut resource_type = Vec::with_capacity(records.len());
    let mut resource_id = Vec::with_capacity(records.len());
    let mut detail = Vec::with_capacity(records.len());
    for r in records {
        occurred_at.push(r.occurred_at);
        source.push(r.source);
        actor.push(sanitize(&r.actor).into_owned());
        action.push(r.action);
        resource_type.push(r.resource_type);
        resource_id.push(r.resource_id);
        detail.push(
            r.detail
                .as_ref()
                .map(|d| sanitize(&d.to_string()).into_owned()),
        );
    }
    sqlx::query(
        "INSERT INTO audit_log \
             (occurred_at, source, actor, action, resource_type, resource_id, detail) \
         SELECT t.occurred_at, t.source, t.actor, t.action, t.resource_type, t.resource_id, \
                t.detail::jsonb \
         FROM unnest($1::timestamptz[], $2::text[], $3::text[], $4::text[], $5::text[], \
                     $6::uuid[], $7::text[]) \
              AS t(occurred_at, source, actor, action, resource_type, resource_id, detail)",
    )
    .bind(occurred_at)
    .bind(source)
    .bind(actor)
    .bind(action)
    .bind(resource_type)
    .bind(resource_id)
    .bind(detail)
    .execute(pool)
    .await?;
    Ok(())
}
