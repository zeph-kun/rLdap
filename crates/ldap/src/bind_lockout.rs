//! Lockout du bind (A3, durcissement prod) : après `max` échecs dans une
//! fenêtre glissante, un DN est verrouillé pour `lockout` secondes.
//!
//! Contrat A3 (`LDAP_BIND_LOCKOUT_MAX` / `_WINDOW_SECS` / `_SECONDS`) :
//!
//! - état en RAM, PAR DN (`HashMap`), O(1) par bind ;
//! - pendant le lockout, la vue répond `invalidCredentials` IDENTIQUE à
//!   un échec ordinaire (le lockout n'est pas divulgué) et ne sollicite
//!   NI argon2 NI la base : le CPU est la cible protégée ;
//! - un bind réussi remet le compteur à zéro ; le lockout expire tout
//!   seul.
//!
//! PERF : le chemin d'un bind réussi en conditions normales ne fait
//! AUCUNE allocation nouvelle — une lecture `HashMap` sous mutex (le hash
//! d'un `Dn` copié n'existe pas : on cherche par référence) et c'est tout.
//! Les allocations (clé `Dn` clonée, tampon d'instants) n'arrivent que sur
//! le chemin d'ÉCHEC, où argon2 a déjà coûté des dizaines de millisecondes.
//!
//! Limites documentées (SPEC.md, à consigner) :
//! - l'état est PAR INSTANCE : en multi-instance, le budget d'échecs est
//!   multiplié par le nombre d'instances (option état partagé PostgreSQL
//!   plus tard) ;
//! - la clé est le DN exact envoyé : `uid=Alice` et `uid=alice` sont deux
//!   DN distincts (la règle M4 compare les valeurs exactement) — deux
//!   compteurs séparés ;
//! - la table est plafonnée ([`MAX_TRACKED_DNS`]) : un bombardement de
//!   DN distincts ne fait pas croître la mémoire sans borne.

use crate::dn::Dn;
use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// Plafond du nombre de DN suivis. Au-delà : balayage des entrées
/// expirées ; si la table déborde encore, les nouveaux DN ne sont PAS
/// suivis (fail open pour eux — le service reste debout, les DN déjà
/// verrouillés le restent).
const MAX_TRACKED_DNS: usize = 65_536;

/// Compteur de lockout partagé par toutes les sessions (l'état vit dans
/// `App`, un par serveur). `max == 0` désactive le lockout.
pub(crate) struct BindLockout {
    /// Échecs tolérés dans la fenêtre avant verrouillage ; 0 = désactivé.
    max: usize,
    /// Fenêtre glissante des échecs.
    window: Duration,
    /// Durée du verrou une fois déclenché.
    lockout: Duration,
    inner: Mutex<HashMap<Dn, Failures>>,
}

/// État d'échec d'un DN : instants dans la fenêtre, bornés par `max`,
/// et l'échéance éventuelle du verrou.
#[derive(Debug, Default)]
struct Failures {
    stamps: Vec<Instant>,
    locked_until: Option<Instant>,
}

impl BindLockout {
    pub(crate) fn new(max: u32, window_secs: u64, lockout_secs: u64) -> Self {
        Self {
            max: max as usize,
            window: Duration::from_secs(window_secs),
            lockout: Duration::from_secs(lockout_secs),
            inner: Mutex::new(HashMap::new()),
        }
    }

    /// Garde sur le mutex, insensible à un empoisonnement (un panic dans
    /// une autre session ne doit pas arrêter le serveur de binder).
    fn lock(&self) -> MutexGuard<'_, HashMap<Dn, Failures>> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Le DN est-il verrouillé ? O(1), aucune allocation. Un verrou
    /// expiré est retiré sur place : la fenêtre repart à zéro, c'est
    /// l'« expiration automatique ». Des échecs sans verrou ne touchent
    /// à rien.
    pub(crate) fn is_locked(&self, dn: &Dn) -> bool {
        if self.max == 0 {
            return false;
        }
        let now = Instant::now();
        let mut map = self.lock();
        // Copie (Instant est Copy) : l'emprunt de `map` est relâché avant
        // le `remove` éventuel du verrou expiré.
        match map.get_mut(dn).and_then(|f| f.locked_until) {
            Some(until) if until > now => return true,
            Some(_) => {
                map.remove(dn); // verrou expiré : fenêtre remise à zéro
            }
            None => {} // pas d'entrée, ou échecs comptés sans verrou
        }
        false
    }

    /// Enregistre un échec de vérification pour ce DN : élagage de la
    /// fenêtre glissante, puis verrouillage si le budget est atteint.
    /// Retourne `true` si CET échec déclenche le verrou (pour le log).
    ///
    /// Les allocations (clé clonée, `Vec` d'instants) sont confinées au
    /// chemin d'échec ; la table est plafonnée (voir [`MAX_TRACKED_DNS`]).
    pub(crate) fn record_failure(&self, dn: &Dn) -> bool {
        if self.max == 0 {
            return false;
        }
        let now = Instant::now();
        let mut map = self.lock();
        if map.len() >= MAX_TRACKED_DNS {
            // Balayage des entrées mortes ; s'il ne suffit pas, ce DN
            // n'est simplement pas suivi (fail open, service debout).
            map.retain(|_, f| f.locked_until.is_some_and(|until| until > now));
            if map.len() >= MAX_TRACKED_DNS {
                return false;
            }
        }
        let failures = map.entry(dn.clone()).or_default();
        // Fenêtre plus longue que l'uptime (checked_sub = None) : tout
        // compte ; sinon seuls les instants récents sont retenus.
        if let Some(cutoff) = now.checked_sub(self.window) {
            failures.stamps.retain(|t| *t > cutoff);
        }
        failures.stamps.push(now);
        if failures.stamps.len() >= self.max {
            failures.stamps.clear(); // seul `locked_until` compte désormais
            failures.locked_until = Some(now + self.lockout);
            return true;
        }
        false
    }

    /// Bind réussi : le compteur de ce DN repart à zéro. Aucune allocation
    /// (une suppression au plus).
    pub(crate) fn record_success(&self, dn: &Dn) {
        if self.max == 0 {
            return;
        }
        self.lock().remove(dn);
    }
}
