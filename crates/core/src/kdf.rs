//! KDF des mots de passe (A2) : hachage argon2id et vérification, HORS des
//! workers du runtime.
//!
//! # Pourquoi un pool dédié
//!
//! argon2id aux paramètres par défaut (m = 19 MiB, t = 2) coûte ~14 ms de
//! CPU et de bande passante mémoire : exécuté directement dans l'async, il
//! immobilise un worker tokio et une rafale de binds gèle toutes les
//! recherches (mesuré dans docs/REVUE-PRODUCTION.md). Chaque calcul part
//! donc sur le pool bloquant (`spawn_blocking`), borné par un sémaphore à
//! `max_parallel` calculs simultanés (défaut `max(1, cœurs / 2)`) : les
//! demandes en surnombre attendent de manière asynchrone, sans occuper de
//! thread. Le permis voyage AVEC le calcul : une requête annulée ne libère
//! pas sa place avant la fin effective du calcul (la borne tient toujours).
//!
//! # Pas d'oracle de temps
//!
//! [`Kdf::verify`] fait EXACTEMENT UN calcul coûteux, quel que soit le
//! cas : hash argon2 (ou KDF hérité lent) de l'utilisateur, ou — compte
//! inconnu, sans hash, hash illisible, schéma rapide (SHA salé ou non) —
//! un calcul argon2 factice aux paramètres courants. Le coût observé ne
//! dépend donc ni de l'existence du compte ni de la présence d'un hash
//! (mesuré avant ce chantier : 4,9 ms inconnu contre 26 ms connu).
//!
//! Écart assumé : un hash hérité LENT (bcrypt, PBKDF2, sha-crypt, argon2
//! à d'autres paramètres) coûte ce que ses propres paramètres imposent.
//! L'état est transitoire — le premier bind réussi re-hache en argon2id
//! aux paramètres courants (`needs_rehash`).
//!
//! # Schémas hérités (vérification seule)
//!
//! Pour migrer depuis OpenLDAP, OpenDJ ou IBM SDS sans réinitialiser les
//! mots de passe : voir [`schemes`]. On ne produit JAMAIS ces formats :
//! [`Kdf::hash`] écrit toujours une chaîne PHC argon2id. Une valeur sans
//! schéma reconnu ne vérifie jamais (aucune comparaison en clair).

mod schemes;

use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

/// Sel du calcul factice : fixe et public, il ne protège rien — seul le
/// COÛT du calcul compte (même mémoire, même nombre de passes).
const DUMMY_SALT: &[u8; 16] = b"ldap_scim-dummy!";

/// Paramètres du KDF. `m_kib`, `t`, `p` : argon2id (RFC 9106) ;
/// `max_parallel` : nombre de calculs simultanés sur le pool bloquant
/// (la mémoire de pointe vaut `max_parallel × m_kib`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    /// Mémoire en Kio (défaut 19 456 = 19 MiB, recommandation OWASP).
    pub m_kib: u32,
    /// Nombre de passes (défaut 2).
    pub t: u32,
    /// Degré de parallélisme interne d'un calcul (défaut 1).
    pub p: u32,
    /// Calculs simultanés au plus (défaut `max(1, cœurs / 2)`).
    pub max_parallel: usize,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self {
            m_kib: Params::DEFAULT_M_COST,
            t: Params::DEFAULT_T_COST,
            p: Params::DEFAULT_P_COST,
            max_parallel: default_max_parallel(),
        }
    }
}

/// `max(1, cœurs / 2)` : argon2id sature la mémoire avant les cœurs, et
/// chaque calcul de plus se paie sur les recherches. Mesuré sur 12 threads,
/// rafale de binds : à 6 calculs, 87 binds/s et 26 000 recherches/s ; à
/// 10, 115 binds/s et 11 000 recherches/s (BENCH.md).
pub fn default_max_parallel() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get() / 2)
        .unwrap_or(1)
        .max(1)
}

/// Résultat d'une vérification. `needs_rehash` n'est vrai que si `ok` :
/// le hash stocké est d'un schéma hérité, ou argon2 à d'autres paramètres
/// que les courants — l'appelant peut alors re-hacher le clair qu'il vient
/// de vérifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Verification {
    pub ok: bool,
    pub needs_rehash: bool,
}

/// Compteurs du KDF (instrumentation, métriques, tests) : chaque compteur
/// compte des calculs COÛTEUX réellement exécutés sur le pool bloquant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct KdfStats {
    /// Hachages argon2id (création, changement, re-hachage).
    pub hashes: u64,
    /// Vérifications, factices comprises : exactement une par `verify`.
    pub verifications: u64,
}

#[derive(Debug, thiserror::Error)]
pub enum KdfError {
    #[error("paramètres KDF invalides : {0}")]
    Params(String),
    #[error("hachage du mot de passe impossible")]
    Hash,
}

/// Handle clonable du KDF : les clones partagent le même pool borné et les
/// mêmes compteurs.
#[derive(Clone)]
pub struct Kdf {
    inner: Arc<Inner>,
}

struct Inner {
    params: KdfParams,
    argon2: Argon2<'static>,
    permits: Arc<Semaphore>,
    hashes: AtomicU64,
    verifications: AtomicU64,
}

impl fmt::Debug for Kdf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Kdf")
            .field("params", &self.inner.params)
            .field("stats", &self.stats())
            .finish()
    }
}

impl Default for Kdf {
    fn default() -> Self {
        Self::new(KdfParams::default()).expect("les paramètres par défaut sont valides")
    }
}

impl Kdf {
    /// Construit le KDF ; refuse des paramètres argon2 invalides (ex.
    /// `m_kib < 8 × p`) ou `max_parallel = 0`.
    pub fn new(params: KdfParams) -> Result<Self, KdfError> {
        if params.max_parallel == 0 {
            return Err(KdfError::Params(
                "max_parallel doit valoir au moins 1".into(),
            ));
        }
        let argon_params = Params::new(params.m_kib, params.t, params.p, None)
            .map_err(|e| KdfError::Params(e.to_string()))?;
        Ok(Self {
            inner: Arc::new(Inner {
                params,
                argon2: Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params),
                permits: Arc::new(Semaphore::new(params.max_parallel)),
                hashes: AtomicU64::new(0),
                verifications: AtomicU64::new(0),
            }),
        })
    }

    pub fn params(&self) -> KdfParams {
        self.inner.params
    }

    pub fn stats(&self) -> KdfStats {
        KdfStats {
            hashes: self.inner.hashes.load(Ordering::Relaxed),
            verifications: self.inner.verifications.load(Ordering::Relaxed),
        }
    }

    /// Hache `plain` en argon2id aux paramètres courants (sel aléatoire de
    /// 16 octets) et renvoie la chaîne PHC (`$argon2id$v=19$m=…`). Le
    /// calcul s'exécute sur le pool bloquant borné.
    pub async fn hash(&self, plain: &str) -> Result<String, KdfError> {
        let plain = Zeroizing::new(plain.as_bytes().to_vec());
        self.run(move |inner| inner.hash_blocking(&plain))
            .await
            .unwrap_or(Err(KdfError::Hash))
    }

    /// Vérifie `plain` contre `stored` (absent = compte inconnu ou sans
    /// mot de passe) : exactement un calcul coûteux dans tous les cas,
    /// voir la doc du module. Échec fermé : toute erreur interne vaut
    /// `ok = false`.
    pub async fn verify(&self, stored: Option<&str>, plain: &str) -> Verification {
        let stored = stored.map(str::to_owned);
        let plain = Zeroizing::new(plain.as_bytes().to_vec());
        self.run(move |inner| inner.verify_blocking(stored.as_deref(), &plain))
            .await
            .unwrap_or_default()
    }

    /// Un hash déjà calculé (import) est-il d'un schéma que le bind sait
    /// vérifier ? Ne calcule rien : classe seulement la valeur.
    pub fn accepts_stored(stored: &str) -> bool {
        !matches!(schemes::parse(stored), schemes::Stored::Unknown)
    }

    /// Exécute `job` sur le pool bloquant, sous un permis du sémaphore.
    /// `None` si la tâche a paniqué (bug) : l'appelant échoue fermé.
    async fn run<T, F>(&self, job: F) -> Option<T>
    where
        T: Send + 'static,
        F: FnOnce(&Inner) -> T + Send + 'static,
    {
        // Le sémaphore n'est jamais fermé : `acquire_owned` ne peut pas
        // échouer en pratique ; si c'était le cas, échec fermé.
        let permit = Arc::clone(&self.inner.permits).acquire_owned().await.ok()?;
        let inner = Arc::clone(&self.inner);
        let handle = tokio::task::spawn_blocking(move || {
            // Le permis est rendu à la FIN du calcul, même si le futur
            // appelant a été abandonné entre-temps.
            let _permit = permit;
            job(&inner)
        });
        match handle.await {
            Ok(value) => Some(value),
            Err(err) => {
                tracing::error!(error = %err, "tâche KDF interrompue");
                None
            }
        }
    }
}

impl Inner {
    fn hash_blocking(&self, plain: &[u8]) -> Result<String, KdfError> {
        let salt = SaltString::generate(&mut OsRng);
        self.hashes.fetch_add(1, Ordering::Relaxed);
        self.argon2
            .hash_password(plain, &salt)
            .map(|h| h.to_string())
            .map_err(|_| KdfError::Hash)
    }

    /// Le calcul factice : argon2id aux paramètres courants, sur un sel
    /// fixe, résultat jeté — même coût qu'une vraie vérification.
    fn dummy(&self, plain: &[u8]) {
        let mut out = [0u8; Params::DEFAULT_OUTPUT_LEN];
        let _ = self.argon2.hash_password_into(plain, DUMMY_SALT, &mut out);
        std::hint::black_box(&out);
    }

    fn verify_blocking(&self, stored: Option<&str>, plain: &[u8]) -> Verification {
        // Un seul compteur incrémenté par appel, quelle que soit la branche :
        // chaque branche ci-dessous fait exactement UN calcul coûteux.
        self.verifications.fetch_add(1, Ordering::Relaxed);
        match stored
            .map(schemes::parse)
            .unwrap_or(schemes::Stored::Unknown)
        {
            schemes::Stored::Argon2 { phc, prefixed } => self.verify_argon2(phc, prefixed, plain),
            schemes::Stored::Slow(scheme) => {
                let ok = scheme.verify(plain);
                Verification {
                    ok,
                    needs_rehash: ok,
                }
            }
            schemes::Stored::Fast(scheme) => {
                // Quelques microsecondes : le calcul factice aligne le coût
                // sur celui d'un compte argon2 (pas d'oracle de temps).
                let ok = scheme.verify(plain);
                self.dummy(plain);
                Verification {
                    ok,
                    needs_rehash: ok,
                }
            }
            schemes::Stored::Unknown => {
                self.dummy(plain);
                Verification::default()
            }
        }
    }

    fn verify_argon2(&self, phc: &str, prefixed: bool, plain: &[u8]) -> Verification {
        // Paramètres lus et bornés AVANT le calcul : un hash illisible ou
        // hors bornes ne doit pas répondre plus vite qu'un hash valide.
        let parsed = PasswordHash::new(phc).ok().and_then(|hash| {
            let params = Params::try_from(&hash).ok()?;
            schemes::argon2_within_bounds(&params).then_some((hash, params))
        });
        let Some((hash, params)) = parsed else {
            self.dummy(plain);
            return Verification::default();
        };
        // `verify_password` relit algorithme, version et coûts dans le hash.
        let ok = Argon2::default().verify_password(plain, &hash).is_ok();
        let current = &self.params;
        let same_params = hash.algorithm.as_str() == Algorithm::Argon2id.as_str()
            && hash.version == Some(Version::V0x13.into())
            && params.m_cost() == current.m_kib
            && params.t_cost() == current.t
            && params.p_cost() == current.p
            && hash.hash.map(|h| h.len()) == Some(Params::DEFAULT_OUTPUT_LEN);
        Verification {
            ok,
            needs_rehash: ok && (prefixed || !same_params),
        }
    }
}
