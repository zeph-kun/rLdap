//! Politique du bind (M4, A2) : la décision d'authentification d'un simple
//! bind, écrite UNE fois pour tous les adapters.
//!
//! Un adapter ne fait que deux choses autour de [`decide`] : lire le
//! compte (`lookup`), puis persister ce qui suit la décision (re-hachage,
//! audit). Il ne décide de rien, donc ne peut pas diverger de la règle :
//!
//! 1. mot de passe vide : refusé AVANT toute lecture de compte et tout KDF
//!    (RFC 4513 §5.1.2 : aucun compte n'est consulté, il n'y a rien à
//!    masquer) ;
//! 2. exactement UN `kdf.verify`, quel que soit le cas — hash factice si le
//!    compte est inconnu ou sans hash ;
//! 3. `active` testé APRÈS la vérification : ni la latence ni le résultat
//!    ne révèlent l'existence ou l'état du compte ;
//! 4. un succès sur un hash hérité (`{SSHA}`, …) ou à d'anciens paramètres
//!    demande le re-hachage de l'ancien hash.
//!
//! Le verdict nomme le compte visé quand il existe : l'audit interne le
//! sait, le client jamais (toute issue défavorable lui renvoie la même
//! réponse).

use crate::error::DirectoryError;
use crate::kdf::Kdf;
use uuid::Uuid;

/// Ce que la politique lit d'un compte : rien d'autre que son identifiant,
/// son état et le hash stocké. `Debug` est volontairement absent (le hash
/// ne doit paraître dans aucun log).
pub(crate) struct Credential {
    pub id: Uuid,
    pub active: bool,
    pub hash: Option<String>,
}

/// Issue d'un bind. Pas de `Debug` : `rehash_from` est un hash.
pub(crate) enum Verdict {
    /// Refus. `target` : le compte visé s'il existe (audit interne).
    Rejected { target: Option<Uuid> },
    /// Succès. `rehash_from` : l'ancien hash à migrer en argon2id, si le
    /// stocké est d'un schéma hérité ou d'anciens paramètres.
    Accepted {
        id: Uuid,
        rehash_from: Option<String>,
    },
}

/// Décide d'un bind. `lookup` lit le compte visé (`None` : inconnu) ; il
/// n'est pas appelé pour un mot de passe vide, et doit relâcher ses
/// verrous avant de rendre la main (le KDF part ensuite, le temps qu'il
/// faut). Une erreur de `lookup` est propagée sans KDF.
pub(crate) async fn decide(
    kdf: &Kdf,
    password: &str,
    lookup: impl AsyncFnOnce() -> Result<Option<Credential>, DirectoryError>,
) -> Result<Verdict, DirectoryError> {
    if password.is_empty() {
        return Ok(Verdict::Rejected { target: None });
    }
    let credential = lookup().await?;
    // TOUJOURS un calcul : compte inconnu ou sans hash => vérification
    // factice aux paramètres courants (même coût qu'un vrai compte).
    let stored = credential.as_ref().and_then(|c| c.hash.as_deref());
    let verification = kdf.verify(stored, password).await;
    let Some(Credential { id, active, hash }) = credential else {
        return Ok(Verdict::Rejected { target: None });
    };
    // `active` APRÈS la vérification : un compte inactif coûte autant
    // qu'un compte actif.
    if !(verification.ok && active) {
        return Ok(Verdict::Rejected { target: Some(id) });
    }
    Ok(Verdict::Accepted {
        id,
        rehash_from: hash.filter(|_| verification.needs_rehash),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kdf::KdfParams;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Mot de passe et empreinte `slappasswd` (mêmes vecteurs que `kdf.rs`).
    const PW: &str = "Mïgration-42!";
    const SSHA: &str = "{SSHA}1mcrTIeiooqjJJnSYqjw68wxNeOFnhYw";

    fn fast_kdf() -> Kdf {
        Kdf::new(KdfParams {
            m_kib: 64,
            t: 1,
            p: 1,
            max_parallel: 2,
        })
        .unwrap()
    }

    fn account(active: bool, hash: Option<&str>) -> Credential {
        Credential {
            id: Uuid::new_v4(),
            active,
            hash: hash.map(str::to_owned),
        }
    }

    /// Décide sur un compte (`None` : inconnu) ; rend le verdict, le nombre
    /// de lectures de compte et le nombre de calculs KDF effectués.
    async fn run(
        kdf: &Kdf,
        found: Option<Credential>,
        password: &str,
    ) -> (Uuid, Verdict, usize, u64) {
        let id = found.as_ref().map_or_else(Uuid::nil, |c| c.id);
        let lookups = AtomicUsize::new(0);
        let before = kdf.stats().verifications;
        let verdict = decide(kdf, password, async || {
            lookups.fetch_add(1, Ordering::Relaxed);
            Ok(found)
        })
        .await
        .unwrap();
        let verifications = kdf.stats().verifications - before;
        (id, verdict, lookups.into_inner(), verifications)
    }

    #[tokio::test]
    async fn un_seul_calcul_kdf_quel_que_soit_le_cas_de_refus() {
        let kdf = fast_kdf();
        let good = kdf.hash(PW).await.unwrap();
        let cases = [
            ("inconnu", None, PW),
            ("inactif", Some(account(false, Some(&good))), PW),
            ("sans hash", Some(account(true, None)), PW),
            ("hash illisible", Some(account(true, Some("n'importe"))), PW),
            (
                "mauvais mot de passe",
                Some(account(true, Some(&good))),
                "faux",
            ),
        ];
        for (label, found, password) in cases {
            let known = found.is_some();
            let (id, verdict, lookups, verifications) = run(&kdf, found, password).await;
            assert_eq!(lookups, 1, "{label}");
            assert_eq!(verifications, 1, "{label}");
            match verdict {
                Verdict::Rejected { target } => {
                    assert_eq!(target, known.then_some(id), "{label} : compte visé");
                }
                Verdict::Accepted { .. } => panic!("{label} : refus attendu"),
            }
        }
        assert_eq!(kdf.stats().hashes, 1, "seul le hash du test a été calculé");
    }

    #[tokio::test]
    async fn un_mot_de_passe_vide_ne_lit_aucun_compte_et_ne_calcule_rien() {
        let kdf = fast_kdf();
        let (_, verdict, lookups, verifications) =
            run(&kdf, Some(account(true, Some(SSHA))), "").await;
        assert!(matches!(verdict, Verdict::Rejected { target: None }));
        assert_eq!((lookups, verifications), (0, 0));
    }

    #[tokio::test]
    async fn un_compte_actif_au_bon_mot_de_passe_est_accepte_sans_rehash() {
        let kdf = fast_kdf();
        let good = kdf.hash(PW).await.unwrap();
        let (id, verdict, _, verifications) = run(&kdf, Some(account(true, Some(&good))), PW).await;
        assert_eq!(verifications, 1);
        match verdict {
            Verdict::Accepted {
                id: accepted,
                rehash_from,
            } => {
                assert_eq!(accepted, id);
                assert!(rehash_from.is_none(), "hash déjà aux paramètres courants");
            }
            Verdict::Rejected { .. } => panic!("succès attendu"),
        }
    }

    #[tokio::test]
    async fn un_hash_herite_demande_le_rehash_seulement_pour_un_compte_actif() {
        let kdf = fast_kdf();

        let (id, verdict, _, _) = run(&kdf, Some(account(true, Some(SSHA))), PW).await;
        match verdict {
            Verdict::Accepted {
                id: accepted,
                rehash_from,
            } => {
                assert_eq!(accepted, id);
                assert_eq!(rehash_from.as_deref(), Some(SSHA));
            }
            Verdict::Rejected { .. } => panic!("succès attendu"),
        }

        // Compte inactif : le mot de passe est juste, mais rien n'est
        // accepté ni migré.
        let (id, verdict, _, _) = run(&kdf, Some(account(false, Some(SSHA))), PW).await;
        assert!(matches!(verdict, Verdict::Rejected { target: Some(t) } if t == id));

        // Mauvais mot de passe sur un hash hérité : pas de rehash non plus.
        let (_, verdict, _, _) = run(&kdf, Some(account(true, Some(SSHA))), "faux").await;
        assert!(matches!(verdict, Verdict::Rejected { target: Some(_) }));
    }

    #[tokio::test]
    async fn une_erreur_de_lecture_est_propagee_sans_kdf() {
        let kdf = fast_kdf();
        let result = decide(&kdf, PW, async || {
            Err(DirectoryError::Internal(sqlx::Error::PoolClosed))
        })
        .await;
        assert!(matches!(result, Err(DirectoryError::Internal(_))));
        assert_eq!(kdf.stats().verifications, 0);
    }
}
