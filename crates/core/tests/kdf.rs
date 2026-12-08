//! Tests du KDF des mots de passe (A2), sans base de données.
//!
//! Critères « Terminé quand » couverts ici :
//! - vecteurs de chaque schéma hérité, générés par des outils de référence
//!   et figés ci-dessous, plus des cas négatifs ;
//! - exactement UN calcul coûteux par vérification, quel que soit le cas ;
//! - les vérifications ne bloquent pas le runtime (runtime `current_thread`,
//!   4 vérifications en vol, une autre tâche continue de progresser).
//!
//! Les vecteurs ont été produits le 2026-12-07 pour le mot de passe
//! [`PW`] (non ASCII, pour éprouver l'encodage UTF-8) par :
//! - `slappasswd` (OpenLDAP 2.6) : `{SHA}`, `{SSHA}` ; module `pw-sha2` ;
//!   module `pw-pbkdf2` ; module `argon2` ; `{CRYPT}` via la crypt(3) de
//!   libxcrypt (`-c '$2b$05$%.22s'`, `'$5$%.16s'`, `'$6$rounds=7000$%.16s'`) ;
//! - `openssl passwd -5 / -6` (sha-crypt sans préfixe) et `openssl kdf
//!   ARGON2I / ARGON2ID` (chaînes PHC assemblées autour de la sortie brute) ;
//! - `hashlib` de Python pour les formats OpenDJ, qu'aucun outil en ligne de
//!   commande ne produit : `{PBKDF2}` / `{PBKDF2-HMAC-SHA256}` /
//!   `{PBKDF2-HMAC-SHA512}` = `itérations:base64(dk ‖ sel)` (sel de 8
//!   octets, d'après `AbstractPBKDF2PasswordStorageScheme`), `{SSHA512}` à
//!   sel de 8 octets ; `{BCRYPT}` = préfixe OpenDJ devant une chaîne `$2a$`
//!   de libxcrypt.

use ldap_scim_core::kdf::{Kdf, KdfParams, Verification};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

const PW: &str = "Mïgration-42!";
/// Une seule lettre de différence (le « ï » devient « i »).
const NEAR_MISS: &str = "Migration-42!";

const VECTORS: &[(&str, &str)] = &[
    ("slappasswd {SHA}", r#"{SHA}Aql8NvVU2NgAIwU30Y2iMCuH2Xk="#),
    (
        "slappasswd {SSHA}",
        r#"{SSHA}1mcrTIeiooqjJJnSYqjw68wxNeOFnhYw"#,
    ),
    (
        "slappasswd pw-sha2 {SHA256}",
        r#"{SHA256}2ERF/duUxDSbWZiCApd77v2iOTLDvKM0EAIMSnf+B/Y="#,
    ),
    (
        "slappasswd pw-sha2 {SSHA256}",
        r#"{SSHA256}Yt5bn3ITrdnqa+rwtWPcc06fLCaBwV54/KIZECpIrJyvWwktw6/jkA=="#,
    ),
    (
        "slappasswd pw-sha2 {SHA384}",
        r#"{SHA384}DMGp87MYa9bcv44Y9lnENISH9WE3Q5XQYIotW40jzEGD+B1eqykyzmexo6j4A1sh"#,
    ),
    (
        "slappasswd pw-sha2 {SSHA384}",
        r#"{SSHA384}M6ZSld4bn4HaY42YgbQ+1TcQsIMODVPnmodwwGtodqJumF7uEfeQRW/CPCs+FlYnlWAOs27C9z8="#,
    ),
    (
        "slappasswd pw-sha2 {SHA512}",
        r#"{SHA512}T2Ku9yl7FDc45lLtevvMNrCMzOJU69sqg45IKPQ62Re8Jhw5B2U1u988NznnU8TzDSznJTBup2/FhUoq0DaYdg=="#,
    ),
    (
        "slappasswd pw-sha2 {SSHA512}",
        r#"{SSHA512}vDZ9SoUozE32C/lLjrcp7VmMn+faGZOwDppmdwPZLlsM53k4Uy//r/kCidlmwuktgEGQeL9xJ4ZiveqFYMwq1xtSznh5YtYw"#,
    ),
    (
        "slappasswd pw-pbkdf2 {PBKDF2}",
        r#"{PBKDF2}10000$QnWdtKqRY4sOs3YzV6qk9Q$G1HuDycXlVd/3v8vwpTyECMgnOU"#,
    ),
    (
        "slappasswd pw-pbkdf2 {PBKDF2-SHA1}",
        r#"{PBKDF2-SHA1}10000$OY3w1093B1XdxjA0tuM/dw$8LH.c3x7Eqdz4TUUCFiyeomOXrs"#,
    ),
    (
        "slappasswd pw-pbkdf2 {PBKDF2-SHA256}",
        r#"{PBKDF2-SHA256}10000$PU8L7cZ5rhxix503VozDLQ$kKwATJy1CMjP3/78K4DCJlnKCkCgqFouGZhvFInMwls"#,
    ),
    (
        "slappasswd pw-pbkdf2 {PBKDF2-SHA512}",
        r#"{PBKDF2-SHA512}10000$OFmtfK.WOyL5w/QvSA3mqA$wRgAQx62EwRG6r7BSwLKAKra1f4zDBK93T0B155EDyaB5x4x3JCxHaP/n0QMSXfrFRtTpkVjbbOUx2xSx56V.w"#,
    ),
    (
        "slappasswd argon2 {ARGON2}",
        r#"{ARGON2}$argon2id$v=19$m=65536,t=2,p=1$GbWFzsOApJjRNz0rtNAEzg$L/BQDybE3VRvlYCYGZ0HZHo5gPMkYtLj6yzAuh8ARO4"#,
    ),
    (
        "slappasswd {CRYPT} libxcrypt bcrypt $2a$",
        r#"{CRYPT}$2a$05$6BUWBANiaBmzRrH5qkgnDOHpZOO7EBL2vCq8.Q/MbU6wMRa0p.ptO"#,
    ),
    (
        "slappasswd {CRYPT} libxcrypt bcrypt $2b$",
        r#"{CRYPT}$2b$05$9Pq5cbli4RFvBfuE4TrXsO/Q/KZn/VBc9tdQcyOrD6cNGuSs3ceGu"#,
    ),
    (
        "slappasswd {CRYPT} libxcrypt bcrypt $2y$",
        r#"{CRYPT}$2y$05$fHOaAYNMIP9aUPzVnUwMMOOJGCbJOJSBgyVUWbWzH0Dwg6hlU2Vsy"#,
    ),
    (
        "bcrypt $2b$ sans préfixe (libxcrypt)",
        r#"$2b$05$9Pq5cbli4RFvBfuE4TrXsO/Q/KZn/VBc9tdQcyOrD6cNGuSs3ceGu"#,
    ),
    (
        "bcrypt $2a$ sans préfixe (libxcrypt)",
        r#"$2a$05$6BUWBANiaBmzRrH5qkgnDOHpZOO7EBL2vCq8.Q/MbU6wMRa0p.ptO"#,
    ),
    (
        "bcrypt $2y$ sans préfixe (libxcrypt)",
        r#"$2y$05$fHOaAYNMIP9aUPzVnUwMMOOJGCbJOJSBgyVUWbWzH0Dwg6hlU2Vsy"#,
    ),
    (
        "libxcrypt $2a$ au format OpenDJ {BCRYPT}",
        r#"{BCRYPT}$2a$06$DIeUAn5L0YGRAsBFk1i1VOg59UL7QUg75aTlEVLSQ5D2ITCV5CdO."#,
    ),
    (
        "slappasswd {CRYPT} libxcrypt $5$",
        r#"{CRYPT}$5$VpWr3D4nix02RNAy$XIs6nplpXwfcGO9QAenD26P5f6U7oHoUTAScZWIQwc/"#,
    ),
    (
        "slappasswd {CRYPT} libxcrypt $6$ rounds=7000",
        r#"{CRYPT}$6$rounds=7000$u/oewJs.x/yV2PRI$Z1oLlcwMslVnJ8qktlSjumMZeOS11HsOOtlauI1AahPeNoMdlBBdaZN6aE/CWtKCWS3a5u6peOfd6944UepNz1"#,
    ),
    (
        "openssl passwd -6 (sans préfixe)",
        r#"$6$SddBg5VddIPMnZLY$.PdJtU1lbO.WO0HJGYecXgSffIBIunLzPuhtGxdARGszbR1NX3eI2LG7HG4gBQQ.nXRx5VDLabcYIwnG3.vOH."#,
    ),
    (
        "openssl passwd -5 (sans préfixe)",
        r#"$5$6sT6SrNb20a0sxg5$XNOMKCyfsPAOEGIauh4QKTv49FWWv/B9PHbsZGA/Vk5"#,
    ),
    (
        "hashlib, format OpenDJ {PBKDF2}",
        r#"{PBKDF2}10000:vg+KGZ0ug9UgK5a8Vrpo57T0bPiaovQAi77KTw=="#,
    ),
    (
        "hashlib, format OpenDJ {PBKDF2-HMAC-SHA256}",
        r#"{PBKDF2-HMAC-SHA256}10000:WrWnAqYGTk+4SUfyAcadfbGBufHq4+IyfLfoetszafe76G8ohoa9FQ=="#,
    ),
    (
        "hashlib, format OpenDJ {PBKDF2-HMAC-SHA512}",
        r#"{PBKDF2-HMAC-SHA512}10000:g8QN2vN/NJsEcYOE6BRFlSB60nS3Kv/pXf+3vsljKQXI1OW0Qv3kyJsDMlF4qkac8hFUTCQDLd9J48VgYAC2y+LVzlMcC7QD"#,
    ),
    (
        "hashlib, format OpenDJ {SSHA512} (sel 8 octets)",
        r#"{SSHA512}Y2Ou4H6cDmHBNGRU/9dDJicYBT0lGBI9pM7NbSfBCXTH9PDiFHwwkc0Gx1ZllnIEtlhoMUolkSXDbjuWRKQFxpTn9ARSQORr"#,
    ),
    (
        "openssl kdf ARGON2I (PHC)",
        r#"$argon2i$v=19$m=4096,t=3,p=1$90pSTTHUFjYJMmbm4k5DxQ$UtF6BdxtqOfh8UJinCcsThDkZAeE/wquPav6SVeojWU"#,
    ),
    (
        "openssl kdf ARGON2ID m=8192,t=1 (PHC, autres paramètres)",
        r#"$argon2id$v=19$m=8192,t=1,p=1$UUCJdpuXLqblty90wP9b/A$h0lDlsoZVO8UArUEZtVcWl5UQ0QVv5+EYcJ/k0jVIww"#,
    ),
];

/// Valeurs qui ne doivent JAMAIS vérifier, même avec le bon mot de passe.
const NEVER: &[(&str, &str)] = &[
    ("mot de passe en clair, sans schéma", PW),
    (
        "{CLEARTEXT} : jamais de comparaison en clair",
        "{CLEARTEXT}Mïgration-42!",
    ),
    ("schéma inconnu", "{XYZ}Mïgration-42!"),
    ("{MD5} non pris en charge", "{MD5}X03MO1qnZdYdgyfeuILPmQ=="),
    ("chaîne vide", ""),
    (
        "{SSHA} tronqué (condensat incomplet)",
        "{SSHA}1mcrTIeiooqjJJnSYqjw",
    ),
    ("{SHA} illisible (base64 invalide)", "{SHA}@@@@"),
    (
        "{PBKDF2-SHA256} sans dk",
        "{PBKDF2-SHA256}10000$PU8L7cZ5rhxix503VozDLQ",
    ),
    (
        "{PBKDF2-SHA256} dk de mauvaise taille",
        "{PBKDF2-SHA256}10000$PU8L7cZ5rhxix503VozDLQ$kKwATJy1CMjP3",
    ),
    (
        "{PBKDF2-SHA256} itérations hors bornes",
        "{PBKDF2-SHA256}4000000000$PU8L7cZ5rhxix503VozDLQ$kKwATJy1CMjP3/78K4DCJlnKCkCgqFouGZhvFInMwls",
    ),
    (
        "{PBKDF2} OpenDJ sans sel",
        "{PBKDF2}10000:vg+KGZ0ug9UgK5a8Vrpo57T0bPg=",
    ),
    ("bcrypt tronqué", "$2b$05$9Pq5cbli4RFvBfuE4TrXsO"),
    (
        "$2x$ (variante boguée) refusée",
        "$2x$05$9Pq5cbli4RFvBfuE4TrXsO/Q/KZn/VBc9tdQcyOrD6cNGuSs3ceGu",
    ),
    (
        "bcrypt de coût hors bornes",
        "$2b$25$9Pq5cbli4RFvBfuE4TrXsO/Q/KZn/VBc9tdQcyOrD6cNGuSs3ceGu",
    ),
    (
        "{CRYPT} md5-crypt $1$ non pris en charge",
        "{CRYPT}$1$abcdefgh$4Y3BKPEgMmjJ9VcO/vGJm/",
    ),
    (
        "{CRYPT} sha-crypt à empreinte tronquée",
        "{CRYPT}$5$VpWr3D4nix02RNAy$XIs6nplpXwfcGO9QAenD26P5f6U7oHoU",
    ),
    ("PHC argon2 illisible", "$argon2id$v=19$m=x,t=2,p=1$abc$def"),
    (
        "PHC argon2 hors bornes (m = 4 Gio)",
        "$argon2id$v=19$m=4194304,t=2,p=1$90pSTTHUFjYJMmbm4k5DxQ$UtF6BdxtqOfh8UJinCcsThDkZAeE/wquPav6SVeojWU",
    ),
];

/// KDF léger (m = 64 Kio, t = 1) : les tests de schémas portent sur la
/// logique, pas sur le coût.
fn light() -> Kdf {
    Kdf::new(KdfParams {
        m_kib: 64,
        t: 1,
        p: 1,
        max_parallel: 4,
    })
    .unwrap()
}

#[tokio::test]
async fn chaque_schema_herite_verifie_et_demande_un_rehachage() {
    let kdf = light();
    for (label, stored) in VECTORS {
        assert_eq!(
            kdf.verify(Some(stored), PW).await,
            Verification {
                ok: true,
                needs_rehash: true
            },
            "bon mot de passe : {label}"
        );
        assert_eq!(
            kdf.verify(Some(stored), NEAR_MISS).await,
            Verification::default(),
            "mot de passe voisin : {label}"
        );
        assert_eq!(
            kdf.verify(Some(stored), "").await,
            Verification::default(),
            "mot de passe vide : {label}"
        );
    }
}

#[tokio::test]
async fn le_nom_de_schema_est_insensible_a_la_casse() {
    let kdf = light();
    for stored in [
        r#"{ssha}1mcrTIeiooqjJJnSYqjw68wxNeOFnhYw"#,
        r#"{pbkdf2-sha256}10000$PU8L7cZ5rhxix503VozDLQ$kKwATJy1CMjP3/78K4DCJlnKCkCgqFouGZhvFInMwls"#,
        r#"{crypt}$5$VpWr3D4nix02RNAy$XIs6nplpXwfcGO9QAenD26P5f6U7oHoUTAScZWIQwc/"#,
    ] {
        assert!(kdf.verify(Some(stored), PW).await.ok, "{stored}");
    }
}

#[tokio::test]
async fn une_valeur_non_reconnue_ne_verifie_jamais() {
    let kdf = light();
    for (label, stored) in NEVER {
        assert_eq!(
            kdf.verify(Some(stored), PW).await,
            Verification::default(),
            "{label}"
        );
    }
    // Compte inconnu ou sans mot de passe.
    assert_eq!(kdf.verify(None, PW).await, Verification::default());
    assert_eq!(kdf.verify(None, "").await, Verification::default());
}

#[tokio::test]
async fn hash_produit_de_l_argon2id_aux_parametres_courants() {
    let kdf = light();
    let stored = kdf.hash(PW).await.unwrap();
    assert!(
        stored.starts_with("$argon2id$v=19$m=64,t=1,p=1$"),
        "PHC argon2id aux paramètres du KDF : {stored}"
    );
    // Aux paramètres courants : vérifie, sans re-hachage.
    assert_eq!(
        kdf.verify(Some(&stored), PW).await,
        Verification {
            ok: true,
            needs_rehash: false
        }
    );
    assert_eq!(
        kdf.verify(Some(&stored), NEAR_MISS).await,
        Verification::default()
    );
    // Deux hachages du même mot de passe diffèrent (sel aléatoire).
    assert_ne!(stored, kdf.hash(PW).await.unwrap());

    // Les paramètres changent (m, puis t, puis p) : l'ancien hash vérifie
    // toujours, et demande un re-hachage.
    for params in [
        KdfParams {
            m_kib: 128,
            ..kdf.params()
        },
        KdfParams {
            t: 2,
            ..kdf.params()
        },
        KdfParams {
            m_kib: 128,
            p: 2,
            ..kdf.params()
        },
    ] {
        let newer = Kdf::new(params).unwrap();
        assert_eq!(
            newer.verify(Some(&stored), PW).await,
            Verification {
                ok: true,
                needs_rehash: true
            },
            "{params:?}"
        );
    }
}

#[tokio::test]
async fn exactement_un_calcul_couteux_par_verification_quel_que_soit_le_cas() {
    let kdf = light();
    let own = kdf.hash(PW).await.unwrap();
    assert_eq!(kdf.stats().hashes, 1);
    let mut cases: Vec<(&str, Option<String>, &str)> = vec![
        ("compte inconnu ou sans hash", None, PW),
        (
            "hash argon2 courant, bon mot de passe",
            Some(own.clone()),
            PW,
        ),
        ("hash argon2 courant, mauvais", Some(own), NEAR_MISS),
    ];
    for (label, stored) in VECTORS.iter().chain(NEVER) {
        cases.push((label, Some((*stored).to_owned()), PW));
    }
    for (label, stored, plain) in cases {
        let before = kdf.stats().verifications;
        kdf.verify(stored.as_deref(), plain).await;
        assert_eq!(
            kdf.stats().verifications - before,
            1,
            "exactement une vérification : {label}"
        );
    }
    assert_eq!(kdf.stats().hashes, 1, "verify ne hache jamais");
}

#[test]
fn les_verifications_ne_bloquent_pas_le_runtime() {
    // Un SEUL thread de runtime : si un calcul argon2 s'y exécutait, aucune
    // autre tâche ne progresserait pendant sa durée.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        // Coût réel (19 MiB, 4 passes), deux calculs simultanés au plus :
        // les 4 vérifications occupent le pool bloquant plusieurs dizaines
        // de millisecondes.
        let kdf = Kdf::new(KdfParams {
            m_kib: 19_456,
            t: 4,
            p: 1,
            max_parallel: 2,
        })
        .unwrap();
        let stored = kdf.hash(PW).await.unwrap();

        let ticks = Arc::new(AtomicU64::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let ticker = {
            let (ticks, stop) = (Arc::clone(&ticks), Arc::clone(&stop));
            tokio::spawn(async move {
                while !stop.load(Ordering::Relaxed) {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                    ticks.fetch_add(1, Ordering::Relaxed);
                }
            })
        };

        let start = Instant::now();
        let before = kdf.stats().verifications;
        let verifications: Vec<_> = (0..4)
            .map(|i| {
                let (kdf, stored) = (kdf.clone(), stored.clone());
                tokio::spawn(async move {
                    let plain = if i % 2 == 0 { PW } else { NEAR_MISS };
                    kdf.verify(Some(&stored), plain).await
                })
            })
            .collect();
        // Pendant que les 4 vérifications sont en vol, la tâche voisine
        // avance : on l'observe AVANT la fin de la première.
        tokio::time::sleep(Duration::from_millis(5)).await;
        let in_flight = kdf.stats().verifications - before;
        let ticks_in_flight = ticks.load(Ordering::Relaxed);
        let mut results = Vec::new();
        for v in verifications {
            results.push(v.await.unwrap());
        }
        let elapsed = start.elapsed();
        stop.store(true, Ordering::Relaxed);
        ticker.await.unwrap();
        let total_ticks = ticks.load(Ordering::Relaxed);

        assert_eq!(
            results.iter().filter(|v| v.ok).count(),
            2,
            "résultats corrects"
        );
        assert!(
            in_flight <= 2,
            "au plus max_parallel calculs démarrés : {in_flight}"
        );
        assert!(
            ticks_in_flight >= 1,
            "la tâche voisine progresse pendant les vérifications"
        );
        // Bloquant, le runtime n'aurait servi la tâche voisine qu'entre deux
        // calculs (≤ 4 tics) ; ici elle tique pendant toute la durée.
        assert!(
            total_ticks >= 10 && total_ticks as u128 >= elapsed.as_millis() / 10,
            "{total_ticks} tics en {elapsed:?} : le runtime n'a pas été bloqué"
        );
    });
}
