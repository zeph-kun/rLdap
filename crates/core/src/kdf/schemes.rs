//! Schémas de mots de passe reconnus EN VÉRIFICATION (A2), pour migrer
//! depuis OpenLDAP, OpenDJ ou IBM SDS sans réinitialiser les comptes.
//!
//! | Valeur stockée | Origine | Calcul |
//! |---|---|---|
//! | `$argon2id$…`, `$argon2i$…`, `$argon2d$…` (PHC) | ce serveur, libargon2 | argon2 |
//! | `{ARGON2}$argon2id$…` | module `argon2` d'OpenLDAP | argon2 |
//! | `{SHA}`, `{SHA256}`, `{SHA384}`, `{SHA512}` | OpenLDAP (`pw-sha2`), OpenDJ, IBM SDS | `base64(H(pw))` |
//! | `{SSHA}`, `{SSHA256}`, `{SSHA384}`, `{SSHA512}` | idem | `base64(H(pw ‖ sel) ‖ sel)` |
//! | `{PBKDF2}`, `{PBKDF2-SHA1}`, `{PBKDF2-SHA256}`, `{PBKDF2-SHA512}` | OpenLDAP `pw-pbkdf2` | `itér$ab64(sel)$ab64(dk)` |
//! | `{PBKDF2}`, `{PBKDF2-HMAC-SHA256}`, `{PBKDF2-HMAC-SHA512}` | OpenDJ | `itér:base64(dk ‖ sel)` |
//! | `$2a$`, `$2b$`, `$2y$`, `{BCRYPT}$2a$…`, `{CRYPT}$2b$…` | OpenDJ, libxcrypt | bcrypt |
//! | `{CRYPT}$5$…`, `{CRYPT}$6$…` (et sans préfixe) | crypt(3) sha-crypt | SHA-256/512-crypt |
//!
//! Formats relevés dans les sources : OpenLDAP
//! `contrib/slapd-modules/passwd/{sha2,pbkdf2,argon2}` (l'« adapted
//! base64 » d'OpenLDAP remplace `+` par `.` et omet le `=` final ; sel de
//! 16 octets, dk de la taille du condensat) et OpenDJ
//! `AbstractPBKDF2PasswordStorageScheme` (`itérations:base64(dk ‖ sel)`,
//! sel de 8 octets, condensat de 20/32/64 octets). Le nom de schéma est
//! insensible à la casse, comme dans slapd.
//!
//! Toute comparaison d'empreinte se fait en temps constant (`subtle`). Une
//! valeur sans schéma reconnu, ou mal formée, est [`Stored::Unknown`] :
//! elle ne vérifie jamais, et le KDF fait alors son calcul factice.
//!
//! Bornes de coût : les hashs stockés sont des données d'import ; un coût
//! absurde (PBKDF2 à 4 milliards d'itérations) immobiliserait un emplacement
//! du pool pendant des heures. Au-delà des bornes ci-dessous, la valeur est
//! traitée comme illisible (échec fermé).

use base64::Engine;
use base64::alphabet;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};
use subtle::ConstantTimeEq;

/// Itérations PBKDF2 et tours sha-crypt au plus (OpenDJ : 10 000 par
/// défaut ; OWASP 2023 : 600 000 pour PBKDF2-SHA256).
const MAX_ITERATIONS: u32 = 10_000_000;
/// Coût bcrypt au plus (2^20 tours, ~1 min) ; usage réel : 10 à 14.
const MAX_BCRYPT_COST: u32 = 20;
/// Bornes argon2 d'un hash STOCKÉ : 1 Gio, 100 passes, 64 voies.
const MAX_ARGON2_M_KIB: u32 = 1024 * 1024;
const MAX_ARGON2_T: u32 = 100;
const MAX_ARGON2_P: u32 = 64;

/// Base64 standard tolérant : padding facultatif, bits de queue ignorés
/// (les outils historiques ne sont pas tous canoniques).
const B64: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new()
        .with_decode_padding_mode(DecodePaddingMode::Indifferent)
        .with_decode_allow_trailing_bits(true),
);

/// Valeur stockée, classée par coût de vérification.
pub(super) enum Stored<'a> {
    /// Chaîne PHC argon2 ; `prefixed` = forme `{ARGON2}` d'OpenLDAP.
    Argon2 { phc: &'a str, prefixed: bool },
    /// KDF hérité lent (bcrypt, PBKDF2, sha-crypt) : c'est LE calcul coûteux.
    Slow(Slow),
    /// Empreinte rapide (SHA-1/SHA-2) : le KDF y ajoute le calcul factice.
    Fast(Fast),
    /// Absent, inconnu ou mal formé : ne vérifie jamais.
    Unknown,
}

#[derive(Clone, Copy)]
pub(super) enum Alg {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl Alg {
    fn len(self) -> usize {
        match self {
            Alg::Sha1 => 20,
            Alg::Sha256 => 32,
            Alg::Sha384 => 48,
            Alg::Sha512 => 64,
        }
    }

    /// `H(pw ‖ sel)`.
    fn digest(self, plain: &[u8], salt: &[u8]) -> Vec<u8> {
        fn run<D: Digest>(plain: &[u8], salt: &[u8]) -> Vec<u8> {
            let mut h = D::new();
            h.update(plain);
            h.update(salt);
            h.finalize().to_vec()
        }
        match self {
            Alg::Sha1 => run::<Sha1>(plain, salt),
            Alg::Sha256 => run::<Sha256>(plain, salt),
            Alg::Sha384 => run::<Sha384>(plain, salt),
            Alg::Sha512 => run::<Sha512>(plain, salt),
        }
    }

    /// PBKDF2-HMAC-`H` de `out.len()` octets.
    fn pbkdf2(self, plain: &[u8], salt: &[u8], iterations: u32, out: &mut [u8]) {
        match self {
            Alg::Sha1 => pbkdf2::pbkdf2_hmac::<Sha1>(plain, salt, iterations, out),
            Alg::Sha256 => pbkdf2::pbkdf2_hmac::<Sha256>(plain, salt, iterations, out),
            Alg::Sha384 => pbkdf2::pbkdf2_hmac::<Sha384>(plain, salt, iterations, out),
            Alg::Sha512 => pbkdf2::pbkdf2_hmac::<Sha512>(plain, salt, iterations, out),
        }
    }
}

/// `{SHA*}` / `{SSHA*}` décodé : condensat attendu et sel (vide si non salé).
pub(super) struct Fast {
    alg: Alg,
    expected: Vec<u8>,
    salt: Vec<u8>,
}

impl Fast {
    pub(super) fn verify(&self, plain: &[u8]) -> bool {
        self.alg
            .digest(plain, &self.salt)
            .ct_eq(&self.expected)
            .into()
    }
}

pub(super) enum Slow {
    Pbkdf2 {
        alg: Alg,
        iterations: u32,
        salt: Vec<u8>,
        expected: Vec<u8>,
    },
    /// Chaîne bcrypt canonique de 60 caractères (`$2b$12$…`).
    Bcrypt(String),
    ShaCrypt {
        sha512: bool,
        rounds: u32,
        salt: String,
        expected: String,
    },
}

impl Slow {
    pub(super) fn verify(&self, plain: &[u8]) -> bool {
        match self {
            Slow::Pbkdf2 {
                alg,
                iterations,
                salt,
                expected,
            } => {
                let mut out = vec![0u8; expected.len()];
                alg.pbkdf2(plain, salt, *iterations, &mut out);
                out.ct_eq(expected).into()
            }
            // Le crate compare en temps constant (`subtle`) et tronque à
            // 72 octets, comme toutes les implémentations bcrypt.
            Slow::Bcrypt(hash) => bcrypt::verify(plain, hash).unwrap_or(false),
            Slow::ShaCrypt {
                sha512,
                rounds,
                salt,
                expected,
            } => {
                let rounds = *rounds as usize;
                let computed = if *sha512 {
                    sha_crypt::Sha512Params::new(rounds)
                        .ok()
                        .and_then(|p| sha_crypt::sha512_crypt_b64(plain, salt.as_bytes(), &p).ok())
                } else {
                    sha_crypt::Sha256Params::new(rounds)
                        .ok()
                        .and_then(|p| sha_crypt::sha256_crypt_b64(plain, salt.as_bytes(), &p).ok())
                };
                computed.is_some_and(|c| c.as_bytes().ct_eq(expected.as_bytes()).into())
            }
        }
    }
}

/// Bornes d'un hash argon2 STOCKÉ (voir la doc du module).
pub(super) fn argon2_within_bounds(params: &argon2::Params) -> bool {
    params.m_cost() <= MAX_ARGON2_M_KIB
        && params.t_cost() <= MAX_ARGON2_T
        && params.p_cost() <= MAX_ARGON2_P
}

/// Classe une valeur stockée. Ne calcule rien : le coût est payé par
/// l'appelant, sur le pool bloquant.
pub(super) fn parse(stored: &str) -> Stored<'_> {
    parse_inner(stored).unwrap_or(Stored::Unknown)
}

fn parse_inner(stored: &str) -> Option<Stored<'_>> {
    if stored.starts_with("$argon2") {
        return Some(Stored::Argon2 {
            phc: stored,
            prefixed: false,
        });
    }
    if stored.starts_with("$2") {
        return bcrypt_of(stored);
    }
    if stored.starts_with("$5$") || stored.starts_with("$6$") {
        return sha_crypt_of(stored);
    }
    // `{SCHÉMA}reste` : nom insensible à la casse, comme slapd.
    let rest = stored.strip_prefix('{')?;
    let (scheme, body) = rest.split_once('}')?;
    let scheme = scheme.to_ascii_uppercase();
    let fast = |alg: Alg, salted: bool| fast_of(alg, salted, body);
    match scheme.as_str() {
        "SHA" => fast(Alg::Sha1, false),
        "SSHA" => fast(Alg::Sha1, true),
        "SHA256" => fast(Alg::Sha256, false),
        "SSHA256" => fast(Alg::Sha256, true),
        "SHA384" => fast(Alg::Sha384, false),
        "SSHA384" => fast(Alg::Sha384, true),
        "SHA512" => fast(Alg::Sha512, false),
        "SSHA512" => fast(Alg::Sha512, true),
        // `{PBKDF2}` existe chez les deux : OpenLDAP sépare par `$`,
        // OpenDJ par `:` (toujours PBKDF2-HMAC-SHA1).
        "PBKDF2" if body.contains('$') => pbkdf2_openldap(Alg::Sha1, body),
        "PBKDF2" => pbkdf2_opendj(Alg::Sha1, body),
        "PBKDF2-SHA1" => pbkdf2_openldap(Alg::Sha1, body),
        "PBKDF2-SHA256" => pbkdf2_openldap(Alg::Sha256, body),
        "PBKDF2-SHA512" => pbkdf2_openldap(Alg::Sha512, body),
        "PBKDF2-HMAC-SHA256" => pbkdf2_opendj(Alg::Sha256, body),
        "PBKDF2-HMAC-SHA512" => pbkdf2_opendj(Alg::Sha512, body),
        "BCRYPT" => bcrypt_of(body),
        "CRYPT" if body.starts_with("$2") => bcrypt_of(body),
        "CRYPT" if body.starts_with("$5$") || body.starts_with("$6$") => sha_crypt_of(body),
        "ARGON2" if body.starts_with("$argon2") => Some(Stored::Argon2 {
            phc: body,
            prefixed: true,
        }),
        // {CLEARTEXT}, {MD5}, {SMD5}, {CRYPT} DES/MD5/yescrypt, {AES}
        // réversible d'IBM SDS… : non pris en charge, jamais vérifiés.
        _ => None,
    }
}

fn fast_of(alg: Alg, salted: bool, body: &str) -> Option<Stored<'static>> {
    let mut raw = B64.decode(body.trim()).ok()?;
    let ok_len = if salted {
        raw.len() > alg.len()
    } else {
        raw.len() == alg.len()
    };
    if !ok_len {
        return None;
    }
    let salt = raw.split_off(alg.len());
    Some(Stored::Fast(Fast {
        alg,
        expected: raw,
        salt,
    }))
}

fn iterations_of(text: &str) -> Option<u32> {
    let n: u32 = text.parse().ok()?;
    (1..=MAX_ITERATIONS).contains(&n).then_some(n)
}

/// OpenLDAP `pw-pbkdf2` : `itérations$ab64(sel)$ab64(dk)`, où l'« adapted
/// base64 » remplace `+` par `.` et omet le padding. Le dk a exactement la
/// taille du condensat (comme le module, qui refuse toute autre taille).
fn pbkdf2_openldap(alg: Alg, body: &str) -> Option<Stored<'static>> {
    let mut parts = body.split('$');
    let iterations = iterations_of(parts.next()?)?;
    let salt = ab64_decode(parts.next()?)?;
    let expected = ab64_decode(parts.next()?)?;
    if parts.next().is_some() || salt.is_empty() || expected.len() != alg.len() {
        return None;
    }
    Some(Stored::Slow(Slow::Pbkdf2 {
        alg,
        iterations,
        salt,
        expected,
    }))
}

fn ab64_decode(text: &str) -> Option<Vec<u8>> {
    B64.decode(text.replace('.', "+")).ok()
}

/// OpenDJ : `itérations:base64(dk ‖ sel)`, dk de la taille du condensat.
fn pbkdf2_opendj(alg: Alg, body: &str) -> Option<Stored<'static>> {
    let (iterations, b64) = body.split_once(':')?;
    let iterations = iterations_of(iterations)?;
    let mut expected = B64.decode(b64.trim()).ok()?;
    if expected.len() <= alg.len() {
        return None;
    }
    let salt = expected.split_off(alg.len());
    Some(Stored::Slow(Slow::Pbkdf2 {
        alg,
        iterations,
        salt,
        expected,
    }))
}

/// bcrypt `$2a$`, `$2b$`, `$2y$` (sémantique identique pour des mots de
/// passe de moins de 255 octets ; `$2x$`, la variante boguée, est refusée).
fn bcrypt_of(text: &str) -> Option<Stored<'static>> {
    let version = text.get(..4)?;
    if !matches!(version, "$2a$" | "$2b$" | "$2y$") || text.len() != 60 || !text.is_ascii() {
        return None;
    }
    let cost: u32 = text.get(4..6)?.parse().ok()?;
    if !(4..=MAX_BCRYPT_COST).contains(&cost) || text.as_bytes()[6] != b'$' {
        return None;
    }
    Some(Stored::Slow(Slow::Bcrypt(text.to_owned())))
}

/// crypt(3) sha-crypt : `$5$` (SHA-256) ou `$6$` (SHA-512),
/// `[rounds=N$]sel$empreinte`. Sel de 16 caractères au plus (au-delà,
/// tronqué par l'algorithme) ; tours ramenés dans [1 000, 999 999 999]
/// comme le fait la glibc, puis bornés par [`MAX_ITERATIONS`].
fn sha_crypt_of(text: &str) -> Option<Stored<'static>> {
    let sha512 = text.starts_with("$6$");
    let mut fields = text.get(3..)?.split('$');
    let mut first = fields.next()?;
    let mut rounds = 5_000u32;
    if let Some(n) = first.strip_prefix("rounds=") {
        let n: u64 = n.parse().ok()?;
        rounds = n.clamp(1_000, 999_999_999) as u32;
        first = fields.next()?;
    }
    if rounds > MAX_ITERATIONS {
        return None;
    }
    let salt: String = first.chars().take(16).collect();
    let expected = fields.next()?.to_owned();
    let expected_len = if sha512 { 86 } else { 43 };
    if fields.next().is_some() || expected.len() != expected_len {
        return None;
    }
    Some(Stored::Slow(Slow::ShaCrypt {
        sha512,
        rounds,
        salt,
        expected,
    }))
}
