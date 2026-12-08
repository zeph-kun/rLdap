//! Verrouillage du bind (A3, revu en P1 « sécurité du bind ») : après
//! trop d'échecs dans une fenêtre glissante, un compte est verrouillé
//! pour `lockout` secondes.
//!
//! Contrat (`LDAP_BIND_LOCKOUT_MAX` / `_MAX_GLOBAL` / `_WINDOW_SECS` /
//! `_SECONDS`) :
//!
//! - **clé de compte normalisée** : le DN rendu en minuscules, noms ET
//!   valeurs (règle `caseIgnoreMatch`, [`Dn::normalized`]). Le bind
//!   compare `lower(userName)` : `uid=Alice` et `uid=alice` sont le même
//!   compte, donc le même compteur (avant P1, chaque variante de casse
//!   avait ses propres essais — 32 variantes pour `alice`, mesuré) ;
//! - **deux paliers** :
//!   - par couple (compte, source) : `max` échecs (défaut 5) verrouillent
//!     ce compte **depuis cette source seulement**. Une IP hostile ne
//!     peut plus verrouiller le vrai utilisateur qui se connecte depuis
//!     ailleurs ;
//!   - par compte, toutes sources confondues : `max_global` échecs
//!     (défaut 50) verrouillent le compte **pour toutes les sources**.
//!     Borne la devinette distribuée (un botnet a une IP par essai) ;
//! - **source** : l'IPv4 exacte ; l'IPv6 par préfixe /64 (un hôte IPv6
//!   dispose couramment d'un /64 entier et en changerait à chaque essai) ;
//!   une IPv4 mappée (`::ffff:a.b.c.d`) compte comme l'IPv4 ;
//! - pendant le verrou, la vue répond `invalidCredentials` IDENTIQUE à
//!   un échec ordinaire (le verrou n'est pas divulgué) et ne sollicite
//!   NI argon2 NI la base : le CPU est la cible protégée ;
//! - un bind réussi remet à zéro le compteur (compte, source) ; il ne
//!   touche PAS au compteur global (sinon le vrai utilisateur, en se
//!   connectant, rendrait son budget à l'attaquant distribué). Les
//!   verrous expirent tout seuls.
//!
//! `max == 0` désactive tout le verrouillage (contrat A3 inchangé) ;
//! `max_global == 0` désactive seulement le palier global.
//!
//! Bornes mémoire : au plus [`MAX_TRACKED`] entrées (comptes + couples
//! compte/source) ; chaque entrée garde au plus `max` (ou `max_global`)
//! instants. Table pleine : balayage des entrées mortes (au plus une
//! fois par [`SWEEP_INTERVAL`]) ; si elle déborde encore, les NOUVELLES
//! entrées ne sont pas suivies (fail open pour elles — le service reste
//! debout, les comptes déjà suivis et verrouillés le restent).
//!
//! Limite documentée (SPEC.md) : l'état est PAR INSTANCE ; en
//! multi-instance, les budgets sont multipliés par le nombre d'instances.
//! Derrière un répartiteur sans PROXY protocol, toutes les connexions ont
//! la même source : le palier par source se confond alors avec le palier
//! par compte.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

#[cfg(doc)]
use crate::dn::Dn;

/// Plafond des entrées suivies (comptes + couples compte/source).
const MAX_TRACKED: usize = 65_536;

/// Intervalle minimal entre deux balayages d'une table pleine : sans lui,
/// une table saturée de verrous actifs ferait un parcours complet à
/// chaque échec.
const SWEEP_INTERVAL: Duration = Duration::from_secs(1);

/// Palier qui vient de déclencher un verrou (journal et métriques).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LockScope {
    /// Couple (compte, source) : `max` échecs depuis cette source.
    Source,
    /// Compte, toutes sources confondues : `max_global` échecs.
    Account,
}

/// Compteur de verrouillage partagé par toutes les sessions (l'état vit
/// dans `App`, un par serveur).
pub(crate) struct BindLockout {
    /// Échecs tolérés par (compte, source) ; 0 = verrouillage désactivé.
    max: usize,
    /// Échecs tolérés par compte, toutes sources ; 0 = palier désactivé.
    max_global: usize,
    /// Fenêtre glissante des échecs.
    window: Duration,
    /// Durée du verrou une fois déclenché.
    lockout: Duration,
    inner: Mutex<Table>,
}

/// L'état complet, sous un seul mutex : un compte porte son palier
/// global et ses sources. Recherche par `&str` (aucune allocation pour
/// tester ou remettre à zéro).
#[derive(Default)]
struct Table {
    accounts: HashMap<String, Account>,
    /// Entrées suivies : comptes + couples (compte, source).
    tracked: usize,
    last_sweep: Option<Instant>,
}

#[derive(Default)]
struct Account {
    global: Failures,
    sources: HashMap<IpAddr, Failures>,
}

/// Échecs d'une clé : instants dans la fenêtre (au plus le seuil) et
/// l'échéance éventuelle du verrou.
#[derive(Debug, Default)]
struct Failures {
    stamps: Vec<Instant>,
    locked_until: Option<Instant>,
}

impl Failures {
    fn locked(&self, now: Instant) -> bool {
        self.locked_until.is_some_and(|until| until > now)
    }

    /// Morte : ni verrou actif, ni échec dans la fenêtre.
    fn dead(&self, now: Instant, window: Duration) -> bool {
        if self.locked(now) {
            return false;
        }
        match now.checked_sub(window) {
            Some(cutoff) => self.stamps.iter().all(|t| *t <= cutoff),
            None => self.stamps.is_empty(),
        }
    }

    /// Enregistre un échec ; `true` si le seuil est atteint (verrou posé).
    fn fail(&mut self, now: Instant, window: Duration, max: usize, lockout: Duration) -> bool {
        if self.locked_until.is_some_and(|until| until <= now) {
            self.locked_until = None; // verrou expiré : on repart de zéro
        }
        // Fenêtre plus longue que l'uptime (checked_sub = None) : tout
        // compte ; sinon seuls les instants récents sont retenus.
        if let Some(cutoff) = now.checked_sub(window) {
            self.stamps.retain(|t| *t > cutoff);
        }
        self.stamps.push(now);
        if self.stamps.len() >= max {
            self.stamps.clear(); // seul `locked_until` compte désormais
            self.locked_until = Some(now + lockout);
            return true;
        }
        false
    }
}

/// Clé de source : l'IPv4 exacte, l'IPv6 réduite à son /64, l'IPv4
/// mappée ramenée à l'IPv4.
pub(crate) fn source_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => {
                let s = v6.segments();
                IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
            }
        },
    }
}

impl BindLockout {
    pub(crate) fn new(max: u32, max_global: u32, window_secs: u64, lockout_secs: u64) -> Self {
        Self {
            max: max as usize,
            max_global: max_global as usize,
            window: Duration::from_secs(window_secs),
            lockout: Duration::from_secs(lockout_secs),
            inner: Mutex::new(Table::default()),
        }
    }

    /// Garde sur le mutex, insensible à un empoisonnement (un panic dans
    /// une autre session ne doit pas empêcher le serveur de binder).
    fn lock(&self) -> MutexGuard<'_, Table> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Le compte est-il verrouillé pour cette source (verrou du couple)
    /// ou pour toutes (verrou global) ? Aucune allocation.
    pub(crate) fn is_locked(&self, account: &str, ip: IpAddr) -> bool {
        if self.max == 0 {
            return false;
        }
        let now = Instant::now();
        let table = self.lock();
        let Some(acc) = table.accounts.get(account) else {
            return false;
        };
        acc.global.locked(now)
            || acc
                .sources
                .get(&source_key(ip))
                .is_some_and(|f| f.locked(now))
    }

    /// Enregistre un échec de vérification pour (compte, source) : les
    /// deux paliers comptent. Retourne le palier qui vient de verrouiller
    /// (global en priorité), pour le journal et les métriques.
    pub(crate) fn record_failure(&self, account: &str, ip: IpAddr) -> Option<LockScope> {
        if self.max == 0 {
            return None;
        }
        let now = Instant::now();
        let ip = source_key(ip);
        let mut table = self.lock();
        let table = &mut *table;
        let known_account = table.accounts.contains_key(account);
        let known_source = known_account && table.accounts[account].sources.contains_key(&ip);
        let new_entries = usize::from(!known_account) + usize::from(!known_source);
        if new_entries > 0 && table.tracked + new_entries > MAX_TRACKED {
            self.sweep(table, now);
            if table.tracked + new_entries > MAX_TRACKED {
                // Fail open pour cette nouvelle entrée ; un compte déjà
                // suivi garde au moins son palier global.
                if !known_account {
                    return None;
                }
                let acc = table.accounts.get_mut(account).expect("compte suivi");
                return self.fail_global(acc, now);
            }
        }
        table.tracked += new_entries;
        let acc = table.accounts.entry(account.to_owned()).or_default();
        let source =
            acc.sources
                .entry(ip)
                .or_default()
                .fail(now, self.window, self.max, self.lockout);
        let global = self.fail_global(acc, now);
        global.or(source.then_some(LockScope::Source))
    }

    /// Palier global d'un compte (désactivé si `max_global == 0`).
    fn fail_global(&self, acc: &mut Account, now: Instant) -> Option<LockScope> {
        if self.max_global == 0 {
            return None;
        }
        acc.global
            .fail(now, self.window, self.max_global, self.lockout)
            .then_some(LockScope::Account)
    }

    /// Bind réussi : le compteur (compte, source) repart à zéro. Le
    /// palier global n'est pas touché (voir le module). Aucune
    /// allocation.
    pub(crate) fn record_success(&self, account: &str, ip: IpAddr) {
        if self.max == 0 {
            return;
        }
        let mut table = self.lock();
        let table = &mut *table;
        let Some(acc) = table.accounts.get_mut(account) else {
            return;
        };
        if acc.sources.remove(&source_key(ip)).is_some() {
            table.tracked -= 1;
        }
        if acc.sources.is_empty()
            && acc.global.stamps.is_empty()
            && acc.global.locked_until.is_none()
        {
            table.accounts.remove(account);
            table.tracked -= 1;
        }
    }

    /// Retire les entrées mortes (ni verrou actif, ni échec récent), au
    /// plus une fois par [`SWEEP_INTERVAL`].
    fn sweep(&self, table: &mut Table, now: Instant) {
        if table
            .last_sweep
            .is_some_and(|last| now.duration_since(last) < SWEEP_INTERVAL)
        {
            return;
        }
        table.last_sweep = Some(now);
        let window = self.window;
        let mut tracked = 0;
        table.accounts.retain(|_, acc| {
            acc.sources.retain(|_, f| !f.dead(now, window));
            let keep = !acc.sources.is_empty() || !acc.global.dead(now, window);
            if keep {
                tracked += 1 + acc.sources.len();
            }
            keep
        });
        table.tracked = tracked;
    }

    /// Nombre d'entrées suivies (tests de bornes).
    #[cfg(test)]
    fn tracked(&self) -> usize {
        self.lock().tracked
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dn::Dn;

    const A: &str = "uid=alice,ou=people,dc=example,dc=org";

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn la_cle_de_compte_confond_les_variantes_de_casse() {
        let lower = Dn::parse("uid=benchuser1,ou=people,dc=example,dc=org").unwrap();
        let mixed = Dn::parse("UID=BenchUser1, OU=People,DC=Example,dc=ORG").unwrap();
        assert_ne!(lower, mixed, "égalité M4 : valeurs exactes");
        assert_eq!(lower.normalized(), mixed.normalized());
        assert_eq!(
            lower.normalized(),
            "uid=benchuser1,ou=people,dc=example,dc=org"
        );
        // Les échappements restent non ambigus après normalisation.
        let escaped = Dn::parse(r"uid=A\,B,ou=people,dc=example,dc=org").unwrap();
        assert_eq!(
            escaped.normalized(),
            r"uid=a\,b,ou=people,dc=example,dc=org"
        );
    }

    #[test]
    fn une_ip_ne_verrouille_pas_l_autre_sous_le_seuil_global() {
        let lock = BindLockout::new(3, 50, 60, 300);
        let hostile = ip("203.0.113.7");
        let legit = ip("198.51.100.20");
        assert_eq!(lock.record_failure(A, hostile), None);
        assert_eq!(lock.record_failure(A, hostile), None);
        assert_eq!(lock.record_failure(A, hostile), Some(LockScope::Source));
        assert!(
            lock.is_locked(A, hostile),
            "la source hostile est verrouillée"
        );
        assert!(
            !lock.is_locked(A, legit),
            "le vrai utilisateur, ailleurs, ne l'est pas"
        );
        // D'autres échecs hostiles (pendant le verrou, la vue ne les
        // compte plus — on les simule tout de même) ne débordent pas.
        assert!(!lock.is_locked("uid=bob,ou=people,dc=example,dc=org", hostile));
    }

    #[test]
    fn le_seuil_global_verrouille_toutes_les_ip() {
        let lock = BindLockout::new(5, 4, 60, 300);
        // Quatre IP distinctes, un échec chacune : aucune n'atteint le
        // seuil par source, le quatrième échec atteint le seuil global.
        for i in 1..=3 {
            assert_eq!(lock.record_failure(A, ip(&format!("192.0.2.{i}"))), None);
        }
        assert_eq!(
            lock.record_failure(A, ip("192.0.2.4")),
            Some(LockScope::Account)
        );
        for other in ["192.0.2.1", "192.0.2.99", "2001:db8::1", "10.0.0.1"] {
            assert!(lock.is_locked(A, ip(other)), "{other} verrouillée");
        }
        // Un bind réussi d'une source ne lève pas le verrou global.
        lock.record_success(A, ip("10.0.0.1"));
        assert!(lock.is_locked(A, ip("10.0.0.1")));
        // Un autre compte n'est pas touché.
        assert!(!lock.is_locked("uid=bob,ou=people,dc=example,dc=org", ip("192.0.2.1")));
    }

    #[test]
    fn un_succes_remet_a_zero_le_couple_pas_le_global() {
        let lock = BindLockout::new(3, 5, 60, 300);
        let src = ip("192.0.2.1");
        lock.record_failure(A, src);
        lock.record_failure(A, src);
        lock.record_success(A, src);
        // Couple remis à zéro : deux nouveaux échecs ne verrouillent pas…
        assert_eq!(lock.record_failure(A, src), None);
        assert_eq!(lock.record_failure(A, src), None);
        assert!(!lock.is_locked(A, src));
        // … mais le global a compté les quatre : le cinquième verrouille
        // le compte partout.
        assert_eq!(lock.record_failure(A, src), Some(LockScope::Account));
        assert!(lock.is_locked(A, ip("198.51.100.1")));
    }

    #[test]
    fn ipv6_par_prefixe_64_et_ipv4_mappee() {
        let lock = BindLockout::new(2, 0, 60, 300);
        lock.record_failure(A, ip("2001:db8:1:2::1"));
        assert_eq!(
            lock.record_failure(A, ip("2001:db8:1:2:ffff::9")),
            Some(LockScope::Source),
            "même /64 : même source"
        );
        assert!(lock.is_locked(A, ip("2001:db8:1:2::abcd")));
        assert!(!lock.is_locked(A, ip("2001:db8:1:3::1")), "autre /64");

        lock.record_failure(A, ip("192.0.2.5"));
        lock.record_failure(A, ip("::ffff:192.0.2.5"));
        assert!(lock.is_locked(A, ip("192.0.2.5")), "IPv4 mappée = IPv4");
    }

    #[test]
    fn max_nul_desactive_tout_et_max_global_nul_le_palier_global() {
        let off = BindLockout::new(0, 1, 60, 300);
        for _ in 0..10 {
            assert_eq!(off.record_failure(A, ip("192.0.2.1")), None);
        }
        assert!(!off.is_locked(A, ip("192.0.2.1")));
        assert_eq!(off.tracked(), 0, "rien n'est suivi");

        let no_global = BindLockout::new(2, 0, 60, 300);
        for i in 1..=20 {
            assert_ne!(
                no_global.record_failure(A, ip(&format!("192.0.2.{i}"))),
                Some(LockScope::Account)
            );
        }
        assert!(!no_global.is_locked(A, ip("192.0.2.200")));
    }

    #[test]
    fn le_verrou_expire_et_le_compteur_repart() {
        let lock = BindLockout::new(1, 0, 60, 0); // verrou de 0 s
        let src = ip("192.0.2.1");
        assert_eq!(lock.record_failure(A, src), Some(LockScope::Source));
        assert!(!lock.is_locked(A, src), "verrou de 0 s déjà expiré");
        assert_eq!(lock.record_failure(A, src), Some(LockScope::Source));
    }

    #[test]
    fn la_table_reste_bornee() {
        let lock = BindLockout::new(5, 50, 60, 300);
        // Bombardement de comptes distincts depuis des sources distinctes :
        // chaque échec crée deux entrées (compte + couple).
        for i in 0..(MAX_TRACKED / 2 + 1000) {
            let account = format!("uid=u{i},ou=people,dc=example,dc=org");
            let src = IpAddr::V4(std::net::Ipv4Addr::from(i as u32));
            lock.record_failure(&account, src);
        }
        assert!(lock.tracked() <= MAX_TRACKED, "{}", lock.tracked());
        // Un compte déjà suivi continue de compter (palier global) même
        // quand la table déborde.
        let first = "uid=u0,ou=people,dc=example,dc=org";
        for k in 0..60 {
            lock.record_failure(first, IpAddr::V4(std::net::Ipv4Addr::new(10, 9, 0, k)));
        }
        assert!(lock.is_locked(first, ip("10.10.10.10")));
        assert!(lock.tracked() <= MAX_TRACKED);
    }
}
