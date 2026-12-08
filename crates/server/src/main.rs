//! Binaire unique `ldap_scim_server` : sous-commandes `serve` (défaut),
//! `migrate` et `healthcheck` — voir [`ldap_scim_server::cmd`].

use std::process::ExitCode;

/// Allocateur global : mimalloc (feature par défaut), mesuré en A/B sur
/// le banc LDAP (README.md, « Performance du binaire »). Les tests et la
/// bibliothèque gardent l'allocateur système.
#[cfg(feature = "mimalloc")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() -> ExitCode {
    ldap_scim_server::cmd::main(std::env::args().skip(1))
}
