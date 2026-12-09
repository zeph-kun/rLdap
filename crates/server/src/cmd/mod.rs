//! Sous-commandes du binaire `ldap_scim_server`.
//!
//! ```text
//! ldap_scim_server [serve]       sert SCIM + LDAP (défaut, sans argument)
//! ldap_scim_server migrate       applique les migrations puis sort
//! ldap_scim_server healthcheck   sonde /healthz en local, sort 0 ou 1
//! ldap_scim_server import-ldif   importe un export LDIF
//! ```
//!
//! Répartition : une sous-commande = un module qui expose `run`, une
//! variante de [`Command`], une ligne de [`USAGE`]. Une sous-commande à
//! venir (`export-ldif`) prendra la même forme sans toucher aux autres.
//!
//! Codes de sortie : 0 succès, 1 échec, 2 erreur d'usage.

pub mod healthcheck;
pub mod import_ldif;
pub mod migrate;
pub mod serve;

use crate::config::Config;
use std::future::Future;
use std::process::ExitCode;
use std::time::Duration;
use tracing_subscriber::EnvFilter;

/// Code de sortie d'une ligne de commande invalide.
pub const EXIT_USAGE: u8 = 2;

/// Aide affichée par `help` et sur erreur d'usage.
pub const USAGE: &str = "\
Usage : ldap_scim_server [SOUS-COMMANDE]

Sous-commandes :
  serve         Sert les vues SCIM (HTTP) et LDAP (TCP) ; défaut sans argument.
                Applique les migrations en attente au démarrage.
  migrate       Applique les migrations en attente puis sort (job d'init,
                CI). Exige DATABASE_URL, pas les secrets des vues.
  healthcheck   Interroge /healthz en HTTP local (adresse de SCIM_BIND,
                0.0.0.0 devient 127.0.0.1) et sort 0 si 200, 1 sinon.
                Options : --addr HÔTE:PORT, --path /chemin
  import-ldif   Importe un export LDIF (slapcat, ldapsearch -LLL) : utilisateurs,
                groupes, hash de mot de passe hérités, identifiants POSIX.
                Usage : import-ldif [--dry-run] FICHIER|-
                --dry-run traduit sans toucher à la base. Relançable sans
                danger : l'existant est laissé tel quel.
  help          Affiche cette aide.
  version       Affiche la version.

Configuration : fichier TOML LDAP_SCIM_CONFIG puis variables
d'environnement (voir README.md).
";

/// Sous-commande demandée.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Serve,
    Migrate,
    Healthcheck(healthcheck::Options),
    ImportLdif(import_ldif::Options),
    Help,
    Version,
}

/// Analyse les arguments (sans le nom du programme). Aucun argument :
/// `serve`, comme avant l'introduction des sous-commandes.
pub fn parse<I>(args: I) -> Result<Command, String>
where
    I: IntoIterator<Item = String>,
{
    let mut args = args.into_iter();
    let Some(first) = args.next() else {
        return Ok(Command::Serve);
    };
    let command = match first.as_str() {
        "serve" => Command::Serve,
        "migrate" => Command::Migrate,
        "healthcheck" => return healthcheck::Options::parse(args).map(Command::Healthcheck),
        "import-ldif" => return import_ldif::Options::parse(args).map(Command::ImportLdif),
        "help" | "-h" | "--help" => Command::Help,
        "version" | "-V" | "--version" => Command::Version,
        other => return Err(format!("sous-commande inconnue : {other:?}")),
    };
    match args.next() {
        Some(extra) => Err(format!("argument inattendu après {first} : {extra:?}")),
        None => Ok(command),
    }
}

/// Point d'entrée du binaire : analyse, exécute, rend le code de sortie.
pub fn main<I>(args: I) -> ExitCode
where
    I: IntoIterator<Item = String>,
{
    let command = match parse(args) {
        Ok(command) => command,
        Err(err) => {
            eprintln!("ldap_scim_server : {err}\n\n{USAGE}");
            return ExitCode::from(EXIT_USAGE);
        }
    };
    match command {
        Command::Help => {
            print!("{USAGE}");
            ExitCode::SUCCESS
        }
        Command::Version => {
            println!("ldap_scim_server {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        // Synchrone : pas de runtime pour une sonde de quelques octets.
        Command::Healthcheck(options) => healthcheck::run(&options),
        Command::Serve => block_on(serve::run()),
        Command::Migrate => block_on(migrate::run()),
        Command::ImportLdif(options) => block_on(import_ldif::run(options)),
    }
}

/// Erreur d'une sous-commande : rapportée à l'opérateur, code 1.
pub type CmdResult = Result<(), Box<dyn std::error::Error>>;

/// Exécute une sous-commande asynchrone sur un runtime multi-thread
/// (celui de `#[tokio::main]`) et traduit son résultat en code de sortie.
fn block_on(future: impl Future<Output = CmdResult>) -> ExitCode {
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(err) => {
            eprintln!("ldap_scim_server : runtime tokio impossible : {err}");
            return ExitCode::FAILURE;
        }
    };
    let result = runtime.block_on(future);
    // Une tâche bloquante coincée ne retient pas la sortie du processus.
    runtime.shutdown_timeout(Duration::from_secs(2));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            // Une seule ligne : dans les logs (texte ou JSON) si le
            // journal est déjà en place, sur stderr sinon (erreur de
            // configuration avant son initialisation).
            if tracing::dispatcher::has_been_set() {
                tracing::error!(error = %err, "arrêt sur erreur");
            } else {
                eprintln!("ldap_scim_server : {err}");
            }
            ExitCode::FAILURE
        }
    }
}

/// Journal `tracing` : `LOG_JSON=1` => JSON (Loki/ELK), texte sinon ;
/// filtre `RUST_LOG` (repris dans `log_level` par la configuration),
/// `info` par défaut.
pub fn init_logging(config: &Config) {
    let filter = match &config.log_level {
        // RUST_LOG, s'il est défini, a déjà été repris dans log_level
        // par Config::load (l'env écrase le fichier).
        Some(level) => EnvFilter::new(level),
        None => EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
    };
    if config.log_json {
        tracing_subscriber::fmt()
            .json()
            .with_env_filter(filter)
            .init();
    } else {
        tracing_subscriber::fmt().with_env_filter(filter).init();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn sans_argument_le_binaire_sert() {
        assert_eq!(parse(args(&[])), Ok(Command::Serve));
        assert_eq!(parse(args(&["serve"])), Ok(Command::Serve));
    }

    #[test]
    fn sous_commandes_connues() {
        assert_eq!(parse(args(&["migrate"])), Ok(Command::Migrate));
        assert_eq!(parse(args(&["--help"])), Ok(Command::Help));
        assert_eq!(parse(args(&["version"])), Ok(Command::Version));
        assert_eq!(
            parse(args(&["healthcheck"])),
            Ok(Command::Healthcheck(healthcheck::Options::default()))
        );
        assert_eq!(
            parse(args(&[
                "healthcheck",
                "--addr",
                "127.0.0.1:9",
                "--path",
                "/readyz"
            ])),
            Ok(Command::Healthcheck(healthcheck::Options {
                addr: Some("127.0.0.1:9".into()),
                path: "/readyz".into(),
            }))
        );
    }

    #[test]
    fn import_ldif_prend_un_fichier() {
        assert_eq!(
            parse(args(&["import-ldif", "--dry-run", "a.ldif"])),
            Ok(Command::ImportLdif(import_ldif::Options {
                path: "a.ldif".into(),
                dry_run: true,
            }))
        );
        assert!(parse(args(&["import-ldif"])).is_err());
    }

    #[test]
    fn usage_invalide_est_refuse() {
        assert!(parse(args(&["servir"])).is_err(), "sous-commande inconnue");
        assert!(
            parse(args(&["migrate", "--force"])).is_err(),
            "argument en trop"
        );
        assert!(
            parse(args(&["healthcheck", "--addr"])).is_err(),
            "valeur manquante"
        );
        assert!(
            parse(args(&["healthcheck", "--path", "healthz"])).is_err(),
            "chemin relatif"
        );
        assert!(parse(args(&["healthcheck", "--bavard"])).is_err());
    }
}
