//! `ldap_scim_server import-ldif [--dry-run] FICHIER` : importe un export
//! LDIF (`slapcat`, `ldapsearch -LLL`) dans l'annuaire.
//!
//! Le fichier est lu et traduit en entier avant la moindre écriture : une
//! erreur de syntaxe n'importe rien. Ensuite chaque entrée est écrite
//! pour elle-même ; le rapport dit ce qui a été créé, ce qui existait,
//! ce qui a échoué. Sortie 0 sans erreur d'entrée, 1 sinon. Relancer le
//! même fichier est sans danger. Voir [`crate::import`] pour la
//! traduction.
//!
//! `--dry-run` s'arrête à la traduction : il n'ouvre pas la base.
//! Les écritures sont auditées avec la source `import` et l'acteur
//! `import-ldif`.

use super::CmdResult;
use crate::config::Config;
use crate::import::{self, Plan, Report};
use crate::{db, ldif};
use ldap_scim_core::actor::{self, Actor};
use ldap_scim_core::audit_sink::{AuditSink, AuditSinkConfig};
use ldap_scim_core::directory::PgDirectory;
use ldap_scim_core::kdf::Kdf;
use std::io::Read;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// Chemin du fichier, `-` pour l'entrée standard.
    pub path: String,
    pub dry_run: bool,
}

impl Options {
    pub fn parse<I: Iterator<Item = String>>(args: I) -> Result<Self, String> {
        let (mut path, mut dry_run) = (None, false);
        for arg in args {
            match arg.as_str() {
                "--dry-run" => dry_run = true,
                flag if flag.starts_with("--") => {
                    return Err(format!("option inconnue pour import-ldif : {flag:?}"));
                }
                _ if path.is_some() => {
                    return Err(format!("argument inattendu pour import-ldif : {arg:?}"));
                }
                _ => path = Some(arg),
            }
        }
        let path = path.ok_or("import-ldif attend un fichier LDIF (ou « - » pour stdin)")?;
        Ok(Options { path, dry_run })
    }
}

fn read_input(path: &str) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    if path == "-" {
        std::io::stdin()
            .read_to_end(&mut bytes)
            .map_err(|e| format!("lecture de l'entrée standard impossible : {e}"))?;
    } else {
        bytes = std::fs::read(path).map_err(|e| format!("lecture de {path} impossible : {e}"))?;
    }
    Ok(bytes)
}

fn print_plan(plan: &Plan) {
    println!(
        "Fichier : {} utilisateur(s), {} groupe(s), {} entrée(s) ignorée(s) (ni l'un ni l'autre).",
        plan.users.len(),
        plan.groups.len(),
        plan.skipped
    );
    if !plan.ignored.is_empty() {
        println!("Attributs sans équivalent, ignorés :");
        for (name, count) in &plan.ignored {
            println!("  {name} ({count} entrée(s))");
        }
    }
    for (line, dn, why) in &plan.errors {
        println!("ERREUR ligne {line}, {dn} : {why}");
    }
    for warning in &plan.warnings {
        println!("AVERTISSEMENT {warning}");
    }
}

fn print_report(report: &Report) {
    println!(
        "Utilisateurs : {} créé(s), {} déjà présent(s). Managers posés : {}.",
        report.users_created, report.users_existing, report.managers_set
    );
    println!(
        "Groupes : {} créé(s), {} déjà présent(s), {} appartenance(s) ajoutée(s).",
        report.groups_created, report.groups_existing, report.members_added
    );
    if !report.existing.is_empty() {
        println!(
            "Déjà présents, laissés tels quels : {}.",
            report.existing.join(", ")
        );
    }
    for (line, dn, why) in &report.errors {
        println!("ERREUR ligne {line}, {dn} : {why}");
    }
    for warning in &report.warnings {
        println!("AVERTISSEMENT {warning}");
    }
}

pub async fn run(options: Options) -> CmdResult {
    let records = ldif::parse(&read_input(&options.path)?)
        .map_err(|e| format!("LDIF invalide, rien n'a été importé : {e}"))?;
    let plan = import::plan(&records);
    print_plan(&plan);
    if options.dry_run {
        println!("Essai à blanc : rien n'a été écrit.");
        return match plan.errors.len() {
            0 => Ok(()),
            n => Err(format!("{n} entrée(s) inutilisable(s)").into()),
        };
    }

    // Pas de journal `tracing` : un import écrirait une ligne par entrée.
    // Le rapport tient lieu de sortie.
    let config = Config::load_unvalidated()?;
    config.validate_database()?;
    db::run_migrations(&config.database_url, config.db.acquire_timeout())
        .await
        .map_err(|e| format!("migrations impossibles : {e}"))?;
    let pool = db::connect_pool(&config.database_url, &config.db).await?;
    let kdf = Kdf::new(config.kdf_params())?;
    let audit = AuditSink::new(pool.clone(), AuditSinkConfig::default());
    let directory = PgDirectory::with_parts(pool.clone(), kdf, audit);

    let report = actor::scope(
        Actor::import("import-ldif"),
        import::apply(&directory, &plan),
    )
    .await;
    directory.flush_audit().await;
    pool.close().await;
    print_report(&report);

    let failed = plan.errors.len() + report.errors.len();
    match failed {
        0 => Ok(()),
        n => Err(format!("{n} entrée(s) en erreur").into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(list: &[&str]) -> Result<Options, String> {
        Options::parse(list.iter().map(|s| s.to_string()))
    }

    #[test]
    fn options() {
        assert_eq!(
            parse(&["export.ldif"]),
            Ok(Options {
                path: "export.ldif".into(),
                dry_run: false
            })
        );
        assert_eq!(
            parse(&["--dry-run", "-"]),
            Ok(Options {
                path: "-".into(),
                dry_run: true
            })
        );
        assert!(parse(&[]).is_err());
        assert!(parse(&["a", "b"]).is_err());
        assert!(parse(&["--force", "a"]).is_err());
    }
}
