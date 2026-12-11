# ldap_scim

Annuaire d'identités : une vue SCIM 2.0 (HTTP) et une vue LDAP v3 (TCP) sur un même Core PostgreSQL. Rust, workspace de 4 crates (plus `crates/testkit`, support des tests).

## Où chercher

- `SPEC.md` : règles de travail, invariants, mapping SCIM ↔ LDAP, décisions D1 à D5. Lis-le avant de toucher au comportement d'une vue.
- `docs/DOC-TECHNIQUE.md` : architecture, modules, flux d'écriture, cache, sécurité, déploiement, guide « où modifier quoi ». `docs/DOC-FONCTIONNELLE.md` : ce que fait l'annuaire, règles de gestion RG-xx, parcours, glossaire.
- `docs/REVUE-PRODUCTION.md` : chantiers P0 à P2 et ordre recommandé (les IDs A1, A2, B, C des commits en viennent).
- `BENCH.md` : méthode et chiffres des benchs ; les clients de charge sont `crates/ldap/examples/ldap_bench.rs` (LDAP) et `crates/scim/examples/scim_bench.rs` (SCIM).
- `demo-app/` : client de démonstration hors workspace (Next.js + NestJS + Prisma) qui consomme la vue LDAP ; données par `scripts/demo-seed.sh`. Lire son `README.md`, puis `backend/AGENTS.md` et `frontend/AGENTS.md` (Next 16 et Nest 12 diffèrent de ce qu'on croit savoir).
- `README.md` : exploitation (sous-commandes, config, santé, métriques). Lis seulement la section utile (`grep -n '^#' README.md`).

## Architecture

- `crates/core` est le seul à toucher PostgreSQL et `audit_log`. `crates/scim` et `crates/ldap` traduisent leur protocole vers le Core, sans SQL ni hachage.
- Les lectures sont servies par `CachedDirectory` (`core/src/cache.rs`), un index en RAM tenu en write-through. PostgreSQL reste la source de vérité.
- `crates/server` est le binaire : config TOML/env, sous-commandes (`src/cmd/` : serve, migrate, healthcheck), métriques.
- `src/views.rs` assemble les deux vues autour d'un `CachedDirectory` : `serve::run` et les tests d'intégration (`server/tests/common`) l'appellent. `crates/testkit` crée les bases de test (`database("ldap_scim_<nom>")`) : un test n'écrit pas sa propre mise en place.

## Commandes

Garde les sorties courtes : vise un crate ou un fichier de test, et passe en `-q` ou `| tail -n 40`.

```bash
docker compose up -d                               # PostgreSQL de test sur 127.0.0.1:55432
cargo test -q -p ldap_scim_ldap --test entry_index # un fichier de test
cargo test -q --workspace 2>&1 | tail -n 40        # tout
cargo clippy -q --workspace --all-targets --message-format=short -- -D warnings
cargo fmt --all
```

- Les bases de test se créent toutes seules au premier test, et la base de dev seedée n'est jamais écrite. L'adresse PostgreSQL est lue à la compilation (`LDAP_SCIM_TEST_PG`, défaut dans `.cargo/config.toml`).
- Les seuils de perf (le PATCH de 100 ms sur un gros groupe) ne valent qu'en build optimisé.
- La chaîne est figée en 1.99 (`rust-toolchain.toml`), et clippy l'exige sans warning, let-chains comprises.
- Chaque worktree a son propre `target/` (environ 15 Go) : travaille dans le dépôt principal tant que l'isolation n'est pas nécessaire.

## Conventions

- Commentaires, docs et messages de commit sont en français (les identifiants restent en anglais).
- Les messages de commit suivent la forme `Crate : ce qui change (ID du chantier)`, par ex. `Core : version par ligne, écritures par delta (A1)`.
- Une évolution de comportement ou d'exploitation met à jour SPEC.md ou README.md dans le même commit (les correctifs purs, non).
