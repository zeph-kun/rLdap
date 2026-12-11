# Documentation technique : ldap_scim

Public visé : développeurs et exploitants qui doivent comprendre, modifier ou déployer le code.
Pour le « quoi » métier, voir [DOC-FONCTIONNELLE.md](DOC-FONCTIONNELLE.md). Pour les décisions et invariants qui font foi, voir [SPEC.md](../SPEC.md). Ce document décrit le « comment » et renvoie aux fichiers sources (les commentaires `//!` en tête de chaque module sont la référence la plus fine).

Sommaire

1. [Vue d'ensemble](#1-vue-densemble)
2. [Organisation du dépôt](#2-organisation-du-dépôt)
3. [Architecture](#3-architecture)
4. [Core : modèle, seam, adapters](#4-core--modèle-seam-adapters)
5. [Stockage PostgreSQL](#5-stockage-postgresql)
6. [Chemin d'écriture](#6-chemin-décriture)
7. [Cache RAM (`CachedDirectory`)](#7-cache-ram-cacheddirectory)
8. [Filtres SCIM](#8-filtres-scim)
9. [PATCH](#9-patch)
10. [Mots de passe (KDF)](#10-mots-de-passe-kdf)
11. [Audit](#11-audit)
12. [Vue SCIM](#12-vue-scim)
13. [Vue LDAP](#13-vue-ldap)
14. [Binaire `ldap_scim_server`](#14-binaire-ldap_scim_server)
15. [Configuration](#15-configuration)
16. [Sécurité](#16-sécurité)
17. [Observabilité](#17-observabilité)
18. [Déploiement et exploitation](#18-déploiement-et-exploitation)
19. [Tests et qualité](#19-tests-et-qualité)
20. [Performance](#20-performance)
21. [Écarts connus et limites](#21-écarts-connus-et-limites)
22. [Guide du contributeur](#22-guide-du-contributeur)

---

## 1. Vue d'ensemble

ldap_scim est un annuaire d'identités (utilisateurs, groupes) écrit en Rust. Une seule donnée, deux vues :

- une **vue SCIM 2.0** (HTTP/JSON, RFC 7643/7644), seule voie d'écriture ;
- une **vue LDAP v3** (TCP, RFC 4510-4515), en lecture seule, plus LDAPS natif.

Les deux vues traduisent leur protocole vers un **Core** unique, qui seul touche PostgreSQL et le journal d'audit. Les lectures ne vont pas en base : elles sont servies par un index en RAM tenu en write-through (PostgreSQL reste la source de vérité). Plusieurs instances peuvent tourner côte à côte, synchronisées par `LISTEN/NOTIFY`.

Choix techniques structurants :

| Besoin | Choix |
|---|---|
| Runtime, HTTP | `tokio`, `axum` 0.8 |
| Stockage | PostgreSQL (≥ 13 pour `xid8`/`pg_current_xact_id`; CI et dev en 17) via `sqlx` 0.8 |
| Filtres SCIM | `pest` (grammaire) → AST typé → SQL paramétré **et** évaluateur RAM |
| LDAP serveur | `ldap3_proto` 0.7 (décision D1) ; client de test `ldap3` |
| Mots de passe | `argon2` (argon2id) + vérification de schémas hérités (SSHA, PBKDF2, bcrypt, sha-crypt…) |
| TLS (LDAPS) | `rustls` / `tokio-rustls` |
| Logs | `tracing` (texte, ou JSON avec `LOG_JSON=1`) |
| Allocateur | `mimalloc` (feature par défaut) ; profil release `lto = "fat"`, `codegen-units = 1` |

Toolchain figée par `rust-toolchain.toml` (1.99, édition 2024). Clippy sans warning est exigé, let-chains comprises.

## 2. Organisation du dépôt

```
Cargo.toml                workspace de 4 crates + testkit (dev)
crates/core/              ldap_scim_core   : modèle, règles, filtres, PATCH, KDF, PostgreSQL, cache, audit
crates/scim/              ldap_scim_scim   : vue SCIM (axum)
crates/ldap/              ldap_scim_ldap   : vue LDAP (ldap3_proto), index d'entrées, lockout
crates/server/            ldap_scim_server : binaire, config, sous-commandes, métriques, santé, assemblage des vues (views.rs)
crates/testkit/           ldap_scim_testkit : bases PostgreSQL dédiées des tests d'intégration (dev-dependency uniquement)
migrations/               0001 à 0006 (sqlx migrate, embarquées dans le binaire)
deploy/ldap-scim.service  unité systemd (Type=notify)
scripts/backup.sh         sauvegarde pg_dump
scripts/demo-seed.sh      jeu de démonstration (demo_ldif.py → import-ldif, base ldap_scim_demo)
demo-app/                 application cliente de démonstration (Next.js + NestJS + Prisma), hors workspace
docs/                     PRA.md, REVUE-PRODUCTION.md, cette documentation
Dockerfile, docker-compose.yml, deny.toml, .github/workflows/ci.yml
SPEC.md, README.md, BENCH.md
```

Dépendances entre crates (flèche = « dépend de ») :

```
server ──► scim ──► core
   │        
   └─────► ldap ──► core
```

`scim` et `ldap` ne se connaissent pas et ne contiennent ni SQL ni hachage. `server` les assemble. `testkit` ne dépend d'aucune autre crate : seuls les tests d'intégration en dépendent (dev-dependency).

### Carte des modules du Core (`crates/core/src`)

| Module | Rôle |
|---|---|
| `model.rs` | `User`, `Group`, `Meta`, `UserInput`, `GroupInput`, `PatchOp`, `PosixAccount`… |
| `directory.rs` | trait `Directory` (le seam), `PageReq`, `Page<T>` |
| `error.rs` | `DirectoryError` (`NotFound`, `Uniqueness`, `Invalid`, `Internal`) |
| `actor.rs` | acteur ambiant des écritures (task-local) |
| `filter.rs`, `filter/{scim.pest,parser,compile,eval}.rs` | grammaire, AST, SQL, évaluation RAM |
| `patch.rs` | sémantique PATCH pure (partagée par tous les adapters) |
| `kdf.rs`, `kdf/schemes.rs` | argon2id, schémas hérités, pool de calcul borné |
| `bind_policy.rs` | décision du bind, une seule fois pour les deux adapters : mot de passe vide refusé, un seul calcul KDF quel que soit le cas, `active` testé après, besoin de re-hachage. L'adapter lit le compte, puis persiste le re-hachage et l'audit |
| `pg/{mod,rows,write,patch,bind,audit,sync}.rs` | adapter PostgreSQL `PgDirectory` |
| `audit_sink.rs` | écrivain asynchrone tamponné de l'audit des binds |
| `cache.rs` | `CachedDirectory` : index RAM, garde de version, NOTIFY, resync |
| `source.rs` | trait `CacheSource` (le seam sous le cache : snapshot, changements, relecture par id, écritures, liens du bind) et les types qu'il échange (`Snapshot`, `Changes`, `UserRecord`, `Watermark`…) ; `pg` les ré-exporte |
| `memory.rs` | adapter 100 % mémoire (fake des tests de vues) |

## 3. Architecture

```
IdP / outil RH ─► Vue SCIM (HTTP 8888) ─┐
                                        ├─► CachedDirectory ─► PgDirectory ─► PostgreSQL
Apps legacy ────► Vue LDAP (TCP 1389) ──┤        (index RAM)         │            ▲
                  Vue LDAPS (1636) ─────┘                            └► audit_log │
                                                                       NOTIFY ─────┘ (autres instances)
Prometheus ─► GET /metrics ; sondes ─► GET /healthz, /readyz   (même port que SCIM, hors /scim/v2)
```

### Le seam `Directory`

`crates/core/src/directory.rs`. Un trait `async` volontairement étroit : les vues n'y voient ni SQL, ni PostgreSQL, ni hachage. Trois implémentations :

| Adapter | Usage | Particularités |
|---|---|---|
| `PgDirectory` | production (en dessous du cache) | source de vérité, SQL à paramètres liés |
| `CachedDirectory` | production (ce que les vues reçoivent) | décorateur d'une `CacheSource` (en production `PgDirectory`), index RAM write-through |
| `MemoryDirectory` (`memory.rs`) | tests des vues SCIM et du bind LDAP | pas de SQL, pas d'attribution POSIX, pas d'`observe` : la vue LDAP refuse de démarrer dessus (annuaire non indexable) |

Les méthodes d'écriture, de filtrage et de bind ont une implémentation par défaut **refusante** (`Invalid("… non implémenté")`) ; chaque adapter les remplace. `audit_service_bind` et `audit_bind_attempt` ont une no-op par défaut. `observe()` permet à une vue d'abonner un index dérivé au cache (voir §7 et §13).

### Principes transverses

1. **Le Core est l'unique accès à PostgreSQL et à `audit_log`.**
2. **Aucun `.await` réseau sous le verrou d'écriture du cache.** Les écritures passent par PostgreSQL sans verrou puis appliquent le résultat en quelques microsecondes sous verrou.
3. **Convergence par version, pas par ordre.** Chaque ligne a un compteur `version` ; une valeur n'est appliquée que si elle dépasse la version indexée. Écritures locales, NOTIFY et resync convergent dans n'importe quel ordre.
4. **Aucun secret en sortie.** Ni mot de passe ni hash dans les réponses, les logs, l'audit.
5. **Une écriture = une transaction** (ligne + audit + NOTIFY).

## 4. Core : modèle, seam, adapters

### Modèle (`model.rs`)

Aligné sur SCIM, sérialisé tel quel par la vue SCIM (`serde`, `camelCase`).

- `User` : `id` (UUID serveur, immuable), `externalId`, `userName`, `name{formatted,familyName,givenName}`, `displayName`, `emails[{value,type,primary}]`, `active`, `groups` (lecture seule, dérivé), extension `EnterpriseUser` (`employeeNumber`, `department`, `manager{value,display}`) sérialisée sous sa clé URN, `meta`.
- `Group` : `id`, `externalId`, `displayName`, `members[{value,display,$ref}]`, `meta`.
- `Meta` : `resourceType`, `created`, `lastModified`, `location`, `version`. `meta.version` est le compteur d'écritures de la ligne, sérialisé en ETag faible `W/"<n>"` (RFC 7644 §3.14). Faible car les `display` dérivés d'autres ressources peuvent changer sans que la version de la ressource change.
- `PosixAccount` : `uid_number`, `gid_number`, `home_directory` (attribués par le Core, persistés, stables). Le `gidNumber` d'un groupe n'est pas dans `Group`, la vue LDAP le demande à part.
- Entrées d'écriture : `UserInput`, `GroupInput`, `PatchOp::{Add,Replace,Remove}`. `UserInput.imported_hash` et `UserInput.posix`, `GroupInput.gid_number` ne servent qu'à l'import (`POST` seulement, jamais lus par `PUT`).

Invariants de données : `userName` unique insensible à la casse (`users_user_name_ci`), `Group.displayName` unique insensible à la casse (sert de RDN LDAP), absent / `null` / `[]` = non assigné, `User.groups` en lecture seule (l'appartenance se modifie côté groupe).

### Erreurs (`error.rs`)

`DirectoryError` est indépendant des protocoles. La vue SCIM le traduit en `Error` SCIM (§12), la vue LDAP en `resultCode`. `Internal` enveloppe `sqlx::Error` mais son détail n'est jamais renvoyé : il part dans `tracing::error!`.

### Acteur ambiant (`actor.rs`)

« Qui écrit et par quelle source » pour l'audit, sans changer chaque signature du trait. `actor::scope(actor, fut)` pose une variable **locale à la tâche tokio** ; le Core lit `actor::current()` en écrivant l'audit. Source : `Scim`, `Ldap` ou `Import` ; nom : nom du token SCIM, `import-ldif`, ou `scim-client` par défaut. Piège : un `tokio::spawn` depuis le futur enveloppé **ne** propage **pas** l'acteur ; une tâche détachée qui écrit doit être enveloppée à son tour.

## 5. Stockage PostgreSQL

Migrations `migrations/`, appliquées par `sqlx::migrate!` au démarrage (`serve`) ou par `migrate` ; elles passent par une connexion dédiée, hors pool, sans `statement_timeout`.

| Migration | Contenu |
|---|---|
| `0001_init.sql` | `users`, `groups`, `memberships` ; index uniques `lower(user_name)`, `lower(display_name)` ; séquences `uid_number_seq`, `gid_number_seq` (départ 10000) |
| `0002_seed_dev.sql` | jeu de démonstration idempotent : `alice`, `bob`, `carol` (inactive), groupes `engineering`, `sales`, sans mot de passe |
| `0003_align_sequences.sql` | aligne les séquences POSIX sur les valeurs explicites du seed |
| `0004_audit.sql` | table `audit_log` (initiale) |
| `0005_versions_changes.sql` | `version`, `change_xid` sur `users`/`groups` ; index `change_xid`, `manager_id`, `external_id` ; tables `directory_tombstones` et `directory_purge_horizon` |
| `0006_audit_partitions.sql` | `audit_log` partitionnée par mois (UTC) + partition `audit_log_default` ; fonctions `audit_log_partitions()` et `audit_log_ensure_partitions(de, à)` (verrou consultatif, `ATTACH`) |

### Tables

```
users(id uuid PK, external_id, user_name, formatted_name, family_name, given_name, display_name,
      emails jsonb, active, password_hash, employee_number, department,
      manager_id → users ON DELETE SET NULL, uid_number UNIQUE, gid_number UNIQUE, home_directory,
      created_at, updated_at, version bigint, change_xid xid8)
groups(id uuid PK, external_id, display_name, gid_number UNIQUE, created_at, updated_at, version, change_xid)
memberships(group_id → groups CASCADE, user_id → users CASCADE, PK (group_id, user_id))
audit_log(id, occurred_at, source, actor, action, resource_type, resource_id, detail jsonb,
          PK (id, occurred_at)) PARTITION BY RANGE (occurred_at)
directory_tombstones(kind 'user'|'group', id, change_xid, deleted_at, PK (kind, id))
directory_purge_horizon(singleton, purged_xid)
```

Le seed (0002) existe sur toute base migrée : il masque un compte de même nom lors d'un import LDIF.

### Mapping lignes → modèles

`pg/rows.rs` (`USER_COLUMNS`, `*_from_row`) est le seul endroit où une ligne devient un `User`/`Group`. Les chargements groupés (`groups_for_users`, `members_for_groups`) sont dans `pg/mod.rs`.

### Règles SQL

Valeurs toujours en paramètres liés ; noms de colonnes et de tables issus de littéraux ou d'une liste blanche (jamais interpolés depuis une entrée).

## 6. Chemin d'écriture

`pg/write.rs` et `pg/patch.rs`. Pour `create`, `replace`, `patch`, `delete` d'un utilisateur ou d'un groupe :

1. **Hachage hors transaction** : le mot de passe est haché (`Kdf::hash`) *avant* `BEGIN`, aucune connexion n'est tenue pendant le calcul.
2. `BEGIN`. Pour PATCH : la ligne est chargée `FOR UPDATE`, `core::patch` applique les opérations en mémoire, l'état est réécrit en **une** requête (toute erreur annule la transaction : atomicité).
3. Attribution POSIX à la création (`nextval` des séquences) ; avec import, valeurs reprises et séquences avancées au-delà.
4. Chaque ligne écrite reçoit `BUMP` : `version = version + 1` (strictement croissante sous le verrou de ligne), `change_xid = pg_current_xact_id()`, `updated_at`. `updated_at = now()` n'est **pas** monotone (heure de début de transaction), d'où la version.
5. **Appartenance par delta** : un `INSERT` et un `DELETE` au plus (tableaux), quelle que soit la taille du groupe. Un changement d'appartenance incrémente la version du **groupe** (l'appartenance vit côté groupe).
6. **Suppression** : ligne retirée + pierre tombale dans `directory_tombstones`.
7. **Audit d'écriture** inséré dans la même transaction (aucune trace orpheline si échec).
8. **`pg_notify('ldap_scim_cache', '{"kind","id","op"}')`** dans la même transaction (livré au `COMMIT` seulement).
9. `COMMIT`. Violations d'unicité PostgreSQL traduites en `DirectoryError::Uniqueness` (deux `POST` concurrents : un 201, un 409).

Ensuite, `CachedDirectory` applique la ligne écrite à l'index (§7) et rend la main : lecture de ses propres écritures garantie.

## 7. Cache RAM (`CachedDirectory`)

`crates/core/src/cache.rs` (2 000 lignes, doc de module très complète). Résumé.

### La source (`source.rs`)

Le cache ne parle à PostgreSQL que par le trait `CacheSource`, qu'il tient en `Arc<dyn CacheSource>` : `snapshot` et `changes_since` (charger, rattraper), `user_record` et `group_record` (relire une ligne par id), les écritures de `Directory`, et trois liens du bind (`kdf`, `audit_bind`, `rehash`). `PgDirectory` est l'adapter de production. Les courses du cache (lecture ancienne appliquée après une écriture plus récente, suppression pendant un rechargement) se rejouent sans base dans `core/tests/cache_races.rs`, sur un adapter scripté qui suspend un appel de la source jusqu'à ce que le test le relâche. Les tests `cache*.rs` contre PostgreSQL restent ceux de l'adapter de production.

### Structure

Un seul `tokio::sync::RwLock<State>`. `State` contient pour les utilisateurs : une table par id, un index d'ordre (clé = nom **brut**, ordre octet, pour reproduire exactement l'`ORDER BY` de PostgreSQL), un index `lower(user_name)` pour la recherche insensible à la casse, un index inverse d'appartenance, un index des subordonnés d'un manager ; pour les groupes : table par id, ordre, index par nom. L'entrée utilisateur garde le **hash** du mot de passe (décision R1) et ses attributs POSIX. Le hash ne sort par aucune lecture ni par la `CacheView`.

Les lectures non filtrées sont paginées sur l'index d'ordre : résultat **identique** à `PgDirectory` (ordre compris), vérifié par des tests d'équivalence.

### Chargement

`CachedDirectory::load(source)` : snapshot de la source (pour `PgDirectory`, une transaction `REPEATABLE READ READ ONLY`, deux requêtes lues en flux) qui renvoie un **filigrane**. Eager : tout l'annuaire est en RAM avant le premier service (pas de cache froid). Cible dimensionnée : 1 M utilisateurs, 100 000 groupes, groupes de 100 000 membres (R2).

### Garde de version, pierres tombales, horloge logique

- **Garde de version** : une valeur n'est appliquée que si `meta.version` dépasse celle de l'index.
- **Suppressions** : une suppression n'a pas de version. Pour qu'une lecture PostgreSQL commencée avant la suppression ne ressuscite pas l'entrée, chaque lecture prend un *ticket* de l'horloge logique (`Clock`) avant d'interroger la base ; chaque suppression laisse une pierre tombale tamponnée en RAM ; une valeur lue avant la pierre tombale de son id est ignorée. La pierre est purgée dès qu'aucune lecture en vol ne la précède.
- **Écriture locale lente** : la base peut être lente ou injoignable, ni les lectures ni les binds ne sont retardés (testé avec une ligne verrouillée par une autre transaction).
- Si la relecture après commit échoue, l'écriture réussit quand même ; l'index suit au NOTIFY ou au resync (warning « index RAM en retard »).

### Synchronisation multi-instances

- `watch(pool)` / `watch_with(pool, durée)` : **LISTEN d'abord, resync ensuite** (aucun trou). Un événement NOTIFY (`upsert`/`delete`) est un *pointeur d'invalidation* : relecture de la ligne par id (3 essais) puis application avec la garde de version. Rejeu, doublon, ordre perdu : convergent.
- Latence mesurée : 1 à 6 ms (médiane 1,35 ms). Fenêtre d'incohérence équivalente côté lecteur distant. Pour du read-your-writes strict entre instances : sticky routing au load-balancer (non implémenté).
- Perte de la connexion LISTEN détectée par `try_recv() == Ok(None)` (le `recv()` masquerait la reconnexion silencieuse de sqlx et les NOTIFY de l'intervalle seraient perdus) ; un resync précède la reprise.
- **Resync périodique** : `DEFAULT_RESYNC_INTERVAL = 5 min`.

### Resync incrémental par filigrane (`pg/sync.rs`)

Le filigrane est le `xmin` du snapshot de lecture (`pg_snapshot_xmin(pg_current_snapshot())`), **pas** le plus grand xid vu : une transaction en vol au moment de la lecture peut commiter après un écrivain plus récent déjà vu ; avec `xmin`, la lecture suivante (`change_xid >= xmin`) la retrouve. Contrepartie : les lignes déjà vues de xid ≥ `xmin` sont relues (application idempotente). Une transaction longue sur la base retient `xmin` et grossit les relectures, sans rien perdre.

`changes_since(filigrane)` renvoie les lignes et pierres tombales écrites depuis. Les pierres tombales sont purgées après 7 jours ; `directory_purge_horizon` retient le plus grand `change_xid` purgé. Filigrane ≤ horizon : réponse `Expired`, et le cache refait un snapshot complet (`reload()`). Le snapshot complet est construit hors verrou puis échangé ; un journal reporte dans le nouvel état les écritures appliquées pendant sa lecture (jamais de recul).

Écritures SQL directes : un `INSERT` direct est rattrapé (`change_xid` a un défaut) ; un `DELETE` direct sans pierre tombale n'est vu que par `reload()`.

**Après un `pg_dump`/`pg_restore`** : les `change_xid` restaurés n'ont plus de sens dans le nouveau cluster. Avant de redémarrer :

```sql
UPDATE users SET change_xid = pg_current_xact_id();
UPDATE groups SET change_xid = pg_current_xact_id();
DELETE FROM directory_tombstones;
DELETE FROM directory_purge_horizon;
```

(voir aussi `docs/PRA.md`).

### Observateurs (index dérivés des vues)

`CacheObserver` (clé, `prepare`, `apply`). Chaque mutation note ce dont l'*apparence* a pu changer (`Dirty` : l'entrée et ses voisines, p. ex. renommer un utilisateur change le `member` de ses groupes) ; l'observateur relit dans la `CacheView` sous le **même** verrou d'écriture : l'index de la vue LDAP suit le cache sans fenêtre. La vue LDAP s'abonne via `Directory::observe`.

### Bind servi depuis la RAM

`verify_bind` lit le hash sous verrou lecture, vérifie sur le pool KDF, audite par le sink asynchrone : **zéro aller-retour PostgreSQL**. L'authentification survit à une base injoignable (testé avec pool fermé). La décision est celle de `bind_policy.rs`, la même que pour `pg/bind.rs` : seule la lecture du compte diffère (un seul calcul KDF quel que soit le cas ; `active` testé après). Le re-hachage d'un hash hérité part en tâche de fond.

### Filtrage SCIM en RAM

Le filtre est d'abord compilé en SQL sans être exécuté (pour refuser exactement ce que PostgreSQL refuse), puis les candidats viennent des index quand le filtre le permet (`id`, `userName`, `displayName` en `eq`/`sw`, `groups.value`, `members.value`, `manager.value` ; un `and` prend le plus petit côté indexé, un `or` l'union si les deux le sont), sinon parcours complet. Chaque candidat est réévalué par `filter::eval` ; seule la page rendue est construite.

## 8. Filtres SCIM

`crates/core/src/filter*`.

- **Grammaire** (`scim.pest`) : `eq`, `co`, `sw`, `and` (prioritaire sur `or`), `or`, parenthèses, sous-attributs (`name.givenName`), filtres de valeur (`emails[type eq "work"]`, avec `and`/`or`/parenthèses à l'intérieur), littéraux chaîne (échappements `\"` et `\\` seulement), booléen, nombre. Mots-clés et noms d'attributs insensibles à la casse, avec garde `!name_char` (`andd` n'est pas `and`). Tout autre opérateur (`ne`, `gt`, `pr`, `not`…) ne parse pas : 400 `invalidFilter`.
- **AST** : `ScimFilter`, `AttrPath`, `ScimValue`. Un `valuePath` nu (`emails[type eq "work"]`) est représenté par `Eq(path, Bool(true))` ; la valeur est un marqueur ignoré à la compilation (un `EXISTS`).
- **Compilation SQL** (`compile.rs`) : liste blanche d'attributs (utilisateur : `id`, `externalId`, `userName`, `active`, `displayName`, `employeeNumber`, `department`, `name.{formatted,familyName,givenName}`, `manager.value`, `emails.{value,type,primary}`, `groups.value` ; groupe : `id`, `externalId`, `displayName`, `members.value`) ; valeurs uniquement en `$N` liés ; `co`/`sw` bindent un motif `LIKE` pré-échappé (`%`, `_`, `\`), `ESCAPE '\'`. Comparaisons de chaînes via `lower()` sauf `externalId` et `employeeNumber` (caseExact, binaire).
- **Sémantique des collections** : `emails[type eq "work" and value co "x"]` → un seul `EXISTS` (même élément) ; `emails.type eq "work" and emails.value co "x"` → deux `EXISTS` (éléments éventuellement différents). Critère de la spec M2.
- **Évaluation RAM** (`eval.rs`) : équivalent exact du SQL ; la comparaison caseIgnore est définie une seule fois (`filter/fold.rs`) et partagée par l'évaluateur, les valuePath de PATCH (`patch.rs`) et les clés d'index du cache, `tests/patch_filter_agreement.rs` vérifie l'accord PATCH ↔ lecture ; `tests/filter_equivalence.rs` et un test de propriété (`cache_filter.rs`) comparent pages, ordre et `totalResults` à PostgreSQL sur des filtres aléatoires. Écart connu : `lower()` PostgreSQL et `to_lowercase` Rust divergent sur le sigma final grec.
- Le même parser sert aux `path` de PATCH.

## 9. PATCH

`patch.rs` : **source unique** de la sémantique (RFC 7644 §3.5.2), fonctions pures `apply_user_ops` / `apply_group_ops` : état + ops → nouvel état ou `Invalid`. `pg` charge sous `FOR UPDATE` et persiste ; `memory` copie, applique, réécrit au succès.

- `add` / `replace` / `remove`, avec ou sans `path` (sans `path` : fusion), noms d'opération insensibles à la casse (Entra envoie `Add`, `Replace`).
- `valuePath` : `emails[type eq "work"].value`.
- Champs protégés : `id`, `meta` immuables ; `groups` lecture seule ; `userName`, `active`, `displayName` (groupe) non supprimables.
- Membres de groupe dédoublonnés.
- Mot de passe jamais haché ici : l'état porte un `PasswordChange` que l'adapter persiste (hash argon2id côté PG).
- Atomicité : toutes les opérations réussissent ou aucune n'est appliquée.

## 10. Mots de passe (KDF)

`kdf.rs`, `kdf/schemes.rs`.

- **Hachage** : toujours argon2id (chaîne PHC). Paramètres `PASSWORD_ARGON2_{M_KIB,T,P}` (défaut 19456 / 2 / 1) ; un changement re-hache chaque compte à son prochain bind réussi (`needs_rehash`).
- **Pool de calcul dédié** : `spawn_blocking` borné par un sémaphore (`PASSWORD_KDF_MAX_PARALLEL`, défaut `max(1, cœurs/2)`) ; le permis voyage avec le calcul (une requête annulée ne libère pas sa place avant la fin effective). Sans cela, une rafale de binds gèlerait les workers tokio et les recherches.
- **Pas d'oracle de temps** : `Kdf::verify` fait *exactement un* calcul coûteux (hash factice argon2 si compte inconnu / sans hash / illisible / schéma rapide), `active` testé *après*. Écart assumé : un hash hérité lent (bcrypt…) coûte ses propres paramètres, jusqu'au re-hachage.
- **Schémas hérités acceptés en vérification** (jamais produits) : argon2 PHC et `{ARGON2}`, `{SHA*}`, `{SSHA*}`, `{PBKDF2*}` (variantes OpenLDAP et OpenDJ), bcrypt (`$2a$/$2b$/$2y$`, `{BCRYPT}`, `{CRYPT}$2…`), sha-crypt (`$5$`, `$6$`). Comparaisons en temps constant (`subtle`). Valeur sans schéma reconnu : ne vérifie jamais. Coûts bornés (échec fermé au-delà). Un bind réussi sur hash hérité re-hache en argon2id.
- `Kdf::accepts_stored` sert à l'import pour refuser un hash que le bind ne saurait pas vérifier.

## 11. Audit

Table `audit_log` : `source` (`scim`/`ldap`/`import`), `actor`, `action` (`create`, `replace`, `patch`, `delete`, `bind_success`, `bind_failure`), `resource_type`, `resource_id`, `detail` (jsonb public). **Aucun secret.**

- **Écritures** : insérées dans la transaction de l'écriture (`pg/write.rs`).
- **Binds** : `AuditSink` (`audit_sink.rs`), file bornée → tâche de fond qui écrit par lots (`INSERT … SELECT FROM unnest`), toutes les 50 ms ou dès 1 000 lignes. Contre-pression (file de 65 536 : l'appelant attend, rien n'est jeté), réessais avec backoff 100 ms à 5 s sans limite, rejet explicite des seules erreurs de données (SQLSTATE 22xxx/23xxx, ligne isolée, journalisée en `error`, comptée), NUL remplacés. Garantie *au moins une fois* (doublon possible, jamais de perte silencieuse). `occurred_at` pris à l'acceptation. Un arrêt brutal (SIGKILL) perd la file.
- **Conventions d'`actor`** : bind ordinaire → `userName` (avec `resource_id` si l'utilisateur existe) ; rejet par lockout → DN brut, `detail = "locked"`, jamais résolu ; compte readonly → DN tenté via `audit_service_bind`.
- **Rétention** (`server/src/audit_retention.rs`, `AUDIT_RETENTION_DAYS`, défaut 90) : au démarrage puis toutes les 24 h : création des partitions du mois courant et des deux suivants, `DROP` des partitions entièrement périmées, `DELETE` par lots bornés sur la partition à cheval (et la partition par défaut). Par processus, idempotente (multi-instance : purges doublées sans effet).

## 12. Vue SCIM

`crates/scim/src`.

### Routes (`router.rs`), toutes sous `/scim/v2`

| Méthode | Chemin |
|---|---|
| GET | `/ServiceProviderConfig`, `/ResourceTypes`, `/Schemas` |
| GET, POST | `/Users`, `/Groups` |
| GET, PUT, PATCH, DELETE | `/Users/{id}`, `/Groups/{id}` |

Route inconnue → 404 et méthode non autorisée → 405, au format SCIM.

### Authentification

Middleware `require_bearer` sur **tout** (routes, 404, 405). Schéma `Bearer` insensible à la casse, comparaison en temps constant par élément (`subtle`). Sources de tokens :

- `SCIM_BEARER_TOKEN` : liste (séparée par des virgules) pour la rotation sans coupure ; acteur d'audit `scim-client` ;
- `SCIM_NAMED_TOKENS` : `nom:secret,…` ; le nom est l'acteur d'audit (`[A-Za-z0-9._-]`, noms et secrets uniques, `scim-client` réservé).

Aucun token configuré = tout refusé (fail-closed). 401 au format SCIM avec `WWW-Authenticate: Bearer`. L'acteur est posé par `actor::scope` pour la durée de la requête.

### Requêtes et réponses

- **Pagination** : `startIndex` (base 1, < 1 ramené à 1), `count` (défaut 100, plafonné à 200 = `maxResults`, `0` autorisé) ; non entier → 400 `invalidFilter`. `ListResponse` : `totalResults`, `startIndex`, `itemsPerPage`, `Resources`. Ordre stable (`userName` / `displayName`, comparaison octet).
- **Filtre** : paramètre `filter` parsé par le Core ; invalide → 400 `invalidFilter`.
- **Projection** (`projection.rs`) : `attributes` / `excludedAttributes` sur les GET (ressource et liste). `id` et `schemas` toujours rendus ; `attributes` l'emporte ; sous-attributs et URN d'extension acceptés ; les réponses d'écriture rendent toujours la ressource entière. Les IdP demandent `excludedAttributes=members` pour les gros groupes.
- **Payload** (`payload.rs`) : clés d'attributs normalisées en minuscules (RFC 7643 §2.1), URN préservées et comparées sans casse ; `schemas`, `id`, `meta`, `groups` absorbés puis ignorés ; tout autre attribut inconnu → 400 `invalidValue` (`deny_unknown_fields`).
- **`meta.location`** reconstruit depuis l'en-tête `Host` (schéma `http` : le TLS HTTP est terminé par un proxy, D5).
- **Codes** : POST → 201 (avec en-tête `Location`), PUT/PATCH → 200, DELETE → 204.

### Format d'erreur (`error.rs`)

`urn:ietf:params:scim:api:messages:2.0:Error` avec `status` (chaîne), `detail`, `scimType` quand défini :

| Cas | Statut | `scimType` |
|---|---|---|
| Filtre invalide, pagination non entière | 400 | `invalidFilter` |
| Valeur ou attribut invalide, PATCH refusé | 400 | `invalidValue` |
| `path` PATCH invalide | 400 | `invalidPath` |
| Token absent / invalide | 401 | — |
| Ressource inconnue | 404 | — |
| `userName` / `displayName` en doublon | 409 | `uniqueness` |
| Corps trop gros / timeout / délestage (couche du binaire) | 413 / 504 / 503 | — |
| Erreur interne | 500 | — (détail jamais divulgué) |

### `ServiceProviderConfig`

N'annonce que l'implémenté : PATCH oui, filtre oui (`maxResults` 200), bearer oui ; bulk, tri, changePassword, ETag : non. Écart assumé avec la RFC 7644 §4, qui suggère un SPC public : ici le token est exigé partout.

## 13. Vue LDAP

`crates/ldap/src`.

### Opérations supportées

| Opération | Comportement |
|---|---|
| Bind simple | utilisateur `uid=<userName>,ou=people,<base>` ou compte de service `LDAP_READONLY_DN` ; anonyme et mot de passe vide → `unwillingToPerform` ; autre méthode → `authMethodNotSupported` |
| Search | scopes `base`/`one`/`sub` ; filtres `=`, présence, sous-chaîne, `&`, `\|`, `!` ; sélection `*`, `+`, `1.1`, liste ; `>=`, `<=`, `~=`, extensible → `unwillingToPerform` |
| Compare | supporté (lecture pure), égalité caseIgnore |
| Extended | Who Am I? (RFC 4532) seulement, après bind ; autre OID → `protocolError` (ni StartTLS ni Password Modify) |
| Abandon / Unbind | annule l'opération visée / ferme la session |
| Add, Modify, Delete, ModifyDN | `unwillingToPerform` (annuaire en lecture seule) |

Rien sans bind (D2) : pas de recherche anonyme.

### Session et concurrence (`server.rs`, R3)

Une connexion = une session avec son état d'authentification. Les opérations hors bind s'exécutent **en parallèle** (RFC 4511 §4.1.1) ; chaque lot de réponses part en une seule écriture par l'unique écrivain de la session. Le bind est **exclusif** (§4.2.1) : il attend la fin des opérations en vol, rien ne démarre avant sa réponse. Plafonds, tous configurables (§15) : connexions par listener (au-delà : `busy` puis fermeture), opérations en vol par connexion (contre-pression TCP : la session cesse de lire), inactivité, handshake TLS, écriture (un client qui ne lit plus est déconnecté), durée de recherche (`timeLimitExceeded`).

Résultats : `max_results` = 100 (non configurable par l'environnement) combiné au `sizeLimit` client → `sizeLimitExceeded`. Profondeur de filtre max : 10. Taille de message : 32 Kio BER, plafond du codec `ldap3_proto`, non configurable.

### Recherche (`search.rs`)

Le module `Search` porte la recherche sans la connexion : de la requête décodée et de ses contrôles à une `Outcome` (les entrées à servir, le code de fin, le cookie de pagination). Ni socket ni message BER : la session (`server.rs`) exige le bind (D2), applique la limite de durée (R3, la recherche coupée est droppée), puis traduit l'`Outcome` en `SearchResultEntry` et `SearchResultDone`. Trois points d'entrée : `Search::new`, `run` (recherche paginée ou non) et `entry_at` (une entrée par son DN, pour compare).

Il tient seul les contrôles (Simple Paged Results, un autre contrôle critique est refusé), la table portée × cible (quelles entrées statiques, quelles branches de l'index), les limites (`max_results` et `sizeLimit` en non paginé, taille de page en paginé, profondeur et types de filtre) et le cookie. Les entrées viennent de l'`EntrySource` ; les entrées statiques (root DSE, base, OU, schéma) sont construites une fois au démarrage. Ses tests (`search::tests`) tournent sans TCP ni PostgreSQL, sur une source en mémoire qui tient le contrat de `EntrySource`.

### DN (`dn.rs`)

Newtype `Dn` (RFC 4514) : noms d'attributs en minuscules, valeurs exactes, échappement `, + " \ < > ;`, `#` initial, espaces de bord. Un utilisateur : `uid=<userName>,ou=people,<base>` ; un groupe : `cn=<displayName>,ou=groups,<base>`. `Dn::classify` ramène un DN à une cible (`RootDse`, `Base`, `PeopleOu`, `GroupsOu`, `Subschema`, `User`, `Group`, `Unknown`). Le DN suit le `userName` (D4), l'identité stable est `entryUUID`.

### Catalogue (`catalog.rs`), entrées (`entry.rs`) et mapping

Le **catalogue** déclare une seule fois les attributs et les classes servis : chaque attribut avec sa définition `attributeTypes` et les branches (utilisateurs, groupes) dont les entrées le portent, plus les `objectClasses` publiées. Il alimente le schéma publié, le planificateur de l'index (un attribut absent d'une branche l'écarte) et les `objectClass` des constructeurs. Un test (`catalog::tests`) construit un utilisateur et un groupe complets et exige que leurs attributs soient exactement ceux du catalogue.

Les entrées sont construites une fois, déjà résolues (`member`, `memberOf`, `manager` en DN) :

- utilisateur : `inetOrgPerson` + `posixAccount` ; `uid`, `cn` (formatted > displayName > userName), `sn` (familyName > userName), `givenName`, `displayName`, `mail`, `employeeNumber`, `departmentNumber`, `manager`, `memberOf`, `uidNumber`, `gidNumber`, `homeDirectory` ; opérationnels `entryUUID` et `pwdAccountLockedTime: 000001010000Z` si inactif ;
- groupe : `groupOfNames` + `posixGroup` (auxiliaire, rfc2307bis, D3) ; `cn`, `gidNumber`, `member` (omis si le groupe est vide : écart assumé), `entryUUID` ;
- aucun `userPassword`, jamais.

**Root DSE** : `namingContexts`, `supportedLDAPVersion: 3`, `supportedControl` (Simple Paged Results 1.2.840.113556.1.4.319), `subschemaSubentry`. **`cn=Subschema`** publié (`attributeTypes`, `objectClasses` pour les classes servies) ; il n'entre pas dans les scans subtree du suffixe (comme le root DSE), accessible par son DN.

### Index d'entrées et planificateur (`index.rs`, P0)

Une `LdapEntry` précalculée par utilisateur et groupe, tenue par le cache via `CacheObserver`, sous un `RwLock` propre jamais tenu à travers un `.await`. La recherche par branche (utilisateurs / groupes) :

1. réduit le filtre avec le catalogue de la branche (un attribut jamais présent ou un `objectClass` se décide sans lire d'entrée : souvent la branche entière est écartée) ;
2. obtient un sur-ensemble de candidats par les index d'égalité et de préfixe (utilisateurs : `uid`, `cn`, `mail`, `memberOf`, `entryUUID`, `uidNumber`, `gidNumber`, `employeeNumber` ; groupes : `cn`, `member`, `entryUUID`, `gidNumber`) ; sinon parcours de la branche ;
3. vérifie chaque candidat contre le filtre complet.

Le résultat est **toujours** celui d'un parcours naïf, ordre compris (test de propriété : `entry_index.rs` compare l'index tenu en write-through à un index reconstruit de zéro). La vue n'a pas d'autre chemin : elle exige un annuaire indexable (un adapter dont `observe` rend un observateur, en pratique `CachedDirectory`) et `serve*` refuse de démarrer sinon (`InvalidInput`).

La vue consulte l'index par le seam `EntrySource` (`source.rs`, `pub(crate)`) : `search(branche, filtre préparé, curseur, limite)` et `by_name(branche, nom)`. `EntryIndex` est l'adapter de production ; `ScriptedSource` (feature `test-support`, activée par les seules dev-dependencies) sert les tests sans base : des règles `hold` / `panic_on` sur une sonde `uid=<nom>` simulent une recherche lente ou qui panique (R3). `serve_scripted(annuaire, source, config)` est son point d'entrée. Coût mémoire : ≈ 3,4 Kio de plus par utilisateur.

`filter.rs` : `prepare` construit un `PreparedFilter` une fois par recherche (clés en minuscules une seule fois) ; chemin ASCII sans allocation ; sémantique caseIgnore épinglée par des tests de caractérisation (İ, sigma final, pas de repli ß↔ss).

### Pagination (RFC 2696)

Cookie **sans état** (rien à purger, cohérent multi-process). Il porte la dernière clé servie (étape statiques / utilisateurs / groupes, nom du RDN, `entryUUID` ; magic `LK`) et la page suivante reprend juste après : coût indépendant du rang, aucune dérive en cas d'écriture entre deux pages. Un cookie illisible, y compris l'ancien magic `LP` (rang de reprise, retiré avec le chemin sans index), est refusé (« cookie de pagination invalide »). La taille de page remplace `max_results` ; `sizeLimit` ignoré en paginé. Un cookie n'est pas lié à sa recherche (la RFC ne l'exige pas). Contrôle inconnu critique → `unavailableCriticalExtension` ; le codec n'expose pas la criticité de certains contrôles typés (traités non critiques).

### Verrouillage du bind (`bind_lockout.rs`)

État en RAM, **par instance et par listener** (LDAP et LDAPS séparés : budget multiplié, écart assumé). Clé de compte = DN en minuscules (noms et valeurs). Deux paliers : (compte, source) à `MAX` échecs (défaut 5) verrouille ce couple ; compte toutes sources à `MAX_GLOBAL` (défaut 50) verrouille pour tous. Source : IPv4 exacte, IPv6 par /64, IPv4 mappée = IPv4. Pendant le verrou : réponse `invalidCredentials` identique à un échec ordinaire (octet-identique hors msgid), ni argon2 ni base sollicités (le CPU est la cible protégée), chaque rejet audité (`bind_failure`, `detail="locked"`). Un succès remet à zéro le compteur (compte, source) mais pas le global. Table plafonnée à 65 536 entrées, balayage des entrées mortes, fail-open pour les nouvelles au-delà. `MAX = 0` désactive tout ; `MAX_GLOBAL = 0` désactive le palier global. Latence différente de l'échec ordinaire (µs contre ~50 ms) : choix assumé.

### LDAPS

TLS dès la connexion (D5), `rustls`, couple PEM `LDAP_TLS_CERT`/`LDAP_TLS_KEY` ; listener ouvert seulement si les deux sont fournis. Port 1636 par défaut (636 est privilégié). Pas de StartTLS. Handshake plafonné (`LDAP_TLS_HANDSHAKE_TIMEOUT_SECS`). Le TLS HTTP (SCIM) est assuré par un proxy.

## 14. Binaire `ldap_scim_server`

`crates/server/src`. Sous-commandes (`cmd/`) : `serve` (défaut), `migrate`, `healthcheck`, `import-ldif`, `help`. Codes de sortie : 0 succès, 1 échec, 2 usage invalide.

### Séquence de démarrage de `serve` (`cmd/serve.rs`)

1. Chargement et validation de la configuration (échec explicite si `DATABASE_URL`, token SCIM ou `LDAP_READONLY_PASSWORD` manque).
2. Migrations (connexion dédiée), puis ouverture du pool.
3. Tâche de rétention d'audit.
4. `Views::assemble(pool, config)` (`views.rs`), qui câble les deux vues sans ouvrir de port : `Kdf`, `AuditSink`, `Metrics` ; `CachedDirectory::load(PgDirectory::with_parts(pool, kdf, audit))` (chargement complet en RAM) ; `directory.watch(pool)` (LISTEN puis resync) ; application HTTP (SCIM durci + `/metrics`, `/healthz`, `/readyz`) ; `LdapConfig` de la vue LDAP.
5. Listener SCIM sur `SCIM_BIND`.
6. Listener LDAP, puis LDAPS si cert + clé.
7. `READY=1` vers systemd (no-op hors systemd), watchdog optionnel.

`Views::assemble` est aussi ce que les tests d'intégration appellent (`server/tests/common`) : le câblage sous test est celui de la production, seuls les listeners diffèrent.

### Arrêt gracieux

`SIGTERM`/`SIGINT` : `STOPPING=1`, drain SCIM (deadline 10 s), listeners LDAP/LDAPS refermés **sans traquer les sessions établies** (les clients LDAP réessaient), vidage de l'audit des binds (5 s au plus ; lignes abandonnées comptées dans un log `ERROR`), arrêt du watcher NOTIFY (1 s), fermeture du pool, sortie **code 0** même en cas de dépassement de deadline.

### Durcissement HTTP (`hardening.rs`)

Couche posée sur le seul router SCIM (les sondes y échappent) : 1. délestage (`SCIM_MAX_CONCURRENCY`, 503 + `Retry-After: 1`, pas de file) ; 2. taille de corps (`SCIM_MAX_BODY_BYTES`, 413, `Content-Length` refusé avant lecture, chunked coupé à la lecture) ; 3. timeout (`SCIM_REQUEST_TIMEOUT_SECS`, 504 ; une écriture abandonnée avant `COMMIT` est annulée par PostgreSQL, une écriture commitée non encore reflétée est rattrapée par NOTIFY). Réponses au format SCIM.

### Santé (`health.rs`, `metrics.rs`)

- `GET /healthz` : liveness, 200 `{"status":"ok","uptime_secs","version"}` sans toucher la base (contrat figé).
- `GET /readyz` : 200 seulement si `SELECT 1` répond en < 1 s **et** la `FreshnessSource` branchée dit le cache à jour (aujourd'hui `AlwaysFresh`, c'est un seam). 503 sinon, corps détaillé sans secret. Conséquence assumée : PostgreSQL injoignable retire *toutes* les instances de la rotation même si la RAM sait encore servir.
- Aucun des deux n'est authentifié ni compté dans les métriques.

### `import-ldif` (`import.rs`, `ldif.rs`, `cmd/import_ldif.rs`)

Migration depuis OpenLDAP / OpenDJ / IBM SDS. Deux temps : `plan` traduit sans accès base (`--dry-run` s'arrête là), `apply` écrit (utilisateurs, puis managers pour tolérer les cycles, puis groupes et membres). Le fichier est lu **en entier** avant toute écriture (une erreur de syntaxe avec numéro de ligne n'importe rien). Chaque entrée est indépendante, l'import est idempotent (existant détecté par nom *avant* l'écriture). Règles de traduction : voir README « Migrer depuis… ». Écritures auditées (source `import`, acteur `import-ldif`) et propagées par NOTIFY aux instances qui servent. Refusés : `changetype` autre que `add`, valeurs par URL, contrôles.

### `healthcheck`

Requête HTTP/1.1 minimale sur la bibliothèque standard (sans runtime), lit `SCIM_BIND` (`0.0.0.0` → `127.0.0.1`), options `--addr` et `--path`. Sonde de l'image Docker (distroless, sans `curl`).

## 15. Configuration

`config.rs`. Priorité : défauts < fichier TOML (`LDAP_SCIM_CONFIG`) < variables d'environnement non vides. Les clés TOML sont les noms de variables en minuscules. Une valeur mal formée ou hors bornes refuse le démarrage en nommant la variable.

| Domaine | Variables (défaut) |
|---|---|
| Base | `DATABASE_URL` (**exigée**), `DB_MAX_CONNECTIONS` (32), `DB_MIN_CONNECTIONS` (2), `DB_ACQUIRE_TIMEOUT_SECS` (5), `DB_STATEMENT_TIMEOUT_MS` (30000, 0 = off) |
| SCIM | `SCIM_BIND` (`0.0.0.0:8888`), `SCIM_BEARER_TOKEN` (liste), `SCIM_NAMED_TOKENS`, `SCIM_REQUEST_TIMEOUT_SECS` (30), `SCIM_MAX_BODY_BYTES` (1 Mio, ≥ 1024), `SCIM_MAX_CONCURRENCY` (512) |
| LDAP | `LDAP_BIND` (`0.0.0.0:1389`), `LDAP_BASE_DN` (`dc=example,dc=org`), `LDAP_READONLY_DN`, `LDAP_READONLY_PASSWORD` (**exigé**), `LDAP_MAX_CONNECTIONS` (10000), `LDAP_MAX_INFLIGHT` (64), `LDAP_IDLE_TIMEOUT_SECS` (300), `LDAP_WRITE_TIMEOUT_SECS` (30), `LDAP_MAX_SEARCH_SECS` (60) |
| LDAPS | `LDAP_TLS_BIND` (`0.0.0.0:1636`), `LDAP_TLS_CERT`, `LDAP_TLS_KEY`, `LDAP_TLS_HANDSHAKE_TIMEOUT_SECS` (10) |
| Verrouillage | `LDAP_BIND_LOCKOUT_MAX` (5), `_MAX_GLOBAL` (50), `_WINDOW_SECS` (60), `LDAP_BIND_LOCKOUT_SECONDS` (300) |
| Mots de passe | `PASSWORD_ARGON2_M_KIB` (19456), `_T` (2), `_P` (1), `PASSWORD_KDF_MAX_PARALLEL` (cœurs/2, 0 = auto) |
| Audit | `AUDIT_RETENTION_DAYS` (90) |
| Logs | `RUST_LOG` (`info`), `LOG_JSON` (`1` : JSON) |

La table de référence côté exploitation est dans README « Configuration » et « Variables d'exploitation ».

## 16. Sécurité

| Sujet | Mesure |
|---|---|
| Injection SQL | paramètres liés, liste blanche de colonnes, aucun nom issu d'une entrée |
| Mots de passe | argon2id, hash absent des vues, des logs et de l'audit ; temps de vérification constant (un calcul) ; schémas hérités vérifiés en temps constant |
| Énumération de comptes | mêmes réponse et même coût pour inconnu / inactif / mauvais mot de passe |
| Force brute LDAP | verrouillage deux paliers, audité (§13) |
| Auth SCIM | Bearer sur tout `/scim/v2` ; comparaison en temps constant ; rotation sans coupure ; tokens nommés = acteurs d'audit |
| Accès LDAP | pas d'anonyme (D2), bind obligatoire avant toute opération |
| Déni de service | plafonds LDAP (connexions, opérations en vol, inactivité, écriture, durée de recherche, profondeur de filtre, taille de message), délestage et limites HTTP, KDF borné, tables mémoire plafonnées |
| Transport | LDAPS natif ; HTTPS par proxy inverse |
| Secrets | uniquement via environnement ou fichier hors dépôt ; absence = refus de démarrer |
| Conteneur / hôte | image distroless non-root ; unité systemd durcie (`systemd-analyze security` 1,2) |
| Supply chain | `cargo deny` en CI (licences, RustSec, sources crates.io) ; `Cargo.lock` verrouillé |

Points d'attention : (1) `/metrics`, `/healthz`, `/readyz` ne sont pas authentifiés : à réserver au réseau interne. (2) Les hash sont en RAM du processus et dans les dumps : traiter sauvegardes et dumps mémoire comme la base. (3) Le palier de verrouillage par source est inopérant derrière un répartiteur sans PROXY protocol (toutes les connexions ont la même source).

## 17. Observabilité

**Logs** `tracing`, un événement par écriture (avec auteur et source). **Métriques** `GET /metrics` (texte Prometheus 0.0.4, sans Bearer) :

| Famille | Contenu |
|---|---|
| `http_requests_total{view,method,status_code}`, `http_request_duration_seconds{route,method,status_class}` | vue SCIM, route en *gabarit* (cardinalité bornée), `unmatched` hors routes |
| `ldap_binds_total{result}`, `ldap_connections_{total,active}`, `ldap_connections_refused_total`, `ldap_operations_in_flight`, `ldap_operation_duration_seconds{op}`, `ldap_bind_lockouts_total{scope}`, `ldap_bind_locked_total` | vue LDAP |
| `process_*`, `tokio_runtime_*` | `/proc/self` (Linux) et API stable du runtime |
| `password_kdf_operations_total{op}` | calculs argon2id |
| `audit_records_{enqueued,written,rejected}_total`, `audit_write_failures_total`, `audit_records_pending` | écrivain d'audit (un `pending` qui monte = PostgreSQL en retard) |
| `cache_entries{kind}`, `cache_resyncs_total{kind}`, `cache_resync_failures_total`, `cache_events_total{result}`, `cache_event_apply_seconds_sum`, `cache_listen_losses_total`, `cache_last_sync_age_seconds` | cache et synchro (alerter si l'âge dépasse l'intervalle de resync de 5 min) |
| `db_pool_connections{state}`, `db_pool_max_connections` | pool PostgreSQL (`in_use` collé au maximum = attente d'une connexion) |

## 18. Déploiement et exploitation

- **Docker** (`Dockerfile`) : builder `rust:1.99-slim-trixie`, runtime distroless `cc-debian13:nonroot` (UID 65532), `HEALTHCHECK` par `healthcheck`, migrations embarquées, ports 8888/1389/1636, `BUILD_JOBS` pour borner la compilation. Épingler les images par digest pour un build reproductible.
- **systemd** (`deploy/ldap-scim.service`) : `Type=notify`, `LimitNOFILE=1048576`, `TimeoutStopSec=20` (> drain 10 s), durcissement complet, watchdog optionnel (`WatchdogSec=30s`).
- **Multi-instance** : N instances derrière un load-balancer, même base, synchro par NOTIFY. Probes `/healthz` (liveness) et `/readyz` (readiness). `migrate` en job d'initialisation avant les instances.
- **CI** (`.github/workflows/ci.yml`) : `cargo fmt --check`, `cargo clippy -D warnings`, tests contre `postgres:17` (base migrée et seedée par `migrate`), `cargo deny check`.
- **Sauvegarde / PRA** : `scripts/backup.sh` (`pg_dump -Fc`, zstd, rétention 14) ; procédure de restauration pas à pas et testée dans `docs/PRA.md`. RPO = fréquence du cron ; l'index RAM se reconstruit au démarrage. Après une restauration *logique*, remettre à niveau les `change_xid` (§7).
- **Démonstration** : `scripts/demo-seed.sh` génère une entreprise fictive de 5000 comptes et 5000 groupes (`demo_ldif.py`, déterministe), puis la charge par `import-ldif` dans la base `ldap_scim_demo`, à part de la base de dev. `demo-app/` est un client LDAP de référence : il recherche le DN sous le compte de service, fait un bind avec le mot de passe saisi, relit l'utilisateur par `entryUUID` à chaque requête et pagine au-delà de la limite de 100 entrées. Il a son propre README et `start-demo.sh` lance l'ensemble.
- **Dimensionnement** : mémoire ≈ index RAM (utilisateurs + entrées LDAP) ; le pool PostgreSQL ne sert qu'aux écritures, à l'audit et à la synchro ; `PASSWORD_KDF_MAX_PARALLEL` arbitre débit de binds contre latence des recherches pendant une rafale (BENCH.md).

## 19. Tests et qualité

Près de 500 fonctions de test (tests unitaires dans les modules, tests d'intégration dans `crates/*/tests`).

```bash
docker compose up -d                               # PostgreSQL de test sur 127.0.0.1:55432
cargo test -q -p ldap_scim_ldap --test entry_index # un fichier
cargo test -q --workspace 2>&1 | tail -n 40        # tout
cargo clippy -q --workspace --all-targets --message-format=short -- -D warnings
cargo fmt --all
```

- Les bases de test se créent seules au premier test (`ldap_scim_crud`, `_audit`, `_ldap`, `_ldaps`, `_m3`…) ; la base de dev seedée n'est jamais écrite. L'adresse PostgreSQL est lue **à la compilation** (`LDAP_SCIM_TEST_PG`, défaut dans `.cargo/config.toml`).
- Le support de test vit dans `crates/testkit` : `database(nom)` (base persistante, installée une fois par processus : création, migrations, séquences POSIX alignées), `fresh_database(nom)` et `fresh_url(nom)` (base recréée vide à chaque appel, pour les comptages exacts et les tests qui lancent le binaire), `dev_pool()` (base de dev, en lecture). Un nouveau fichier de test n'écrit aucune mise en place : il appelle `database("ldap_scim_<nom>")`.
- Les tests qui montent les deux vues (`m5_consistency`, `cache_consistency`) passent par `server/tests/common` et `Views::assemble`, le câblage de `serve::run`.
- Les seuils de performance (PATCH de 100 ms sur un gros groupe) ne valent qu'en build optimisé.
- Familles : `core/tests` (cache, filtres, KDF, PG, sync, audit, équivalences), `scim/tests` (lecture M1, CRUD M2, jetons nommés), `ldap/tests` (vue, index d'entrées, LDAPS, pagination, lockout, sessions, arrêt, pushdown de sous-chaînes), `server/tests` (M1 à M5 de bout en bout, cohérence cache, exploitation, import, rétention d'audit).
- Tests de propriété / d'équivalence à connaître : `filter_equivalence`, `cache_filter` (RAM ≡ SQL), `patch_equivalence` (PG ≡ mémoire), tests du planificateur LDAP (index ≡ parcours naïf).
- Les tests LDAPS génèrent un certificat auto-signé (`rcgen`).
- Clients de charge : `crates/ldap/examples/ldap_bench.rs`, `crates/scim/examples/scim_bench.rs` (méthode et chiffres dans BENCH.md).

## 20. Performance

Mesures complètes et reproductibles dans [BENCH.md](../BENCH.md) ; la revue qui a motivé les chantiers est dans [docs/REVUE-PRODUCTION.md](REVUE-PRODUCTION.md). Repères (10 000 utilisateurs, même machine) : recherche `(uid=X)` de l'ordre de 90 000 à 120 000 op/s contre 27 000-40 000 pour OpenDJ ; sous-chaîne `(uid=X*)` ≈ 33 000 op/s contre ≈ 410 ; mémoire 261 Mo contre 649 Mo. Leviers : lectures en RAM sans aller-retour SQL, entrées LDAP précalculées avec planificateur, bind en RAM, KDF hors des workers du runtime, écritures sans verrou de cache, mimalloc + LTO fat. Objectif posé (2026-12-07) : plus rapide qu'OpenDJ sur tous les chemins de lecture réalistes ; aucune lecture ne dépend de PostgreSQL ; une écriture ne bloque jamais les lectures.

## 21. Écarts connus et limites

Hors périmètre (SPEC) : `/Bulk`, `/Me`, tri, ETag (`If-Match`), écritures LDAP, SASL, StartTLS, groupes imbriqués, multi-tenant.

Écarts assumés, déjà consignés dans SPEC.md :

- `/metrics`, `/healthz`, `/readyz` sans Bearer.
- LDAPS par défaut sur 1636 (636 est privilégié).
- Taille de message LDAP = celle du codec (32 Kio), non configurable ; `max_results` LDAP non configurable par l'environnement.
- Un groupe vide omet `member` (un `groupOfNames` strict l'exigerait).
- Fenêtre d'incohérence inter-instances de ~1-6 ms ; pas de sticky routing fourni.
- Verrouillage du bind par instance et par listener (budgets multipliés) ; latence d'un rejet verrouillé différente de celle d'un échec.
- Audit des binds *au moins une fois* ; SIGKILL perd la file en mémoire.
- `DELETE` SQL direct sans pierre tombale invisible au resync (il faut `reload()` ou redémarrer).
- `lower()` PostgreSQL ≠ `to_lowercase` Rust sur le sigma final grec ; l'ordre RAM (octet) suppose la collation réduite à l'octet de l'image `postgres:*-alpine`.
- Cookie de pagination LDAP non lié à sa recherche.
- Critère **[humain]** M3 (test avec un IdP réel, Okta ou Entra ID) : voir SPEC.md pour l'état.

## 22. Guide du contributeur

| Je veux… | Je modifie |
|---|---|
| ajouter un attribut utilisateur | migration SQL, `model.rs`, `pg/rows.rs` (`USER_COLUMNS`), `pg/write.rs`, `patch.rs`, `filter/compile.rs` **et** `filter/eval.rs`, `cache.rs` (si indexé), `scim/payload.rs`, `scim/defs.rs` (schéma), `ldap/entry.rs` **et** `ldap/catalog.rs` (+ `index.rs` si filtrable), SPEC.md (mapping) |
| autoriser un nouvel opérateur de filtre | `scim.pest`, `parser.rs`, `compile.rs`, `eval.rs`, tests d'équivalence |
| ajouter une règle PATCH | `core/src/patch.rs` uniquement (PG et mémoire la partagent) |
| ajouter un schéma de hash hérité | `kdf/schemes.rs` + test dans `core/tests/kdf.rs` |
| ajouter un paramètre de config | `server/src/config.rs` (validation), `views.rs` ou `cmd/serve.rs` (câblage), README, `.env.example` ; un réglage de la vue LDAP (verrouillage, plafonds de session) va dans `LdapLimits` (`ldap/src/config.rs`) : défaut, variable `LDAP_*` et validation s'y écrivent, le binaire l'embarque |
| ajouter une métrique | `server/src/metrics.rs` (ou `ldap/src/metrics.rs`), README « Métriques d'exploitation » |
| ajouter une sous-commande | un module dans `server/src/cmd/`, une variante de `Command`, une ligne de `USAGE` |
| changer le câblage des deux vues (annuaire, audit, métriques, config LDAP) | `server/src/views.rs` : `serve::run` et les tests d'intégration le partagent |
| écrire un test d'intégration sur PostgreSQL | `ldap_scim_testkit::database("ldap_scim_<nom>")` ; deux vues sur un annuaire : `server/tests/common` |
| changer ce que le cache demande à sa source (nouvelle lecture, nouvelle écriture) | `core/src/source.rs` (trait), `pg/mod.rs` (adapter PostgreSQL), l'adapter scripté de `core/tests/cache_races.rs` |
| indexer un attribut LDAP | `ldap/src/index.rs` (index + planificateur ; l'attribut doit être au `catalog.rs`), test d'équivalence au parcours naïf |
| changer la portée, la pagination ou les limites d'une recherche LDAP | `ldap/src/search.rs` (testable sans TCP), SPEC.md si le comportement change |

Conventions (CLAUDE.md) : commentaires, docs et messages de commit en français, identifiants en anglais ; commit `Crate : ce qui change (ID du chantier)` ; toute évolution de comportement ou d'exploitation met à jour SPEC.md ou README.md dans le même commit ; toute écriture passe par le Core avec auteur et source et émet un événement `tracing` ; deux implémentations d'une même sémantique (SQL / RAM, PG / mémoire) restent liées par un test d'équivalence.
