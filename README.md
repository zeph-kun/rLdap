# ldap_scim : annuaire d'identités SCIM 2.0 + LDAP

Un annuaire central d'utilisateurs et de groupes — la source de vérité
d'une organisation — écrit en Rust et exposé par deux protocoles :

- **SCIM 2.0** (REST/JSON, RFC 7643/7644) : les IdP et outils RH
  (Okta, Entra ID, Workday) y provisionnent les comptes ;
- **LDAP v3** (RFC 4510-4515) : les applications legacy y authentifient
  les utilisateurs (bind) et y font leurs recherches.

Le défi d'architecture : **une seule donnée, deux vues**. Un seul
binaire, un seul stockage, deux adaptateurs de protocole. L'annuaire se
modifie par SCIM et se consomme par LDAP ; chaque écriture et chaque
tentative de bind laisse une trace d'audit persistante.

## Architecture

```
IdP / outil RH ──► Vue SCIM (HTTP 8888) ──┐
                                          ├──► Core ──► PostgreSQL
                                          │      │
Apps legacy ─────► Vue LDAP (TCP 1389) ───┘      └──► audit_log (M6)
                  Vue LDAPS (1636, optionnel)

Prometheus ──────► GET /metrics (M6)
```

- **Core** (`crates/core`) : modèle, règles métier, mapping, stockage
  PostgreSQL, audit. Lui seul accède à la base ; lui seul écrit dans
  `audit_log`.
- **Vues** (`crates/scim`, `crates/ldap`) : adaptateurs de protocole qui
  traduisent leurs requêtes vers le Core. Aucune connaissance de SQL, du
  hachage, ou de PostgreSQL.
- **Binaire** (`crates/server`) : sert les deux vues + `/metrics`, se
  configure par fichier TOML et/ou variables d'environnement.

| Besoin | Choix |
|---|---|
| Runtime, HTTP | `tokio`, `axum` |
| Stockage | PostgreSQL avec `sqlx` (Docker Compose en dev et en test) |
| Protocole LDAP serveur | `ldap3_proto` |
| Client LDAP (tests) | `ldap3` |
| Mots de passe | `argon2` (argon2id), jamais stockés en clair |
| TLS serveur (LDAPS) | `rustls` + `tokio-rustls` (décision D5 : LDAPS natif) |
| Filtrage SCIM | grammaire `pest` → AST typé → évaluation sur l'index RAM (SQL à paramètres liés côté `PgDirectory`) |
| Logs | `tracing` |
| Métriques | exposition Prometheus texte (M6) |

## Installation

Prérequis : `rustup` (la chaîne Rust 1.99 figée par
`rust-toolchain.toml` s'installe au premier `cargo`), Docker (pour
PostgreSQL), et les outils OpenLDAP (`ldap-utils`) pour tester la vue
LDAP.

```bash
git clone <le-dépôt> && cd ldap_scim
cp .env.example .env        # puis éditer les secrets (token, mots de passe)
docker compose up -d        # PostgreSQL 17 sur localhost:55432
set -a && source .env && set +a   # le binaire lit l'environnement, pas .env
cargo run
```

Le binaire applique les migrations au démarrage, écoute SCIM sur
`$SCIM_BIND` (défaut `0.0.0.0:8888`), LDAP sur `$LDAP_BIND` (défaut
`0.0.0.0:1389`), et LDAPS sur `$LDAP_TLS_BIND` (défaut `0.0.0.0:1636`)
si et seulement si un couple certificat + clé est fourni. Sans
`SCIM_BEARER_TOKEN` (ou `SCIM_NAMED_TOKENS`) ni `LDAP_READONLY_PASSWORD`, il refuse de démarrer
avec un message explicite.

Le jeu de données de démonstration (`migrations/0002`) crée `alice`,
`bob` et `carol` (inactif), les groupes `engineering` et `sales` — sans
mot de passe : il se pose par SCIM (voir ci-dessous).

## Configuration

Deux sources, dans cet ordre : fichier TOML optionnel, puis variables
d'environnement qui **écrasent** le fichier. Une variable définie mais
vide est ignorée (la valeur du fichier reste).

```bash
export LDAP_SCIM_CONFIG=/etc/ldap_scim/config.toml   # optionnel
```

```toml
# /etc/ldap_scim/config.toml — les champs absents gardent leurs défauts.
database_url = "postgresql://ldap_scim:ldap_scim@localhost:55432/ldap_scim"
scim_bind = "0.0.0.0:8888"
ldap_bind = "0.0.0.0:1389"
ldap_tls_bind = "0.0.0.0:1636"
ldap_base_dn = "dc=example,dc=org"
ldap_readonly_dn = "cn=readonly,dc=example,dc=org"
ldap_readonly_password = "…"     # secret : fichier hors du dépôt
scim_bearer_token = "…"          # secret : fichier hors du dépôt
# ldap_tls_cert = "/etc/ssl/ldap_scim/cert.pem"  # les deux => LDAPS actif
# ldap_tls_key  = "/etc/ssl/ldap_scim/key.pem"
# log_level = "ldap_scim=debug,tower_http=info"
```

| Variable | Rôle | Défaut / exigence |
|---|---|---|
| `DATABASE_URL` | DSN PostgreSQL | **exigée** |
| `SCIM_BEARER_TOKEN` | token Bearer de toute la vue SCIM | **exigé** |
| `SCIM_NAMED_TOKENS` | tokens Bearer nommés `nom:secret,nom2:secret2` ; le nom est l'acteur d'audit des écritures | aucun |
| `LDAP_READONLY_PASSWORD` | mot de passe du compte de service LDAP (D2) | **exigé** |
| `LDAP_SCIM_CONFIG` | chemin du fichier TOML optionnel | aucun |
| `SCIM_BIND` | écoute HTTP (SCIM + `/metrics`) | `0.0.0.0:8888` |
| `LDAP_BIND` | écoute LDAP PLAIN | `0.0.0.0:1389` |
| `LDAP_TLS_BIND` | écoute LDAPS | `0.0.0.0:1636` |
| `LDAP_TLS_CERT` / `LDAP_TLS_KEY` | couple PEM : les deux ensemble activent le LDAPS | désactivé |
| `LDAP_BASE_DN` | racine de l'annuaire | `dc=example,dc=org` |
| `LDAP_READONLY_DN` | DN du compte de service | `cn=readonly,dc=example,dc=org` |
| `LDAP_BIND_LOCKOUT_MAX` | échecs de bind par (compte, IP) avant verrouillage ; `0` désactive tout | `5` |
| `LDAP_BIND_LOCKOUT_MAX_GLOBAL` | échecs par compte, toutes IP, avant verrouillage ; `0` désactive ce palier | `50` |
| `LDAP_BIND_LOCKOUT_WINDOW_SECS` / `LDAP_BIND_LOCKOUT_SECONDS` | fenêtre de comptage / durée du verrou | `60` / `300` |
| `LDAP_MAX_CONNECTIONS` | connexions simultanées par listener (au moins `1`) | `10000` |
| `LDAP_MAX_INFLIGHT` | opérations en attente par connexion avant d'arrêter de lire (au moins `1`) | `64` |
| `LDAP_IDLE_TIMEOUT_SECS` | fermeture d'une connexion inactive ; `0` = jamais | `300` |
| `LDAP_TLS_HANDSHAKE_TIMEOUT_SECS` | durée maximale du handshake LDAPS | `10` |
| `LDAP_WRITE_TIMEOUT_SECS` | déconnexion d'un client qui ne lit plus | `30` |
| `LDAP_MAX_SEARCH_SECS` | durée maximale d'une recherche | `60` |
| `AUDIT_RETENTION_DAYS` | âge maximal des lignes d'`audit_log` | `90` |
| `PASSWORD_ARGON2_M_KIB` / `_T` / `_P` | coût argon2id ; un changement re-hache chaque compte à son prochain bind réussi | `19456` / `2` / `1` |
| `PASSWORD_KDF_MAX_PARALLEL` | calculs de mot de passe simultanés ; plus haut = plus de binds/s, moins de recherches pendant une rafale ([BENCH.md](BENCH.md)) ; `0` = auto | cœurs / 2 |
| `RUST_LOG` | filtre de logs `tracing` | `info` |
| `LOG_JSON` | `1` => logs JSON pour les collecteurs (Loki/ELK) | désactivé |

## Exploitation (production)

### Sous-commandes du binaire

```bash
ldap_scim_server              # = serve : sert SCIM + LDAP (migrations au démarrage)
ldap_scim_server migrate      # applique les migrations puis sort (job d'init, CI)
ldap_scim_server healthcheck  # sonde /healthz en local : code 0 si 200, 1 sinon
ldap_scim_server healthcheck --addr 10.0.0.5:8888 --path /readyz
ldap_scim_server import-ldif export.ldif      # importe un export LDIF (voir plus bas)
ldap_scim_server help
```

`migrate` n'exige que `DATABASE_URL` (ni token SCIM ni mot de passe
LDAP) et reste idempotent : un job d'initialisation Kubernetes ou une
étape de CI prépare la base avant les instances. Les migrations passent
par une connexion dédiée, hors pool et sans `statement_timeout`.
`healthcheck` lit `SCIM_BIND` comme le serveur (`0.0.0.0` devient
`127.0.0.1`) et parle HTTP/1.1 sans dépendance externe : c'est la sonde
de l'image Docker. Codes de sortie : 0 succès, 1 échec, 2 usage invalide.

### Migrer depuis OpenLDAP, OpenDJ ou IBM SDS : `import-ldif`

```bash
slapcat -b dc=example,dc=org > export.ldif          # ou ldapsearch -LLL …
ldap_scim_server import-ldif --dry-run export.ldif  # traduit, n'écrit rien
ldap_scim_server import-ldif export.ldif            # écrit (DATABASE_URL exigée)
```

Le fichier est lu et traduit en entier avant toute écriture : une erreur
de syntaxe (avec son numéro de ligne) n'importe rien. Ensuite chaque
entrée est écrite pour elle-même ; le rapport donne ce qui est créé, ce
qui existait déjà, les erreurs et les avertissements. Code de sortie 1
s'il reste une erreur d'entrée. Relancer le même fichier est sans danger :
un compte ou un groupe déjà présent est laissé tel quel (attention : le
jeu de démonstration `alice`, `bob`, `carol`, `engineering`, `sales`
existe sur toute base migrée, et masque un compte de même nom du LDIF).

| Dans le LDIF | Dans l'annuaire |
|---|---|
| `inetOrgPerson`, `person`, `organizationalPerson`, `posixAccount` | utilisateur ; `uid` → `userName` |
| `groupOfNames`, `groupOfUniqueNames`, `posixGroup` | groupe ; `cn` → `displayName` ; `member`, `uniqueMember` (DN) et `memberUid` → membres |
| `uidNumber`, `gidNumber`, `homeDirectory` | repris tels quels (les fichiers appartiennent à ces numéros) ; absents, le Core les attribue. Les séquences avancent au-delà. Un numéro déjà pris est une erreur d'entrée |
| `userPassword` : `{SSHA*}`, `{SHA*}`, PBKDF2, bcrypt, sha-crypt, argon2 | gardé tel quel, re-haché en argon2id au premier bind réussi |
| `userPassword` : `{CLEARTEXT}…` ou sans schéma | haché en argon2id |
| `userPassword` : autre schéma (`{MD5}`, `{SMD5}`, `{AES}`…) | compte créé sans mot de passe, avec un avertissement (le secret n'est jamais affiché) |
| `pwdAccountLockedTime` | `active: false` |
| `manager` | `manager` (résolu après tous les comptes : les cycles passent) |
| autres attributs (`loginShell`…) | ignorés, comptés au rapport |

Les `id` sont nouveaux (`entryUUID` n'est pas repris). Un membre qui n'est
pas un utilisateur importé ou existant (groupe imbriqué, compte hors du
fichier) est ignoré avec un avertissement qui le nomme. Les écritures sont
auditées avec la source `import` et l'acteur `import-ldif`, et les
instances qui servent déjà reçoivent chaque écriture par NOTIFY. Hors
périmètre : `changetype` autre que `add`, valeurs par URL
(`attr:< file://…`), contrôles LDIF.

### Jeu de démonstration : `scripts/demo-seed.sh`

```bash
./scripts/demo-seed.sh            # base ldap_scim_demo, 5000 comptes, 5000 groupes
./scripts/demo-seed.sh --reset    # repart d'une base vide
DATABASE_URL=postgresql://ldap_scim:ldap_scim@localhost:55432/ldap_scim_demo \
SCIM_BEARER_TOKEN=… LDAP_READONLY_PASSWORD=… ./target/release/ldap_scim_server
```

`scripts/demo_ldif.py` génère une entreprise fictive (déterministe pour
une graine donnée), que le script charge par `import-ldif` dans une base
dédiée, sans toucher à la base de dev `ldap_scim`. Le jeu contient
13 départements, 8 sites, un organigramme à 4 niveaux (`manager`), environ 3 %
de comptes verrouillés, un mot de passe commun `{SSHA}` (`Demo-2026!`)
et des groupes `tous-les-salaries`, `managers`, `dept-*`, `site-*`,
`equipe-*`, `app-<appli>-{utilisateurs,admins,lecteurs}`, `projet-*`,
`liste-*`, `gt-*` et des comités. Variables : `DEMO_DB`, `DEMO_USERS`,
`DEMO_GROUPS`, `DEMO_PASSWORD`, `DEMO_SEED`. L'import prend environ une minute.

### Application de démonstration : `demo-app/`

Un client LDAP réaliste, hors workspace Rust : frontend Next.js, backend
NestJS (`ldapts`), base propre en PostgreSQL via Prisma. Le client couvre
la connexion par bind, l'autorisation par groupe (`memberOf`),
l'organigramme (`manager`), la recherche et la pagination, ainsi que la
révocation à l'appel suivant après une écriture SCIM.
`./demo-app/start-demo.sh` lance l'annuaire sur la base `ldap_scim_demo`,
puis le backend et le frontend. Le mode d'emploi et le scénario SCIM en
direct sont dans [demo-app/README.md](demo-app/README.md).

### Variables d'exploitation

| Variable | Rôle | Défaut |
|---|---|---|
| `DB_MAX_CONNECTIONS` | taille maximale du pool PostgreSQL | `32` |
| `DB_MIN_CONNECTIONS` | connexions gardées ouvertes | `2` |
| `DB_ACQUIRE_TIMEOUT_SECS` | attente maximale d'une connexion libre | `5` |
| `DB_STATEMENT_TIMEOUT_MS` | `statement_timeout` posé sur chaque connexion (`0` : désactivé) | `30000` |
| `SCIM_REQUEST_TIMEOUT_SECS` | durée maximale d'une requête SCIM, corps compris (→ 504) | `30` |
| `SCIM_MAX_BODY_BYTES` | taille maximale d'un corps de requête SCIM (→ 413), au moins 1024 | `1048576` |
| `SCIM_MAX_CONCURRENCY` | requêtes SCIM simultanées, délestage au-delà (→ 503) | `512` |

Mêmes règles que les autres variables : le fichier TOML les accepte en
minuscules (`db_max_connections = 64`), une valeur mal formée ou hors
bornes refuse le démarrage avec un message qui la nomme.

Le pool ne sert qu'aux écritures, à l'audit et à la synchro : les
lectures sont servies depuis l'index RAM. Le timeout d'acquisition court
fait échouer vite une requête quand la base est saturée ou injoignable,
au lieu de l'empiler 30 s.

### Durcissement HTTP de la vue SCIM

Trois limites, toutes au format d'erreur SCIM
(`urn:ietf:params:scim:api:messages:2.0:Error`) :

- **délestage** : au-delà de `SCIM_MAX_CONCURRENCY` requêtes en vol,
  `503` immédiat avec `Retry-After: 1`, sans file d'attente ;
- **taille de corps** : `Content-Length` trop grand refusé en `413` sans
  lire le corps ; un corps chunked est coupé à la lecture, même `413`.
  Les IdP ajoutent les membres par `PATCH` en lots, bien sous 1 Mio ; un
  `PUT` qui remplace un groupe entier pèse environ 50 octets par membre
  (≈ 5 Mio pour 100 000 membres) : relever `SCIM_MAX_BODY_BYTES` si un
  client procède ainsi ;
- **timeout** : `504` au-delà de `SCIM_REQUEST_TIMEOUT_SECS`. Une
  écriture abandonnée avant son `COMMIT` est annulée par PostgreSQL ;
  une écriture commitée mais pas encore reflétée en RAM est rattrapée
  par la synchro `NOTIFY`.

`/healthz`, `/readyz` et `/metrics` échappent à ces limites : une
instance saturée répond encore à ses sondes.

### Santé : `GET /healthz` (liveness) et `GET /readyz` (readiness)

Les deux **sans authentification**, côté SCIM.

`/healthz` (contrat figé) : 200 + `{"status":"ok","uptime_secs":N,"version":"..."}`
dès que le processus sert HTTP, sans toucher la base. C'est la sonde de
liveness : un échec justifie un redémarrage.

`/readyz` : 200 seulement si PostgreSQL répond à `SELECT 1` en moins
d'une seconde **et** si la source de fraîcheur du cache le dit à jour ;
503 sinon. C'est la sonde de readiness : un échec retire l'instance de
la rotation du load-balancer sans la redémarrer. Conséquence assumée :
PostgreSQL injoignable rend toutes les instances non prêtes, alors que
l'index RAM sert encore les lectures et les binds.

```bash
curl -s http://localhost:8888/healthz
# {"status":"ok","uptime_secs":42,"version":"0.1.0"}
curl -s http://localhost:8888/readyz
# {"status":"ready","checks":{"postgres":"ok","cache":"ok"}}
# 503 : {"status":"unavailable","checks":{"postgres":"timeout","cache":"ok"}}
```

La source de fraîcheur est un seam (`health::FreshnessSource`, trait
ou fermeture fournie au câblage) : aujourd'hui `AlwaysFresh`, demain
l'âge de la dernière synchro du cache.

Kubernetes :

```yaml
livenessProbe:  { httpGet: { path: /healthz, port: 8888 }, periodSeconds: 10 }
readinessProbe: { httpGet: { path: /readyz,  port: 8888 }, periodSeconds: 5 }
```

### Arrêt gracieux

`SIGTERM` (docker stop, systemctl stop, k8s) ou Ctrl-C : le drain SCIM
laisse partir les requêtes en vol, les listeners LDAP/LDAPS referment
leurs ports, le processus sort **code 0** — avec une deadline de 10 s :
un client muet ne retient pas l'arrêt (au-delà, arrêt forcé, code 0
quand même). L'audit des binds encore en file est ensuite écrit (5 s au
plus ; les lignes abandonnées sont comptées dans un log `ERROR`).

```bash
kill -TERM <pid>   # ou systemctl stop ldap-scim
# logs : "arrêt gracieux demandé" -> "arrêt gracieux : drain des vues" -> "arrêt propre (code 0)"
```

### Logs

`LOG_JSON=1` => une ligne JSON par événement (`tracing_subscriber`
fmt json) ; par défaut le format texte lisible reste inchangé. Le filtre
reste `RUST_LOG` (ex. `RUST_LOG=ldap_scim=info,tower_http=warn`).

### Image Docker

```bash
docker build -t ldap_scim:latest .             # --build-arg BUILD_JOBS=4 pour borner la compilation
docker run --rm -e DATABASE_URL=... ldap_scim:latest migrate   # job d'init (optionnel)
docker run -d --name ldap_scim \
  -e DATABASE_URL=postgresql://ldap_scim:*****@db:5432/ldap_scim \
  -e SCIM_BEARER_TOKEN=***** -e LDAP_READONLY_PASSWORD=***** \
  -p 8888:8888 -p 1389:1389 -p 1636:1636 \
  ldap_scim:latest
```

Multi-stage : builder `rust:1.99-slim-trixie` (la chaîne de
`rust-toolchain.toml`), runtime **distroless** `gcr.io/distroless/cc-debian13:nonroot`
— glibc, libgcc et certificats racine, ni shell, ni gestionnaire de
paquets, ni `curl` (le binaire ne dépend que de libc, libm et libgcc_s).
Utilisateur non-root (65532), `HEALTHCHECK` par
`ldap_scim_server healthcheck`, migrations embarquées dans le binaire,
ports 8888 (SCIM) / 1389 (LDAP) / 1636 (LDAPS). `SIGTERM` (docker stop)
déclenche l'arrêt gracieux ci-dessus. Pour un build reproductible,
épingler les images de base par digest (`FROM …@sha256:…`).

### systemd

`deploy/ldap-scim.service` :

- `Type=notify` : `READY=1` part (sd_notify) une fois les migrations
  appliquées, le cache chargé et **tous** les listeners ouverts ;
  `systemctl start` rend la main à ce moment-là, et `systemctl status`
  affiche les adresses effectives (`STATUS=SCIM …, LDAP …`). À l'arrêt :
  `STOPPING=1`, drain, sortie 0 (`TimeoutStopSec=20` > drain 10 s).
  Hors systemd (Docker, terminal), la notification est sans effet.
- `LimitNOFILE=1048576` : une connexion = un descripteur.
- Durcissement : compte dédié, `UMask=0077`, aucune capacité,
  `ProtectSystem=strict`, `PrivateDevices`, `ProtectKernel*`,
  `ProtectClock`, `ProtectHostname`, `RestrictNamespaces`,
  `RestrictRealtime`, `LockPersonality`, `MemoryDenyWriteExecute`,
  `SystemCallArchitectures=native`, `SystemCallFilter=@system-service`
  (moins `@privileged @resources`). `systemd-analyze security` : 1,2
  (« OK »).
- Watchdog optionnel : décommenter `WatchdogSec=30s`, le binaire bat
  `WATCHDOG=1` depuis son runtime.

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin ldap-scim
sudo install -D -m 0755 target/release/ldap_scim_server /opt/ldap_scim/bin/ldap_scim_server
sudo cp deploy/ldap-scim.service /etc/systemd/system/
sudo $EDITOR /etc/ldap-scim/env        # secrets, chmod 600
sudo systemctl daemon-reload && sudo systemctl enable --now ldap-scim
```

### Métriques d'exploitation

En plus des compteurs M6 (voir « Audit et métriques »), `/metrics`
expose :

| Famille | Contenu |
|---|---|
| `http_request_duration_seconds{route,method,status_class}` | histogramme de latence SCIM, par **gabarit** de route (`/scim/v2/Users/{id}`, jamais le chemin brut ; `unmatched` hors routes), méthode bornée (`OTHER` pour une méthode exotique), classe `2xx`…`5xx` |
| `process_resident_memory_bytes`, `process_virtual_memory_bytes`, `process_open_fds`, `process_max_fds`, `process_cpu_seconds_total`, `process_threads`, `process_start_time_seconds` | processus, lus dans `/proc/self` (Linux ; ailleurs, rien) |
| `tokio_runtime_workers`, `tokio_runtime_alive_tasks`, `tokio_runtime_global_queue_depth`, `tokio_runtime_busy_seconds_total` | runtime tokio (API stable) : une file globale qui grossit signale un runtime saturé |
| `password_kdf_operations_total{op="hash"\|"verify"}` | calculs argon2id exécutés (vérifications factices comprises) |
| `audit_records_enqueued_total`, `audit_records_written_total`, `audit_records_rejected_total`, `audit_write_failures_total`, `audit_records_pending` | écrivain asynchrone de l'audit des binds : un `audit_records_pending` qui monte signale PostgreSQL en retard |
| `cache_entries{kind="users"\|"groups"}` | entrées de l'annuaire en RAM |
| `cache_resyncs_total{kind="incremental"\|"full"}`, `cache_resync_failures_total` | resynchronisations réussies (le snapshot complet suit un filigrane expiré) et échouées |
| `cache_events_total{result="applied"\|"failed"\|"ignored"}`, `cache_event_apply_seconds_sum`, `cache_listen_losses_total` | événements NOTIFY des autres instances, temps cumulé à les appliquer, coupures de la connexion LISTEN |
| `cache_last_sync_age_seconds` | âge de la dernière synchronisation réussie : au-delà de l'intervalle de resync (5 min), le cache ne suit plus PostgreSQL |
| `db_pool_connections{state="idle"\|"in_use"}`, `db_pool_max_connections` | occupation du pool PostgreSQL : `in_use` collé au maximum signale des requêtes en attente d'une connexion |

Les sondes (`/healthz`, `/readyz`, `/metrics`) ne sont pas comptées.

### Intégration continue

`.github/workflows/ci.yml` : `cargo fmt --check`, `cargo clippy
-D warnings`, tests contre un service `postgres:17` (base `ldap_scim`
migrée et seedée par `ldap_scim_server migrate` avant les tests), et
`cargo deny check` (`deny.toml` : licences autorisées, vulnérabilités
RustSec, crates retirées, sources crates.io uniquement). La chaîne Rust
vient de `rust-toolchain.toml`.

### Sauvegardes et PRA

```bash
BACKUP_DIR=/var/backups/ldap_scim ./scripts/backup.sh   # pg_dump custom, zstd, rétention 14
```

Procédure de restauration **pas à pas, testée réellement** (base
jetable) : voir [docs/PRA.md](docs/PRA.md). RPO = fréquence du cron ;
l'index RAM se reconstruit seul au démarrage.

## Exemples SCIM (vue HTTP)

```bash
TOKEN="$SCIM_BEARER_TOKEN"
BASE="http://localhost:8888/scim/v2"

# Lister (authentification Bearer exigée partout, M3).
curl -s -H "Authorization: Bearer $TOKEN" "$BASE/Users" | jq .

# Filtrer (grammaire RFC 7644 §3.4.2.2 : eq, co, sw, and, or).
curl -s -H "Authorization: Bearer $TOKEN" \
     "$BASE/Users?filter=userName%20eq%20%22alice%22" | jq '.totalResults'

# Créer un utilisateur avec un mot de passe (haché en argon2id par le
# Core ; jamais relu, jamais loggé, absent des deux vues).
curl -s -X POST -H "Authorization: Bearer $TOKEN" \
     -H "Content-Type: application/scim+json" \
     -d '{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],
          "userName":"dave",
          "name":{"formatted":"Dave Martin","familyName":"Martin"},
          "emails":[{"value":"dave@example.org","type":"work"}],
          "password":"mot-de-passe-de-dave",
          "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User":
            {"employeeNumber":"E0042","department":"Engineering"}}' \
     "$BASE/Users" | jq '.id, .meta.location'

# Remplacer (PUT : un attribut modifiable omis est effacé, sauf password
# et active qui sont conservés).
curl -s -X PUT -H "Authorization: Bearer $TOKEN" \
     -H "Content-Type: application/scim+json" \
     -d '{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],
          "userName":"dave",
          "displayName":"Dave M."}' \
     "$BASE/Users/<id>" | jq '.displayName'

# Patch (atomique : toutes les opérations réussissent, ou aucune ne
# s'applique ; opérations insensibles à la casse).
curl -s -X PATCH -H "Authorization: Bearer $TOKEN" \
     -H "Content-Type: application/scim+json" \
     -d '{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
          "Operations":[
            {"op":"Replace","path":"active","value":false},
            {"op":"add","path":"emails",
             "value":[{"value":"dave.perso@example.org","type":"home"}]}]}' \
     "$BASE/Users/<id>" | jq '.active, .emails'

# Supprimer.
curl -s -X DELETE -H "Authorization: Bearer $TOKEN" \
     -w "%{http_code}\n" "$BASE/Users/<id>"   # 204
```

Le filtrage supporte les sous-attributs (`emails.type`), les filtres de
valeur (`emails[type eq "work"].value`) et répond 400 `invalidFilter`
sur tout opérateur hors périmètre. Les erreurs suivent le format
`urn:ietf:params:scim:api:messages:2.0:Error`.

## Exemples LDAP (vue TCP)

```bash
RO="cn=readonly,dc=example,dc=org"
PW="$LDAP_READONLY_PASSWORD"

# Qui suis-je ? — bind du compte de service (D2 : pas d'anonyme).
ldapwhoami -H ldap://localhost:1389 -x -D "$RO" -w "$PW"
# => dn:cn=readonly,dc=example,dc=org

# Bind d'un utilisateur posé par SCIM (ci-dessus).
ldapwhoami -H ldap://localhost:1389 -x \
     -D "uid=dave,ou=people,dc=example,dc=org" -w "mot-de-passe-de-dave"
# => dn:uid=dave,ou=people,dc=example,dc=org

# Recherche : scopes base / one / sub, filtres =, présence, sous-chaîne,
# &, |, !. Sélection d'attributs : "*", "+", liste.
ldapsearch -H ldap://localhost:1389 -x -D "$RO" -w "$PW" \
     -b "ou=people,dc=example,dc=org" -s sub "(uid=a*)" mail cn

ldapsearch -H ldap://localhost:1389 -x -D "$RO" -w "$PW" \
     -b "dc=example,dc=org" "(memberOf=cn=engineering,ou=groups,dc=example,dc=org)" \
     entryUUID uidNumber gidNumber homeDirectory

# Racine (RootDSE, scope base, base vide).
ldapsearch -H ldap://localhost:1389 -x -D "$RO" -w "$PW" \
     -b "" -s base "(objectclass=*)" supportedLDAPVersion namingContexts
```

L'annuaire est en **lecture seule** côté LDAP : toute écriture (add,
modify, delete, modrdn) reçoit `unwillingToPerform`. Les recherches
exigent un bind préalable. Un compte `active: false` échoue au bind
(`invalidCredentials`) et expose `pwdAccountLockedTime: 000001010000Z`.

## LDAPS (décision D5 : TLS natif)

LDAPS = TLS dès la connexion sur un port dédié (pas de StartTLS, hors
périmètre). Le serveur écoute en LDAPS dès que `LDAP_TLS_CERT` et
`LDAP_TLS_KEY` sont fournis :

```bash
# Certificat auto-signé de dev (en production : certificat signé par
# une AC reconnue par les clients LDAP).
openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
     -keyout key.pem -out cert.pem -subj "/CN=localhost"

export LDAP_TLS_CERT=$PWD/cert.pem LDAP_TLS_KEY=$PWD/key.pem
cargo run
# => "LDAPS view listening on 0.0.0.0:1636"

ldapwhoami -H ldaps://localhost:1636 -x -D "$RO" -w "$PW"
```

Le port standard 636 nécessite des privilèges (root ou la capability
`CAP_NET_BIND_SERVICE`) : le défaut de dev reste un port non privilégié
(1636). Le serveur PLAIN (`LDAP_BIND`, 1389) continue de fonctionner en
parallèle. HTTPS côté SCIM est assuré par un proxy inverse (décision
D5), le binaire ne fait pas de TLS HTTP.

## Audit et métriques

Chaque écriture SCIM (create/replace/patch/delete, utilisateur ou
groupe) écrit une entrée `audit_log` **dans la même transaction** que
l'écriture : un échec ne laisse aucune trace orpheline. Chaque tentative
de bind LDAP (réussie ou échouée, utilisateur ou compte readonly) est
également journalisée. `audit_log` ne contient **aucun secret** : ni mot
de passe, ni hash — seulement qui (`actor`), quoi (`action`,
`resource_type`, `resource_id`), quand (`occurred_at`) et depuis quelle
source (`scim` / `ldap`).

Le mot de passe est vérifié depuis l'index RAM, sans aller-retour
PostgreSQL : une base injoignable n'empêche pas l'authentification. Les
lignes de bind sont écrites par lots, en tâche de fond : elles
apparaissent en base environ 50 ms après le bind. Si le journal n'est
pas inscriptible, elles attendent en mémoire et sont rejouées ; file
pleine (65 536 lignes), les binds attendent. Un arrêt brutal (`SIGKILL`,
panne de courant) perd ce qui était encore en file.

`audit_log` est partitionnée par mois : la rétention supprime les mois
périmés d'un bloc.

### Mots de passe importés

Les mots de passe sont stockés en argon2id. Un hash importé d'OpenLDAP,
OpenDJ ou IBM SDS (`{SSHA*}`, `{SHA*}`, PBKDF2, bcrypt, sha-crypt,
argon2) est vérifié tel quel, puis re-haché en argon2id au premier bind
réussi.

```sql
SELECT occurred_at, source, actor, action, resource_type, resource_id
FROM audit_log ORDER BY id DESC LIMIT 10;
```

`GET /metrics` expose l'exposition texte Prometheus (0.0.4) :

```
http_requests_total{view="scim",method="GET",status_code="200"} 42
ldap_binds_total{result="success"} 7
ldap_binds_total{result="failure"} 2
ldap_connections_total 9
ldap_connections_active 3
ldap_connections_refused_total 0
ldap_operations_in_flight 0
ldap_operation_duration_seconds_bucket{op="search",le="0.00005"} 40
ldap_bind_lockouts_total{scope="source"} 0
ldap_bind_locked_total 0
process_uptime_seconds 123
```

Plus l'histogramme de latence HTTP et les métriques du processus et du
runtime tokio : voir « Métriques d'exploitation ».

`/metrics` n'est **pas** protégé par le Bearer : c'est un endpoint
d'infrastructure, hors `/scim/v2`, destiné au scraper du réseau de
supervision — il ne doit être joignable que du réseau interne.

## Mapping SCIM ↔ LDAP

Base : `dc=example,dc=org` (RDN échappés, RFC 4514). Utilisateur :
`uid=<userName>,ou=people,` — classes `inetOrgPerson`, `posixAccount`.
Groupe : `cn=<displayName>,ou=groups,` — classes `groupOfNames`,
`posixGroup` (rfc2307bis).

| SCIM | LDAP |
|---|---|
| `id` | `entryUUID` (identité stable, le DN suit les renommages, D4) |
| `userName` | `uid` (RDN) |
| `name.formatted` / `displayName` / `userName` | `cn` |
| `name.familyName` | `sn` |
| `name.givenName` | `givenName` |
| `displayName` | `displayName` |
| `emails[].value` | `mail` |
| `EnterpriseUser.employeeNumber` | `employeeNumber` |
| `EnterpriseUser.department` | `departmentNumber` |
| `EnterpriseUser.manager.value` | `manager` (DN) |
| `groups` (lecture seule) | `memberOf` |
| `active: false` | `pwdAccountLockedTime: 000001010000Z` + bind refusé |
| `Group.displayName` | `cn` (RDN) |
| `Group.members[].value` | `member` (DN) |
| (aucun) | `uidNumber`, `gidNumber`, `homeDirectory` : attribués par le Core, persistés, stables |

## Performance

L'annuaire sert ses lectures depuis un **index en RAM**
(`CachedDirectory` : B-tree `uid`/`cn`, HashMap par id, index inverse
d'appartenance), chargé au démarrage et maintenu à chaque écriture
(write-through) — PostgreSQL reste la source de vérité. Mesuré contre
OpenDJ (Java) sur 10 000 utilisateurs, même machine (détails et
reproduction dans [BENCH.md](BENCH.md)) :

| Opération | ldap_scim | OpenDJ 5.2 |
|---|---|---|
| Recherche `(uid=X)` | ~87 000-127 000 op/s | 27 500-39 800 op/s |
| Sous-chaîne `(uid=X*)` | ~33 200 op/s | ~410 op/s |
| Presence `(objectClass=…)` | ~4 650 op/s | refusée (non indexée) |
| Mémoire | 261 Mo | 649 Mo |

### Performance du binaire

Le binaire utilise l'allocateur **mimalloc** (feature `mimalloc`, active par
défaut) et le profil release `lto = "fat"`, `codegen-units = 1`. Mesures du
2026-12-08 : 10 000 utilisateurs, `ldap_bench` à 12 workers sur la même
machine (portable 12 threads), 5 tours intercalés, médianes.

| Variante | `(uid=X)` op/s | Presence op/s | RSS après presence | Binaire |
|---|---|---|---|---|
| système, release par défaut | 111 500 | 5 000 | 54 Mio | 14,4 Mo |
| mimalloc seul | 114 700 | 6 480 | 109 Mio | 14,6 Mo |
| LTO fat seul | 119 300 | 5 420 | 53 Mio | 9,4 Mo |
| **mimalloc + LTO fat** (retenu) | **120 400** | **7 030** | 108 Mio | 9,7 Mo |

Bind (argon2id, 3 tours, LTO fat dans les deux cas) : débit équivalent
(108 à 129 bind/s), mémoire de pointe de 177 à 197 Mio avec mimalloc contre
311 à 330 Mio avec l'allocateur système. mimalloc garde donc plus de mémoire
après les gros parcours, mais la pointe du processus, atteinte pendant les
binds, est plus basse. Pour revenir à l'allocateur système :
`cargo build --release -p ldap_scim_server --no-default-features`.

## Tests

```bash
docker compose up -d     # PostgreSQL requis
cargo test --workspace
```

Les bases de test dédiées (`ldap_scim_crud`, `ldap_scim_audit`,
`ldap_scim_ldap`, `ldap_scim_ldaps`, `ldap_scim_m3`, ...) sont créées
automatiquement par le harnais au premier test ; la base de dev seedée
n'est jamais écrite par les tests. Les tests LDAPS génèrent un
certificat auto-signé (`rcgen`, dev-dependency). Les tests du binaire
(configuration, métriques) vivent dans `crates/server/src` ; les tests
d'intégration SCIM dans `crates/server/tests`.

## Documentation

- [docs/DOC-FONCTIONNELLE.md](docs/DOC-FONCTIONNELLE.md) : ce que fait l'annuaire (données, règles de gestion, fonctions SCIM et LDAP, audit, migration) ;
- [docs/DOC-TECHNIQUE.md](docs/DOC-TECHNIQUE.md) : architecture, modules, cache et synchronisation, sécurité, déploiement, guide du contributeur ;
- [SPEC.md](SPEC.md) (invariants et décisions), [BENCH.md](BENCH.md), [docs/PRA.md](docs/PRA.md), [docs/REVUE-PRODUCTION.md](docs/REVUE-PRODUCTION.md).

## Structure des crates

```
crates/core    Modèle, règles métier, filtrage, stockage PostgreSQL, audit
crates/scim    Vue SCIM 2.0 : HTTP/JSON, Bearer, PATCH, filtres (axum)
crates/ldap    Vue LDAP v3 : bind, recherche, compare (ldap3_proto) + LDAPS
crates/server  Binaire unique : configuration TOML/env, métriques, wiring
migrations/    Schéma SQL appliqué par sqlx au démarrage
```

## Limites (hors périmètre SPEC)

`/Bulk`, `/Me`, tri, ETag, écritures LDAP, SASL, StartTLS, groupes
imbriqués, multi-tenant. Le LDAPS requiert un certificat fourni
par l'opérateur (aucune génération automatique en production).
