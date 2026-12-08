# Benchmark : ldap_scim (Rust) vs OpenDJ (Java)

Comparatif mesuré le 2026-10-13 sur la même machine (12 cœurs, 15 GiB RAM),
même client de charge (`examples/ldap_bench` : ldap3, 12 workers, warmup
2–4 s, 10 s de mesure), 10 000 utilisateurs dans chaque annuaire.
Le client reconnaît `sizeLimitExceeded` (rc 4) comme une opération servie
(troncature légitime au `max_results`).

## Architecture

```
   ┌────────────────────────────────────────────┐
   │  ldap_scim_server (un binaire, Rust)        │
   │                                            │
   │  Vue SCIM ──┐      ┌── Vue LDAP            │
   │             ▼      ▼                       │
   │      CachedDirectory (index en RAM)        │
   │      BTreeMap uid/cn, HashMap id,          │
   │      index inverse d'appartenance          │
   │             │ write-through                │
   │             ▼                              │
   │        PgDirectory ──► PostgreSQL         │
   └────────────────────────────────────────────┘
```

`CachedDirectory` (crates/core/src/cache.rs) charge l'annuaire en RAM au
démarrage (eager, comme un import OpenDJ) et sert toutes les lectures depuis
ses index ; chaque écriture passe à PostgreSQL puis met à jour la RAM depuis
la valeur renvoyée (write-through). PostgreSQL reste la source de vérité.
La cohérence est garantie par construction tant que toutes les écritures
passent par ce processus unique — c'est l'invariant de déploiement (SPEC.md :
seul le Core écrit, LDAP est en lecture seule) ; toute écriture SQL directe
n'est visible qu'après `reload()`.

## Résultats

| Mesure (10 000 utilisateurs, 12 workers) | **ldap_scim** | **OpenDJ 5.2** | Ratio |
|---|---|---|---|
| Recherche égalité `(uid=X)` | **87 000–127 000 op/s** | 27 500–39 800 op/s | **×2,2 à ×4,6** |
| Sous-chaîne `(uid=X*)` | **33 200 op/s** | 410–445 op/s | **×75** |
| Presence `(objectClass=inetOrgPerson)` | **4 650 op/s** (100 entrées/réponse) | refusée (rc 50 : recherche non indexée) | servi vs refusé |
| Bind utilisateur | 112–135 op/s (argon2id) | 1 540–2 900 op/s (SSHA) | voir note |
| Mémoire résidente | 261 Mo sous charge (argon2 ≈ 2/3) | 649 Mo | **×2,5 plus léger** |
| Démarrage | < 1 s (eager load inclus) | ~10 s (JVM + import 3 s) | |

Note bind : l'écart vient du choix du KDF, pas du langage — argon2id
(exigé par SPEC.md, ~19 MiB et quelques ms par vérification, résistant GPU)
vs SSHA par défaut d'OpenDJ (sub-ms, cassable sur GPU). Avec un KDF durci,
le débit d'OpenDJ s'effondrerait dans le même ordre de grandeur.

Note presence : OpenDJ, par défaut, refuse les recherches non indexées
(`unwillingToPerform`/`insufficient access`) — un choix défensif légitime ;
notre parcours RAM le sert à 4 650 op/s. Un administrateur OpenDJ pourrait
ajouter l'index `objectClass` pour comparer à armes égales.

## Chronologie des gains (toutes mesures à 12 workers)

| Étape | Égalité | Sous-chaîne | Presence |
|---|---|---|---|
| Avant tout (SQL, N+1) | 2 op/s (toutes recherches) | — | — |
| Chemins rapides + lots | 267 op/s | (SQL) | — |
| + TCP par lot + pushdown (vue) | ~3 000 op/s* | 575 op/s (SQL) | 3 210 op/s* |
| + **index RAM** (ce banc) | **87 000–127 000 op/s** | **33 200 op/s** | **4 650 op/s** |

\* sur la petite base de dev (3 utilisateurs), mesures de l'agent vue.

Total : **×43 000 à ×63 500** par rapport à la première mesure, et devant
OpenDJ sur les trois chemins de lecture.

## Ce qui explique les chiffres

- **Égalité ×2-4 vs OpenDJ** : les deux servent depuis la RAM ; notre
  chemin est une HashMap + construction d'entrée + BER + TCP sans JVM,
  sans GC, sans thread par connexion.
- **Sous-chaîne ×75** : parcours de plage du B-tree `lower(userName)`
  (notre pushdown SQL équivalent valait ~575 op/s ; le B-tree RAM ~33 000).
- Les gains précédents restent nécessaires (sans l'écriture TCP par lot,
  Nagle + delayed-ACK plafonnaient à ~93 op/s ; sans les lots, le N+1
  imposait 2 requêtes SQL par utilisateur parcouru).

## Reproduire

```bash
docker compose up -d && set -a && source .env && set +a
# peupler 10 000 utilisateurs (POST SCIM benchuser0 + copie du hash en SQL),
# puis : cargo run --release, puis :
cargo run --release -p ldap_scim_ldap --example ldap_bench -- \
  --host ldap://127.0.0.1:1389 --mode search \
  --dn 'cn=readonly,dc=example,dc=org' --pw "$LDAP_READONLY_PASSWORD" \
  --base 'dc=example,dc=org' --users benchuser:10000 \
  --workers 12 --duration 10 --warmup 2
# modes : search (égalité), substring, presence, bind
```

Pour OpenDJ : `openidentityplatform/opendj` (port 2389), `import-ldif`
de 10 000 entrées équivalentes, mêmes commandes avec
`--host ldap://127.0.0.1:2389 --pw robench123` et `--warmup 4` (JIT).

## Revalidation (2026-12-07, head-to-head frais)

Rejoué de zéro : OpenDJ re-installé depuis l'image officielle
(`openidentityplatform/opendj`, config par défaut, `import-ldif` de
10 004 entrées équivalentes), 10 000 `benchuser` re-peuplés côté
ldap_scim, même client, même machine, 12 workers, 10 s de mesure
(warmup 2 s ldap_scim / 4 s OpenDJ pour le JIT).

| Mesure | **ldap_scim** | **OpenDJ 5.2 (frais)** | Ratio |
|---|---|---|---|
| Égalité `(uid=X)` | **130 687 op/s** | 29 411 op/s | **×4,4** |
| Sous-chaîne `(uid=X*)` | **47 899 op/s** | 434 op/s | **×110** |
| Presence `(objectClass=inetOrgPerson)` | **4 979 op/s** | refusée (rc 50 : non indexée) | servi vs refusé |
| Bind | 116 op/s (argon2id) | 1 488 op/s (comparaison texte en clair*) | voir note |
| Mémoire résidente sous charge | **266 Mo** | 792 Mo | **×3 plus léger** |

\* import LDIF `userPassword` en clair : bind OpenDJ par simple
comparaison, son chemin le plus favorable — et pourtant l'écart reste
expliqué par le KDF (argon2id ~19 MiB/vérif), pas par le langage.

Aucune erreur côté ldap_scim sur les 4 modes (1,8 M opérations
cumulées). Conclusion confirmée : **supérieur à OpenDJ sur tous les
chemins de lecture**, dans le même rapport que le premier banc.

Post-production-ready (pagination RFC 2696, sync multi-instances,
lockout, watch NOTIFY actif) : égalité 98 000–125 000 op/s, sous-chaîne
37 500–47 900, presence 5 300, bind 118 (argon2id), RSS 279 Mo —
l'égalité/sous-chaîne restent dans le bruit de charge ambiant (load
8–9 sur cette machine multifenêtre ; le bench A/B intercalé du
changement pagination montre un delta nul), toujours ×3–4 devant
OpenDJ.

## Topologie répliquée (2026-12-07) : 2 nœuds vs 2 nœuds

Test de charge **avec réplication**, face-à-face complet : deux
instances ldap_scim (cache + sync `ldap_scim_cache`) derrière la même
base PostgreSQL, contre deux OpenDJ 5.2 en réplication multi-master
native (`OPENDJ_REPLICATION_TYPE=simple`, import + `dsreplication
initialize-all`), même machine, 10 000 utilisateurs répliqués des
deux côtés, même client, 12 workers.

| Mesure (2 nœuds, 10k users) | **ldap_scim** | **OpenDJ 5.2** | Ratio |
|---|---|---|---|
| Lecture égalité sur le nœud 2 | **87 815 op/s** | 21 125 op/s | **×4,2** |
| Lecture sous-chaîne sur le nœud 2 | **33 416 op/s** | 458 op/s | **×73** |
| Lecture **pendant** 200 écritures (mixte) | **95 452 op/s** | 26 869 op/s | **×3,6** |
| Création d'utilisateur (avec KDF) | 38,9/s *(argon2id)* | 198/s *(SSHA)* | KDF |
| Mise à jour d'attribut (sans KDF) | 274/s | 341/s | ~égal* |
| Propagation nœud 1 → nœud 2 | **7–9 ms au premier poll** (≈1,4 ms interne, cf. tests A2) | 8–12 ms | temps réel les deux |
| Cohérence finale inter-nœuds | 200/200, 20/20 | 200/200 | égalité |
| Multi-master | oui (les 2 nœuds écrivent, PostgreSQL fait foi) | oui natif | |

\* banc d'écriture borné par le client CLI (curl/ldapmodify en
boucle, P=8) : les deux serveurs tiennent davantage ; la mesure
valide le même ordre de grandeur, pas un plafond.

Lectures notables :

- **La réplication ne coûte rien en lecture** : ×4,2/×73 en faveur de
  ldap_scim sur un répliqua, mêmes ratios qu'en mono-nœud — notre
  « réplication » (index RAM + invalidation NOTIFY) ne fait aucune
  lecture distante, là où un répliqua OpenDJ reste un backend JE
  avec son propre chemin d'indexation.
- **Temps réel des deux côtés** : nos écritures sont visibles sur
  l'autre nœud au premier poll (7 ms = la granularité du poll ;
  la latence interne mesurée par les tests A2 est de ~1,4 ms),
  OpenDJ réplique en ~10 ms. Sur ce plan, parité.
- **Création** : l'écart (38,9 vs 198/s) est entièrement le KDF —
  argon2id (~19 MiB, exigé par SPEC.md) contre SSHA par défaut
  d'OpenDJ ; sur la mise à jour d'attribut (sans KDF), les deux sont
  au même niveau, bornés par le client.
- **Charge mixte** : 95 452 op/s en lecture pendant que les écritures
  affluent sur l'autre nœud — les index RAM absorbent les
  invalidations sans toucher au chemin de lecture.

Reproduire : 2 × `ldap_scim_server` (ports différents, même
`DATABASE_URL` — le sync est automatique) ; côté OpenDJ :
`docker run -e OPENDJ_REPLICATION_TYPE=simple -e REPLICATION_PEERS=… 
-e MYHOSTNAME=<nom-du-conteneur>` sur un réseau docker commun
(MYHOSTNAME explicite obligatoire : sinon le join ne se reconnait
pas dans les peers), puis `import-ldif` + `dsreplication
initialize-all` (un import n'émet pas de changelog : il faut
initialiser les réplicas explicitement).

## Binds hors du runtime (2026-12-08)

12 threads, argon2id m = 19 MiB t = 2, client et serveur sur la même
machine (gouverneur `powersave`), A/B intercalé. Un bind seul coûte ~18 ms
de CPU, ~73 ms à 10 en parallèle : la mémoire sature avant les cœurs.

| `PASSWORD_KDF_MAX_PARALLEL` | Binds seuls (64 clients) | Rafale : binds | Rafale : recherches (4 clients) |
|---|---|---|---|
| avant (argon2 sur les workers) | 122/s | 109/s | 16 000/s |
| 2 | 85/s | 53/s | 39 000/s |
| 4 | 98/s | 71/s | 33 500/s |
| **6 (défaut)** | 110/s | 87/s | 26 000/s |
| 10 | 126/s | 115/s | 10 800/s |

Recherches seules : 60 000/s avant comme après.

## Index d'entrées et planificateur (2026-12-08, P0)

Jeu de docs/REVUE-PRODUCTION.md (10 000 utilisateurs, `all-staff` de 10 000
membres), 8 clients, 5 s, même machine et même jour, client sur la machine
du serveur (load 4 à 9). Attribut demandé : `uid` (lignes 1 à 6), `cn`
(7 et 8).

| # | Recherche | Base | Avant | Après | p99 après |
|---|---|---|---|---|---|
| 1 | `(uid=X)` | people | 132 957 | **164 825** | 0,13 ms |
| 2 | `(uid=X)` | suffixe | 296 | **119 788** | 0,16 ms |
| 3 | `(uid=nobody)` | suffixe | 308 | **140 084** | 0,14 ms |
| 4 | `(&(objectClass=inetOrgPerson)(uid=X))` | people | 102 | **99 772** | 0,23 ms |
| 5 | idem | suffixe | 94 | **110 695** | 0,19 ms |
| 6 | `(mail=X)` | suffixe | 102 | **116 837** | 0,18 ms |
| 7 | `(cn=team42)` | suffixe | 126 | **122 132** | 0,16 ms |
| 8 | `(&(objectClass=groupOfNames)(member=…))` | suffixe | 100 | **106 735** | 0,17 ms |

Ce que l'index ne sert pas : un attribut non indexé parcourt les entrées
(`(sn=User42)` : 2 400/s) et renvoyer les 10 000 `member` d'`all-staff`
coûte leur encodage (1 060/s). OpenDJ n'a pas été rejoué sur ce jeu.

À 100 000 utilisateurs, avec `all-staff` de 100 000 membres :

| | Avant | Après |
|---|---|---|
| Mémoire résidente au repos | 175 Mio | **513 Mio** |
| Démarrage jusqu'à l'écoute LDAP | 1,9 s | 2,0 à 2,3 s |
| `PATCH` d'un membre d'`all-staff` (médiane) | 4 250 ms | 250 ms |
| Renommage d'un membre d'`all-staff` (médiane) | 9 ms | 65 ms |
| Latence LDAP max pendant ces écritures | non mesurée | 6 ms |

Reproduire une ligne :
`ldap_bench --mode search --workers 8 --duration 5 --warmup 2 --users benchuser:10000 --base dc=example,dc=org --filter '(&(objectClass=inetOrgPerson)(uid={u}))' …`

## Filtrage SCIM depuis la RAM (2026-12-08, P0)

Même jeu (10 000 utilisateurs, 200 équipes de 50, `all-staff` de 10 000
membres), client `scim_bench` (HTTP/1.1 keep-alive), 8 clients, 5 s après
2 s de chauffe, `count=10`, client sur la machine du serveur (load 1,5 à
6). Avant : binaire de `8edf2cb` (filtres délégués à PostgreSQL, sauf
`userName sw`) ; après : `570f4a4`. Débit en op/s.

| # | Filtre | Chemin RAM | Résultats | Avant | Après | p99 après |
|---|---|---|---|---|---|---|
| A | `userName eq "{u}"` | index | 1 | 5 155 | **106 378** | 0,16 ms |
| B | `userName eq "{u}" and active eq true` | index puis eval | 1 | 3 601 | **100 359** | 0,17 ms |
| C | `emails.value eq "{u}@example.org"` | parcours | 1 | 172 | **1 901** | 6,6 ms |
| D | `department eq "Dept7" and active eq true` | parcours | 200 | 542 | **2 650** | 4,8 ms |
| E | `userName sw "benchuser402"` | index (déjà en RAM avant) | 11 | 55 585 | 53 556 | 0,27 ms |
| F | `name.familyName co "{u}" or displayName eq "{u}"` | parcours | 0 | 429 | **1 117** | 10,8 ms |
| G | Groups, `displayName eq "{u}"` (50 membres) | index | 1 | 3 131 | **88 023** | 0,18 ms |

Un filtre sans attribut indexé parcourt tout l'annuaire : 3 à 8 ms par
requête à 10 000 utilisateurs, donc linéaire avec la taille (de l'ordre
de 0,5 s à un million). `emails.value`, `externalId` ou `department`
fréquents justifieraient un index d'égalité de plus.

Reproduire (serveur lancé sur la base du jeu, token SCIM dans
`SCIM_BEARER_TOKEN`) :

```bash
cargo run --release -p ldap_scim_scim --example scim_bench -- \
  --addr 127.0.0.1:8888 --resource Users --users benchuser:10000 \
  --filter 'userName eq "{u}" and active eq true' \
  --count 10 --workers 8 --duration 5 --warmup 2
```

## Limites

- L'index RAM vit dans le processus : un redémarrage recharge tout
  (snapshot eager, ~100 ms pour 10 000 entrées). Les écritures des
  autres instances arrivent par NOTIFY, puis par un resync incrémental ;
  un `DELETE` SQL direct n'est vu qu'après un `reload()` (SPEC.md,
  « Cache »).
- Vue SCIM : les filtres sont servis depuis la RAM, mais seuls `id`,
  `userName`, `displayName`, `groups.value`, `members.value` et
  `manager.value` sont indexés ; les autres attributs parcourent
  l'annuaire (section précédente).
- Le bind est servi depuis la RAM (décision R1, 2026-12-08) : l'index
  garde le hash, le coût d'un bind est celui du KDF seul. Contrepartie :
  un dump mémoire du processus expose les hash, déjà présents dans les
  sauvegardes. Les chiffres de bind ci-dessus datent d'avant ce
  changement ; argon2 les dominait déjà.
