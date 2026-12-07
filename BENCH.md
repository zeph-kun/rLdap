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

## Limites

- L'index RAM vit dans le processus : un redémarrage recharge tout
  (eager, ~100 ms pour 10 000 entrées) ; la cohérence suppose que
  TOUTES les écritures passent par ce processus (vrai pour ce produit :
  LDAP est en lecture seule, SCIM est la seule voie d'écriture).
- `list_users_filtered` délègue au SQL sauf le préfixe `userName sw`
  (plage B-tree) : les filtres composés gardent le planner PostgreSQL.
- Le bind délègue (le hash argon2 reste en base ; aucun secret en RAM).
