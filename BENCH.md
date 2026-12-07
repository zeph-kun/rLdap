# Benchmark : ldap_scim (Rust) vs OpenDJ (Java)

Comparatif mesuré le 2026-10-13, même machine (12 cœurs, 15 GiB RAM),
même client de charge (`examples/ldap_bench`, ldap3 synchrone, 12 workers,
10 s par mesure), 10 000 utilisateurs dans chaque annuaire.
Toutes les commandes pour reproduire sont ci-dessous.

## Résultats

| Mesure | ldap_scim (Rust + PostgreSQL) | OpenDJ 5.2 (Java, RAM) |
|---|---|---|
| Recherche `(uid=X)` scope sub, 12 workers | **267 op/s** | **35 502 op/s** |
| Recherche `(uid=X)` scope sub, 4 workers | 94 op/s | 18 364 op/s |
| Bind utilisateur, 12 workers | **135 op/s** | **2 894 op/s** |
| Mémoire résidente | 28 Mo au repos, ~240 Mo sous charge de binds | 595 Mo–1,8 GiB |
| Démarrage | instantané | JVM + import LDIF (5 s pour 10 000 entrées) |

## Comment lire ces chiffres (important)

**La comparaison n'est pas « Rust vs Java » mais deux architectures
différentes.**

1. **Recherche : l'écart est architectural.** OpenDJ est un annuaire natif :
  ses données vivent dans un index B-tree **en RAM**, une recherche est un
  accès mémoire + encodage BER. Notre serveur est délibérément (SPEC.md)
  une **vue LDAP sur PostgreSQL** : chaque recherche traverse le pool,
  TCP vers Postgres, 2 requêtes SQL, décodage jsonb, construction de
  l'entrée. Le plafond ~1-2 requêtes SQL/op est le prix de « SCIM/PostgreSQL
  = source de vérité, LDAP = vue ». À architecture égale (données en RAM),
  un serveur Rust serait attendu plus rapide qu'OpenDJ — ce n'est pas ce
  qui a été construit ici.
2. **Bind : l'écart vient du choix du KDF, pas du langage.** Nous utilisons
  **argon2id** (exigé par SPEC.md, ~19 MiB et quelques ms par vérification,
  résistant aux GPU) ; OpenDJ utilise par défaut **SSHA** (sub-ms, cassable
  sur GPU). Avec une politique OpenDJ durcie (PBKDF2/argon2 si supporté),
  son débit de bind s'effondrerait dans le même ordre de grandeur. Le Rust
  n'y est pour rien : le KDF domine entièrement.

## Ce que le banc a révélé (et corrigé)

La première mesure donnait **2 op/s** : la recherche d'égalité faisait un
**parcours complet** de l'annuaire (20 pages de 500) avec un **N+1**
(une requête SQL `get_posix_account` par utilisateur, ~10 000 requêtes par
recherche). Corrections (commit `f9ac90d`) :

- chemin rapide indexé pour les égalités `uid` / `cn` / `entryUUID`
  (1-2 requêtes au lieu du parcours complet) ;
- `get_posix_accounts` / `get_group_gid_numbers` : chargement **par lot**
  (1 requête par page) ;

**2 op/s → 267 op/s (×133)** sur la même recherche.

## Reproduire

```bash
docker compose up -d                     # PostgreSQL
set -a && source .env && set +a
cargo run --release                     # les deux vues

# Peupler (ex. 10 000 utilisateurs) : POST SCIM puis copie du hash, ou SQL.
# Puis :
cargo run --release -p ldap_scim_ldap --example ldap_bench -- \
  --host ldap://127.0.0.1:1389 --mode search \
  --dn 'cn=readonly,dc=example,dc=org' --pw "$LDAP_READONLY_PASSWORD" \
  --base 'dc=example,dc=org' --users benchuser:10000 \
  --workers 12 --duration 10
cargo run --release -p ldap_scim_ldap --example ldap_bench -- \
  --host ldap://127.0.0.1:1389 --mode bind \
  --dn 'uid=benchuser0,ou=people,dc=example,dc=org' --pw 'Bench-Pass-123' \
  --workers 12 --duration 10
```

Pour OpenDJ : conteneur `openidentityplatform/opendj` (port 2389),
`import-ldif` de 10 000 entrées équivalentes, mêmes commandes avec
`--host ldap://127.0.0.1:2389`.

## Pistes si 267 op/s ne suffit pas

- requêtes préparées sqlx (`query!` + `sqlx-cli`, plans cachés) ;
- fusion des 2 requêtes du chemin rapide en 1 (jointure posix) ;
- cache LRU des entrées avec invalidation par version de ligne ;
- et si un profil « annuaire haute densité » devient le besoin : index
  dédié en RAM, ce qui revient à changer d'architecture — et là, le Rust
  rapporterait face au Java.
