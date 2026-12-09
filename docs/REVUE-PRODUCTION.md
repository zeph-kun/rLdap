# Revue production-ready et performance (2026-12-07)

Point de départ : 365 tests verts, `cargo clippy --all-targets` sans avertissement, banc publié dans BENCH.md.

Les écarts ci-dessous sont soit lus dans le code (référence `fichier:ligne`), soit **mesurés** sur une base jetable : 10 000 utilisateurs, 200 groupes de 50 membres et un groupe `all-staff` de 10 000 membres. La machine est celle de BENCH.md (i7-1255U, 12 threads). Le jeu de données est donné à la fin pour rejouer les mesures.

Règle pour chaque chantier : il est terminé quand son critère « Terminé quand » a été vérifié en l'exécutant.

## Verdict

Le banc publié ne mesure que le cas le plus rapide : un filtre nu `(uid=X)`, sur un annuaire dont les groupes ont 3 membres. Avec des groupes et des filtres réalistes, la vue LDAP perd deux à trois ordres de grandeur :

| Recherche (8 clients, 5 s) | Base | Mesuré |
|---|---|---|
| `(uid=X)` | `ou=people,…` | **127 943 op/s** (le chiffre de BENCH.md) |
| `(uid=X)` | `dc=example,dc=org` | 431 op/s |
| `(uid=nobody)`, aucun résultat | `dc=example,dc=org` | 391 op/s |
| `(&(objectClass=inetOrgPerson)(uid=X))` | `ou=people,…` | 139 op/s |
| `(&(objectClass=inetOrgPerson)(uid=X))` | `dc=example,dc=org` | 63 op/s |
| `(mail=X)` | `dc=example,dc=org` | 66 op/s |
| `(cn=team42)` | `dc=example,dc=org` | 83 op/s |
| `(&(objectClass=groupOfNames)(member=uid=X,…))` | `dc=example,dc=org` | 63 op/s |

Les applications réelles (SSSD, nslcd, GitLab, Jenkins, Grafana, la fédération LDAP de Keycloak) envoient la forme `(&(objectClass=…)(uid=X))` depuis le suffixe. Sur ce cas, le serveur est environ 2 000 fois plus lent que le chiffre publié. Il est probablement aussi plus lent qu'OpenDJ, qui indexe par défaut `uid`, `mail`, `cn`, `member` et `objectClass` (à re-mesurer sur ce même jeu).

L'avantage du design (lectures en RAM, sans GC) reste réel. Il ne se transforme en avantage mesurable qu'après le chantier P0.

## P0 : index d'entrées LDAP et planificateur de requêtes

> **État au 2026-12-08 :** les deux critères « Terminé quand » sont vérifiés
> (chiffres dans BENCH.md, test dans `crates/ldap/src/index.rs`). Le
> filtrage SCIM est servi depuis la RAM (planificateur sur les index du
> cache, puis `filter::eval`), comparé à PostgreSQL par un test de
> propriété (`crates/core/tests/cache_filter.rs`). PostgreSQL ne sert plus
> qu'aux écritures et au chargement.

**Causes :**
- Les chemins rapides ne reconnaissent qu'un filtre **de premier niveau** : `(uid=X)`, `(entryUUID=X)`, `(uid=X*)` et, pour les groupes, `(cn=X)`. Tout `&`, `|` ou `!` déclenche un parcours complet : pages de 500 utilisateurs, construction de chaque `LdapEntry`, puis évaluation du filtre (`crates/ldap/src/server.rs:1112-1243`).
- Une recherche en sous-arbre depuis le suffixe parcourt **toujours** tous les groupes (`server.rs:1079`, `collect_suffix` appelle `collect_groups`), même quand le filtre ne peut cibler que des utilisateurs. Chaque entrée de groupe résout ses membres un par un par `get_user` (`crates/ldap/src/entry.rs:360`), ce qui clone l'utilisateur et trie ses groupes. Un groupe de 10 000 membres coûte donc 10 000 clones à chaque recherche.
- `(cn=X)` passe par `list_groups_filtered`, donc par PostgreSQL : le cache n'a de chemin rapide que pour `sw` (`server.rs:1327`, `crates/core/src/cache.rs:599`).

**Cause de fond (vocabulaire du skill codebase-design) :**
- Le seam `Directory` est **shallow** pour la vue LDAP : 20 méthodes, dont plusieurs n'existent que pour contourner sa forme (`get_posix_accounts`, `get_group_gid_numbers`, `group_by_display` qui passe par un filtre SCIM).
- La vue reconstruit des entrées LDAP depuis des `User` SCIM, puis filtre en Rust. Toute la connaissance de la recherche est dispersée dans la vue.

**Correctif :** approfondir le cache en un module d'index d'entrées.
- Une entrée précalculée `Arc<LdapEntry>` par utilisateur et par groupe (DN, attributs, `memberOf` et `member` déjà résolus en DN). Elle est reconstruite à l'écriture de l'entrée et de ses voisines : renommer un utilisateur touche le `member` de ses groupes, renommer un groupe touche le `memberOf` de ses membres.
- Des index d'égalité (valeur en minuscules vers un ensemble d'ids) sur `objectClass`, `uid`, `cn`, `mail`, `member`, `memberOf`, `entryUUID`, `uidNumber`, `gidNumber` et `employeeNumber`. Des index préfixe (`BTreeMap`) sur `uid`, `cn` et `mail`.
- Un planificateur :
  - `&` part du plus petit ensemble de candidats indexé, puis vérifie le filtre complet ;
  - `|` fait l'union quand toutes ses branches sont indexées, sinon un parcours ;
  - la base, le scope et les `objectClass` du filtre éliminent d'emblée la branche utilisateurs ou la branche groupes.
- Une interface étroite : `search(base, scope, filtre, limite, curseur) -> page d'Arc<LdapEntry>`. La vue LDAP ne fait plus qu'encoder.
- Le filtrage SCIM utilise les mêmes index, en évaluant en RAM avec `crates/core/src/filter/eval.rs`, qui existe déjà pour l'adapter mémoire. PostgreSQL ne sert plus qu'aux écritures et au chargement.

**Terminé quand :**
- les huit lignes du tableau dépassent 50 000 op/s, groupe `all-staff` présent ;
- un test de propriété compare, sur des filtres aléatoires, le résultat du planificateur à celui d'un parcours naïf (même esprit que `filter_equivalence.rs`).

## P1 : sécurité du bind (mesuré)

1. **Verrouillage contournable par la casse.**
   - Le verrouillage est indexé par le DN exact : `crates/ldap/src/dn.rs:148-152` ne normalise que les noms d'attributs. Le bind, lui, compare `lower(user_name)`.
   - Mesuré : après 6 échecs sur `uid=benchuser1`, le bon mot de passe est refusé sur `uid=benchuser1` mais **accepté** sur `uid=BenchUser1`.
   - Chaque variante de casse dispose donc de ses propres 5 essais : 32 variantes pour `alice`.
   - Correctif : indexer le verrouillage sur l'id résolu, ou sur le `userName` en minuscules.
2. **Oracle de temps.**
   - Mesuré sur 30 binds chacun : utilisateur inconnu ≈ 4,9 ms, compte inactif ≈ 4,7 ms, compte actif avec un mauvais mot de passe ≈ 26 ms.
   - Cause : `crates/core/src/pg/bind.rs:42` répond avant argon2 si l'utilisateur est inconnu, et `bind.rs:48` court-circuite (`active && verify`).
   - Conséquence : un attaquant énumère les comptes valides et repère les comptes désactivés, ce qui contredit l'invariant « rien n'est divulgué ».
   - Correctif : toujours vérifier contre un hash factice aux mêmes paramètres, et tester `active` après la vérification.
3. **Verrouillage de n'importe quel compte.** Cinq mauvais mots de passe suffisent à bloquer n'importe quel utilisateur. Correctif : clé (DN, IP source) ou délai progressif.

**Terminé quand :**
- un test montre qu'une variante de casse d'un DN verrouillé est refusée ;
- un hasher injecté compte exactement une vérification argon2 dans les trois cas : inconnu, inactif, mauvais mot de passe.

## P1 : les écritures gèlent les lectures

- Les écritures locales du cache prennent le verrou d'écriture **avant** de déléguer à PostgreSQL (`cache.rs:662-751`). Elles le gardent pendant argon2 et 3 à 5 allers-retours.
- Le `RwLock` de tokio est équitable : les lectures font la queue derrière un écrivain.
- Mesuré : un seul client SCIM séquentiel (≈ 35 `POST` avec mot de passe par seconde) fait passer les recherches `(uid=X)` de **36 466 à 15 525 op/s** (−57 %), et la latence max de 1,6 à 30,5 ms.
- Si PostgreSQL ne répond plus (bascule, pool saturé), une seule écriture en vol bloque **toutes** les lectures de l'instance jusqu'au timeout d'acquisition du pool (30 s par défaut). Le cache ne protège donc plus la disponibilité.

**Correctif :** écrire dans PostgreSQL sans verrou, puis appliquer le résultat sous verrou par le même chemin que `apply_event`, avec la garde de version (chantier suivant). L'ordre est garanti par la version, plus par le verrou.

> **État au 2026-12-08 :** fait dans `core/src/cache.rs`. Le second critère
> est vérifié par `crates/core/tests/cache_ram.rs` : une ligne verrouillée
> par une autre transaction bloque le `PUT`, alors que `get_user`,
> `list_users` et `verify_bind` répondent tous en moins de 50 ms. Pour
> une base fermée, le test ferme le pool au lieu de lancer `docker pause`.
> Le premier critère (banc mixte, −10 % au plus, latence max sous 5 ms)
> reste à mesurer.

**Terminé quand :**
- le même test mixte perd moins de 10 % de débit en lecture, avec une latence max sous 5 ms ;
- un test met PostgreSQL en pause (`docker pause`) pendant une écriture et vérifie que les lectures continuent d'être servies.

## P1 : garde `last_modified` non monotone

- `updated_at = now()` (`write.rs:240`, `patch.rs:82`, `patch.rs:112`) vaut l'heure de **début** de transaction.
- Scénario : deux transactions concurrentes sur la même ligne (deux instances, ou un rejeu de l'IdP pendant une synchro RH). T_a démarre en premier, attend le verrou de ligne et commite en dernier, avec un `updated_at` plus ancien que celui de T_b.
- Une instance qui a T_b en cache ignore alors le NOTIFY de T_a, à cause de la garde `>=` (`cache.rs:945`). L'entrée reste périmée jusqu'au resync, soit 5 minutes.
- Même famille de problème : `replace_user` lit `active` et `password_hash` sans `FOR UPDATE` (`write.rs:220`). Deux `PUT` concurrents peuvent donc perdre une mise à jour.

**Correctif :**
- Colonne `version bigint NOT NULL DEFAULT 1`, avec `SET version = version + 1`. Le verrou de ligne la rend strictement monotone. La garde du cache compare cette version.
- Bonus : `meta.version` et l'ETag (RFC 7644 §3.14) deviennent gratuits, et `If-Match` donne aux IdP un contrôle de concurrence optimiste.

**Terminé quand :** un test force l'entrelacement de deux transactions (verrou consultatif) et vérifie la convergence sans resync.

> **État au 2026-12-08 :** la garde du cache compare `meta.version`. Le
> test unitaire `la_version_decide_et_pas_last_modified` (`cache.rs`)
> rejoue l'entrelacement : la version la plus récente a le `lastModified`
> le plus ancien. Le test `des_ecritures_concurrentes_de_deux_instances_convergent_sans_resync`
> fait converger 24 `PUT` concurrents de deux instances sans resync
> périodique.

## P1 : argon2 sur les threads du runtime

- Le hachage et la vérification s'exécutent directement dans l'async (`write.rs:32`, `bind.rs:48`). Le hachage a même lieu dans une transaction ouverte et sous le verrou du cache.
- Mesuré sur cette machine : argon2id aux paramètres par défaut (m = 19 MiB, t = 2) coûte 13,9 ms sur un cœur et plafonne à **151 vérifications/s** sur 12 threads, car il est limité par la bande passante mémoire.
- Mesuré : 12 clients qui font des binds en parallèle → débit des recherches −36 %, latence max de 1,6 à 31,9 ms. Avec une rafale de connexions (50 binds ou plus), tous les workers tokio sont occupés par argon2.

**Correctif :**
- Un pool dédié : `spawn_blocking` borné par un `Semaphore` dimensionné à N − 2 cœurs.
- Hacher **avant** `BEGIN`.
- Paramètres argon2 configurables, avec re-hachage au bind réussi quand ils changent.

**À propos de BENCH.md :** sa conclusion sur le bind tient. 116 binds/s mesurés pour un plafond KDF de 151, l'écart avec OpenDJ vient bien du KDF. Pour une comparaison loyale, configurer OpenDJ avec un schéma lent (PBKDF2), au lieu du texte en clair.

## P2 : gros groupes, coûts quadratiques

- `swap_group` (`cache.rs:303`) appelle `Vec::contains` dans des boucles, soit O(n × m) sous le verrou d'écriture. Remplacer un groupe de 10 000 membres coûte 10⁸ comparaisons.
- Chaque écriture de groupe supprime toutes les appartenances puis réinsère **un `INSERT` par membre** (`write.rs:321`, `write.rs:384`, `patch.rs:130`). Ajouter un membre à `all-staff` coûte 10 000 allers-retours dans une transaction, sous le verrou du cache.
- Ensuite, le NOTIFY fait relire les 10 000 membres à chaque instance.

**Correctif :**
- Calculer le delta avec un `HashSet`.
- `INSERT … SELECT unnest($2::uuid[]) ON CONFLICT DO NOTHING` pour les ajouts, `DELETE … WHERE user_id = ANY($2)` pour les retraits.
- Un NOTIFY au niveau du delta d'appartenance, en revenant à l'upsert du groupe si le payload dépasse 8 000 octets.

**Terminé quand :** un `PATCH` qui ajoute un membre à un groupe de 10 000 membres prend moins de 20 ms.

## P2 : pagination LDAP quadratique

> **État au 2026-12-09 :** fait. Avec l'index d'entrées, le cookie porte
> la dernière clé servie et la page reprend après elle
> (`collect_page`, `server.rs`). Les annuaires sans index gardent le
> cookie à rang.

- Le cookie encode un offset, et chaque page recollecte depuis le début (`server.rs:788-850`).
- Énumérer 10 000 utilisateurs par pages de 500 construit environ 110 000 entrées. Pour 100 000 utilisateurs, environ 10 millions.
- Les outils de synchronisation (énumération SSSD, synchro GitLab ou Jenkins) parcourent tout l'annuaire de cette façon.

**Correctif :** le cookie porte la dernière clé de tri, et la page suivante reprend juste après elle dans la `BTreeMap` (`range((Excluded(clé), Unbounded))`).

## P2 : exploitation et robustesse réseau

> **État au 2026-12-08 :** fait, sauf une partie des métriques. Connexions
> bornées (`LDAP_MAX_CONNECTIONS`, `LDAP_IDLE_TIMEOUT_SECS`,
> `LDAP_TLS_HANDSHAKE_TIMEOUT_SECS`, `LDAP_MAX_SEARCH_SECS`), opérations
> concurrentes par connexion (R3), pool configurable (`DB_*`), `/readyz`,
> audit asynchrone et partitionné par mois (R1), CI (`.github/workflows/ci.yml`),
> `rust-version = 1.99` et `rust-toolchain.toml`. Reste : la taille du
> cache, le retard des NOTIFY, le nombre de resyncs et l'occupation du pool
> dans `/metrics`. **Fait le 2026-12-09**, sauf le retard des NOTIFY au sens
> strict : le payload (contrat figé) ne porte pas d'horodatage d'émission.
> On expose à la place le temps d'application des événements, les
> coupures LISTEN et l'âge de la dernière synchronisation.

- **Connexions :** ni maximum, ni timeout d'inactivité, ni timeout de handshake TLS (`server.rs:328-403`). Un client qui ouvre des sockets sans rien dire immobilise une tâche indéfiniment et épuise les descripteurs de fichiers. Ajouter `LDAP_MAX_CONNECTIONS`, `LDAP_IDLE_TIMEOUT`, un timeout de handshake et une limite de temps par recherche.
- **Une requête à la fois par connexion** (`server.rs:424`) : un bind de 25 ms bloque les recherches en file sur la même connexion. Traiter les opérations hors bind en concurrence (RFC 4511 l'autorise) et garder le bind exclusif.
- **Pool PostgreSQL :** taille codée en dur à 10, sans `acquire_timeout` ni `statement_timeout` (`crates/server/src/main.rs:53`). Les rendre configurables.
- **Santé :** `/healthz` répond toujours ok. Une instance dont le LISTEN est mort, ou qui ne joint plus PostgreSQL, se déclare saine. Ajouter `/readyz`, qui vérifie PostgreSQL et l'âge du dernier événement ou resync.
- **Métriques :** uniquement des compteurs. Ajouter des histogrammes de latence par opération LDAP et par route SCIM, la taille du cache, le retard des NOTIFY, le nombre de resyncs et l'occupation du pool.
- **Audit :**
  - un `INSERT` synchrone par bind, sur le chemin critique, donc une panne PostgreSQL fait échouer tous les binds ;
  - à 1 000 binds/s, la table reçoit 86 millions de lignes par jour ;
  - partitionner `audit_log` par mois et supprimer des partitions au lieu de faire des `DELETE`.
- **CI :** il n'y en a pas (pas de `.github/`). Ajouter fmt, `clippy -D warnings`, les tests avec un service PostgreSQL, et `cargo deny` ou `cargo audit`.
- **Version de Rust :** `rust-version = 1.85` est faux, puisque le lock exige 1.99. L'aligner, ou ajouter un `rust-toolchain.toml`.

## P2 : compatibilité IdP et migration

- **`attributes` et `excludedAttributes` ignorés (fait le 2026-12-09, `crates/scim/src/projection.rs`, sur les `GET` ; le Core charge encore les membres avant de les écarter) :** Entra ID et Okta demandent `excludedAttributes=members` sur `/Groups`. Ici, chaque `GET` renvoie les 10 000 membres d'`all-staff`.
- **`userName eq "x"` :** c'est la requête que les IdP envoient avant chaque création, et elle va dans PostgreSQL (`cache.rs:566`). Elle doit être servie depuis la RAM (voir P0).
- **Une seule identité SCIM (fait le 2026-12-09, `SCIM_NAMED_TOKENS`) :** l'acteur d'audit vaut toujours `scim-client` (`write.rs:124`). Avec Okta et un outil RH en parallèle, on ne sait pas qui a écrit quoi. Associer un nom à chaque token, et utiliser ce nom comme acteur.
- **Pas d'import (fait le 2026-12-09 : `import-ldif`, LDIF, hash hérités et POSIX repris ; hors périmètre : `changetype` autre que `add`) :**
  - ni LDIF, ni import en masse ;
  - aucun hash historique accepté (`{SSHA}`, `{SSHA512}`, `{PBKDF2}`, `{CRYPT}`, bcrypt) ;
  - impossible donc de migrer depuis OpenLDAP, OpenDJ ou IBM SDS (cité dans `cache.rs`) sans réinitialiser tous les mots de passe ;
  - correctif : vérifier le hash historique, puis re-hacher en argon2id au premier bind réussi.
- **Autorisations :** tout utilisateur authentifié peut lire tout l'annuaire, puisque la recherche est permise dès que `bound_dn` est posé. Minimum : une liste de comptes de service autorisés en lecture, et les utilisateurs restreints à leur propre entrée (configurable).

## Décisions à prendre (utilisateur)

> **État au 2026-12-08 :** R1, R2 et R3 sont tranchées ; la décision
> retenue est dans SPEC.md (tableau des décisions). Le tableau ci-dessous
> garde la question telle qu'elle était posée.

| # | Question | Recommandation |
|---|---|---|
| R1 | Garder les hash dans l'index RAM ? Aujourd'hui, chaque bind fait 4 allers-retours PostgreSQL, et une panne PostgreSQL coupe toute authentification. | Oui, avec un audit asynchrone tamponné. OpenDJ garde aussi ses hash dans son cache. Contrepartie : un dump mémoire expose les hash, déjà présents dans les sauvegardes. |
| R2 | Échelle cible : quelques dizaines de milliers d'entrées (hypothèse actuelle, reload complet toutes les 5 min), ou 100 000 à 1 million ? | Si plus de 100 000 : resync incrémental par version (`WHERE version > $dernière`) au lieu du reload complet, et mesure de la mémoire. |
| R3 | Traiter les requêtes en concurrence sur une même connexion ? | Oui après P0 et P1 : gain réel pour nslcd et les pools Java, effort moyen. |

## Ordre recommandé

1. Sécurité du bind (P1) : petit et isolé.
2. Écritures sans verrou + colonne `version` (P1) : ces changements débloquent la suite.
3. Pool argon2 (P1).
4. Index d'entrées et planificateur (P0) : le plus gros chantier, et celui qui justifie « plus performant qu'OpenDJ ».
5. Deltas de groupes et curseur de pagination (P2).
6. Exploitation et CI (P2).
7. Compatibilité IdP et migration (P2).

## Rendre le banc représentatif

BENCH.md utilise 2 groupes de 3 membres, des filtres nus et un client sur la même machine que le serveur. Il faut :
- ajouter à `ldap_bench` une option `--filter` (modèle avec `{u}`) et une option `--base` ;
- publier les percentiles de latence ;
- ajouter les scénarios mixtes : recherches pendant des binds, recherches pendant des écritures SCIM ;
- utiliser le jeu de données ci-dessous, rejouer OpenDJ sur les mêmes filtres, et placer le client sur une autre machine. Un portable à cœurs hybrides chargé (load 3 à 9) ne mesure pas une capacité de production.

Jeu de données (base vide migrée, `$HASH` = un hash argon2id de `benchpw`) :

```sql
INSERT INTO users (id, user_name, formatted_name, family_name, given_name, display_name, emails,
                   active, password_hash, employee_number, department, uid_number, gid_number, home_directory)
SELECT gen_random_uuid(), 'benchuser'||i, 'Bench User '||i, 'User'||i, 'Bench', 'Bench User '||i,
       jsonb_build_array(jsonb_build_object('value','benchuser'||i||'@example.org','type','work')),
       true, '$HASH', 'E'||i, 'Dept'||(i%50), 20000+i, 20000+i, '/home/benchuser'||i
FROM generate_series(0,9999) i;
INSERT INTO groups (id, display_name, gid_number)
SELECT gen_random_uuid(), 'team'||g, 30000+g FROM generate_series(0,199) g;
INSERT INTO memberships (group_id, user_id)
SELECT g.id, u.id FROM groups g JOIN users u
  ON g.display_name LIKE 'team%' AND u.user_name LIKE 'benchuser%'
 AND (substring(u.user_name from 10)::int % 200) = substring(g.display_name from 5)::int;
INSERT INTO groups (id, display_name, gid_number) VALUES (gen_random_uuid(), 'all-staff', 39999);
INSERT INTO memberships (group_id, user_id)
SELECT (SELECT id FROM groups WHERE display_name = 'all-staff'), id FROM users WHERE user_name LIKE 'benchuser%';
SELECT setval('uid_number_seq', 40000); SELECT setval('gid_number_seq', 40000);
```

Démarrer le serveur **après** le chargement : le cache se remplit au démarrage.
