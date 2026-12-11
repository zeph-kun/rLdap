# Spec : annuaire d'identités SCIM 2.0 + LDAP

## But

Un annuaire central d'utilisateurs et de groupes (la source de vérité d'une organisation), écrit en Rust et exposé par deux protocoles :

- **SCIM 2.0** (REST/JSON) : les IdP et outils RH (Okta, Entra ID, Workday) y provisionnent les comptes.
- **LDAP v3** : les applications legacy y authentifient les utilisateurs (bind) et font des recherches.

Le défi d'architecture : **une seule donnée, deux vues**. C'est un projet d'apprentissage destiné à être publié sur GitHub, et sa pièce maîtresse est le filtrage SCIM.

## Règles de travail

- Un milestone à la fois, dans l'ordre. Un milestone est terminé quand chacun de ses critères « Terminé quand » a été vérifié en l'exécutant.
- Les critères marqués **[humain]** se demandent à l'utilisateur.
- Avant un milestone bloqué par une décision ouverte (fin de ce fichier), poser la question à l'utilisateur et consigner sa réponse ici.
- Les RFC font foi. Signaler tout écart entre elles et cette spec.

## Architecture

```
IdP / outil RH ──► Vue SCIM (HTTP) ──┐
                                     ├──► Core ──► PostgreSQL
Apps legacy ─────► Vue LDAP (TCP) ───┘
```

- **Core** : modèle, règles métier, mapping, stockage, audit. Lui seul accède à la base.
- **Vue** : adaptateur de protocole qui traduit les requêtes vers le Core.
- Un seul binaire (`tokio`) sert les deux vues.

| Besoin | Choix |
|---|---|
| Runtime, HTTP | `tokio`, `axum` |
| Stockage | PostgreSQL avec `sqlx` (Docker Compose en dev et en test) |
| JSON | `serde`, `serde_json` |
| Parser de filtres SCIM | `pest` |
| Protocole LDAP côté serveur | `ldap3_proto` (voir D1) |
| Client LDAP pour les tests | `ldap3` |
| Mots de passe | `argon2` (argon2id) |
| Logs | `tracing` |

## Standards

| RFC | Sujet |
|---|---|
| 7643 | Schéma SCIM : `User`, `Group`, extension `EnterpriseUser` |
| 7644 | Protocole SCIM |
| 4510 à 4513 | LDAP : vue d'ensemble, protocole, modèle, authentification |
| 4514, 4515 | Représentation texte des DN et des filtres |
| 2798, 2307 | `inetOrgPerson`, `posixAccount`, `posixGroup` |

## Hors périmètre

`/Bulk`, `/Me`, tri, ETag, écritures LDAP, SASL, StartTLS, groupes imbriqués, multi-tenant.

## Invariants (valables à tous les milestones)

### Données

- `id` : UUID attribué par le serveur, immuable.
- `externalId` : identifiant côté IdP, stocké tel quel, sensible à la casse.
- `userName` : obligatoire, unique, insensible à la casse.
- `Group.displayName` : unique, car il sert de RDN LDAP.
- L'appartenance se modifie par `Group.members`. `User.groups` est en lecture seule.
- Attribut absent, `null` et `[]` signifient tous « non assigné » (RFC 7643 §2.5).
- Chaque écriture passe par le Core avec son auteur et sa source (SCIM, LDAP ou `import` pour `import-ldif`), et émet un événement `tracing`.

### Sécurité

- Un compte `active: false` échoue au bind (`invalidCredentials`).
- Un bind avec un DN et un mot de passe vide est refusé (`unwillingToPerform`, RFC 4513 §5.1.2).
- Mot de passe (`password`, `userPassword`) : stocké haché, absent de toutes les réponses des deux vues et de tous les logs.
- SQL : valeurs en paramètres liés, noms de colonnes issus d'une liste blanche.
- Secrets (token SCIM, mots de passe de service) fournis par l'environnement, hors du dépôt.

### Conformité SCIM

- Préfixe `/scim/v2`, type `application/scim+json`.
- Erreurs au format `urn:ietf:params:scim:api:messages:2.0:Error` : `status` (chaîne), `detail`, et `scimType` quand la RFC en définit un.
- `/ServiceProviderConfig` annonce uniquement les capacités déjà implémentées.

## Mapping SCIM ↔ LDAP

Base : `dc=example,dc=org`. Les valeurs de RDN sont échappées (RFC 4514).

### Utilisateur : `uid=<userName>,ou=people,dc=example,dc=org`

Classes : `inetOrgPerson`, `posixAccount`. `objectClass` porte aussi les superclasses (`top`, `person`, `organizationalPerson`, RFC 4512 §2.4.1) : les clients filtrent sur `(objectClass=person)`.

| SCIM | LDAP |
|---|---|
| `id` | `entryUUID` |
| `userName` | `uid` |
| `name.formatted`, sinon `displayName`, sinon `userName` | `cn` |
| `name.familyName`, sinon `userName` | `sn` |
| `name.givenName` | `givenName` |
| `displayName` | `displayName` |
| `emails[].value` | `mail` |
| `EnterpriseUser.employeeNumber` | `employeeNumber` |
| `EnterpriseUser.department` | `departmentNumber` |
| `EnterpriseUser.manager.value` | `manager` (DN) |
| `groups` | `memberOf` |
| `active: false` | `pwdAccountLockedTime: 000001010000Z` (attribut opérationnel) |
| (aucun) | `uidNumber`, `gidNumber`, `homeDirectory` : attribués par le Core, persistés, stables |

### Groupe : `cn=<displayName>,ou=groups,dc=example,dc=org`

Classes : voir D3, plus la superclasse `top` dans `objectClass`.

| SCIM | LDAP |
|---|---|
| `id` | `entryUUID` |
| `displayName` | `cn` |
| `members[].value` | `member` (DN) |
| (aucun) | `gidNumber` : attribué par le Core, persisté, stable |

## Milestones

### M1 : SCIM en lecture seule

- Modèles `User` (`userName`, `name`, `emails`, `active`, `groups`), `Group` et extension `EnterpriseUser` (`manager`, `department`, `employeeNumber`).
- Schéma de base de données et jeu de données de test.
- `GET /ServiceProviderConfig`, `/ResourceTypes`, `/Schemas`.
- `GET /Users`, `/Users/{id}`, `/Groups`, `/Groups/{id}`, chaque ressource avec son `meta`.
- Pagination : paramètres `startIndex` (base 1) et `count` ; réponse `ListResponse` avec `totalResults`, `startIndex`, `itemsPerPage`, `Resources`.
- Projection : `attributes` et `excludedAttributes` sur les `GET` de ressource et de liste (RFC 7644 §3.4.2.5). `id` et `schemas` sont toujours rendus ; `attributes` l'emporte sur `excludedAttributes` ; les sous-attributs (`name.givenName`) et l'extension par son URN sont acceptés. Les réponses d'écriture (`POST`, `PUT`, `PATCH`) rendent toujours la ressource entière.

**Terminé quand :**
- chaque endpoint a un test d'intégration qui vérifie la forme de la réponse ;
- les cas limites de pagination (`startIndex` < 1, `count=0`, page après la fin) et le 404 SCIM sont testés.

### M2 : CRUD et filtrage

- `POST`, `PUT`, `PATCH`, `DELETE` sur `/Users` et `/Groups`.
- `POST` en doublon : 409 avec `scimType: uniqueness`.
- `PUT` remplace la ressource : un attribut modifiable omis est effacé, sauf `password` et `active`, qui sont conservés.
- Filtrage : grammaire `pest`, puis AST typé, évalué sur l'index RAM
  (`filter::eval`). Le SQL compilé valide le filtre et sert de référence.
  - `eq`, `co`, `sw`, `and`, `or`, parenthèses.
  - Sous-attributs (`emails.type`) et filtres de valeur (`emails[type eq "work"]`).
  - Noms d'attributs et opérateurs insensibles à la casse.
  - Tout autre opérateur répond 400 `invalidFilter`.
- `PATCH` : `add`, `remove`, `replace`, avec ou sans `path`, y compris `emails[type eq "work"].value`.
  - Le parser des filtres sert aussi aux `path`.
  - Noms d'opérations insensibles à la casse (Entra ID envoie `Add`, `Replace`).
  - Atomique : toutes les opérations réussissent, ou aucune n'est appliquée.

**Terminé quand :**
- un scénario créer, filtrer, patcher, supprimer passe via HTTP ;
- un test montre que `emails[type eq "work" and value co "x"]` exige les deux conditions sur le **même** email, alors que `emails.type eq "work" and emails.value co "x"` accepte deux emails différents ;
- la priorité `and`/`or`, le filtre invalide, la tentative d'injection SQL et le `PATCH` partiellement en échec sont testés.

### M3 : authentification et robustesse

- Bearer token exigé sur tous les endpoints (401 sinon).
- Requêtes rejouées : `POST` répond 409, `PUT` laisse le même état, `DELETE` répond 404.
- L'unicité est garantie par des contraintes en base : deux `POST` concurrents donnent un 201 et un 409.

**Terminé quand :**
- chaque code d'erreur (400, 401, 404, 409) a un test de son format ;
- les rejeux et le `POST` concurrent sont testés ;
- **[humain]** un IdP réel (Okta ou Entra ID, compte d'essai, serveur exposé en HTTPS) crée, modifie et désactive un utilisateur. Keycloak ne convient pas à ce test : il n'a pas de client SCIM sortant natif (vérifié en décembre 2026).

### M4 : serveur LDAP en lecture seule (bloqué par D1 à D4)

- Simple bind et unbind.
- Recherche avec les scopes `base`, `one`, `sub`.
- Filtres : égalité, présence (`objectClass=*`), sous-chaîne, `&`, `|`, `!`.
- Sélection des attributs demandés (`*`, `+`).
- Entrées : racine, `ou=people`, `ou=groups`, utilisateurs, groupes.
- Limites sur la taille des messages, la profondeur des filtres et le nombre de résultats.
- Les écritures sont refusées (`unwillingToPerform`).
- Port par défaut non privilégié : 1389.

**Terminé quand :**
- `ldapsearch` et `ldapwhoami` (outils OpenLDAP) fonctionnent contre le serveur ;
- des tests avec le client `ldap3` couvrent les trois scopes, chaque type de filtre, et le bind dans quatre cas : réussi, mauvais mot de passe, mot de passe vide, compte désactivé.

### M5 : cohérence des deux vues

**Terminé quand** des tests d'intégration montrent que la première recherche LDAP après une réponse SCIM reflète :
- la création, la modification et la suppression d'un utilisateur et d'un groupe ;
- l'ajout et le retrait d'un membre (`member`, `memberOf`) ;
- la désactivation (bind refusé, `pwdAccountLockedTime` présent), puis la réactivation ;
- le renommage d'un `userName` (selon D4) ;

et que `uidNumber` et `gidNumber` restent identiques après un redémarrage.

### M6 : audit et finitions (bloqué par D5)

- Journal d'audit persistant des écritures et des tentatives de bind : qui, quoi, quand, depuis quelle source.
- Métriques Prometheus (`/metrics`).
- Configuration par fichier et variables d'environnement.
- Chiffrement selon D5.
- README : architecture, schémas, installation, exemples `curl` et `ldapsearch`.

**Terminé quand :**
- chaque type d'écriture et de bind produit une entrée d'audit testée ;
- un clone neuf démarre en suivant uniquement le README.

## Écarts de conformité consignés

Consignés à la fin du projet, après revue :

- `/metrics` (M6) est servi sans Bearer : endpoint d'infrastructure hors de `/scim/v2`, à placer sur un réseau de supervision. L'invariant M3 « Bearer sur tous les endpoints » s'entend des endpoints SCIM.
- LDAPS écoute par défaut sur 1636 en dev (D5 vise 636) : 636 est un port privilégié ; configurable via `LDAP_TLS_BIND`.
- La limite de taille des messages LDAP (M4) est celle du codec `ldap3_proto` (32 Kio BER), non configurable.
- `compare` LDAP (RFC 4511 §4.10) est implémenté bien qu'hors du texte de M4 (lecture pure).
- Un groupe vide omet `member` (D3) : un `groupOfNames` strict l'exigerait (écart RFC assumé).
- `remove` d'un attribut multivalué nu avec une liste en `value` (`{"op":"Remove","path":"members","value":[{"value":id}]}`, forme d'Entra ID sans le drapeau `aadOptscim062020`) retire seulement les valeurs listées, comme `members[value eq "id"]`. RFC 7644 §3.5.2.2 ne prévoit pas de `value` pour `remove` : lu à la lettre, le chemin nu viderait le groupe à chaque départ d'un membre côté IdP. Une liste vide ou illisible répond 400 `invalidValue`.
- Les lectures sont servies par un index en RAM (`CachedDirectory`, voir BENCH.md) maintenu en write-through : la cohérence suppose que toutes les écritures passent par ce processus unique — vrai dans l'architecture (LDAP en lecture seule, SCIM seule voie d'écriture). **Levé en production-ready (voir « Multi-instance » ci-dessous).**

## Production-ready (2026-12-07) : décisions et écarts consignés

Quatre chantiers intégrés (A1 pagination LDAP, A2 sync multi-instances,
A3 durcissement, A4 exploitation), 358 tests verts.

### Multi-instance (levée de l'invariant « processus unique »)

Plusieurs instances derrière un load-balancer, synchronisées en temps réel
via PostgreSQL : chaque écriture commitée émet `pg_notify` sur le canal
`ldap_scim_cache` (payload `{"kind","id","op"}`) **dans la même
transaction** ; chaque instance écoute (`CachedDirectory::watch`) et met
à jour son index de manière ciblée (relecture par id — un événement est
un pointeur d'invalidation, pas un transport de valeur).

- **Ordre non garanti** entre sessions (NOTIFY inter-sessions) :
  convergent par construction — rejouer/doubler/perdre l'ordre converge
  toujours vers l'état courant de la ligne (testé).
- **Branchement sans trou** : `watch()` fait LISTEN puis snapshot ; une
  instance démarrant en retard est resynchronisée par son eager load.
- **Latence mesurée** : ~1–6 ms (médiane 1,35 ms).
- **Fenêtre d'incohérence** (~1–6 ms par écriture distante) : modèle
  lecture-échelonnée ; pour du read-your-writes strict, sticky routing
  au load-balancer (non implémenté, décision d'architecture à prendre).
- Un échec de relecture (3 essais) laisse l'entrée périmée jusqu'au
  prochain événement la concernant ; loggé en warning.
- **Filet de sécurité de synchro** : la perte de la connexion LISTEN est
  détectée via `try_recv() == Ok(None)` (`recv()` la masquerait — sqlx
  reconnecte en silence et les NOTIFY de l'intervalle sont perdus) ; au
  reconnect, un resync est fait avant de reprendre. Un **resync
  périodique** complète : `DEFAULT_RESYNC_INTERVAL` = 5 min
  (`watch(pool)`), surchargeable par `watch_with(pool, durée)`. Depuis le
  2026-12-08, ce resync est incrémental (voir « Cache » plus bas).
- **Discipline de verrou** : aucun `.await` réseau sous le write lock, ni
  dans la synchro ni, depuis le 2026-12-08, dans les écritures locales
  (voir « Cache » plus bas).

### Pagination LDAP (RFC 2696) et schéma

- `Simple Paged Results` (1.2.840.113556.1.4.319) annoncé dans le root
  DSE, `cn=Subschema` publié (`subschemaSubentry`).
- Cookie **sans état** : rien à purger ni expirer, cohérent
  multi-process. Il porte la dernière clé servie (étape statiques /
  utilisateurs / groupes, puis nom du RDN et `entryUUID`, magic `LK`) et
  la page suivante reprend juste après : le coût d'une page ne dépend pas
  de son rang, et une écriture entre deux pages ne décale rien. Un cookie
  illisible, dont l'ancien magic `LP` (rang de reprise, retiré avec le
  chemin sans index), est refusé (`unwillingToPerform`, « cookie de
  pagination invalide »). Un cookie n'est pas lié à sa recherche (la RFC
  ne l'exige pas).
- En paginé, la taille de page remplace `max_results` (le client
  énumère au-delà) ; `sizeLimit` ignoré en paginé (RFC 2696 recommande
  de ne pas envoyer les deux).
- `cn=Subschema` n'entre pas dans les scans subtree du suffixe (comme
  le root DSE) : accessible par son DN.
- Criticalité : le codec `ldap3_proto` ne l'expose pas pour certains
  contrôles typés — traités non critiques ; un contrôle inconnu
  critique renvoie `unavailableCriticalExtension`.

### Durcissement

- **Lockout du bind** (`LDAP_BIND_LOCKOUT_*`) : état en RAM, par compte
  (DN en minuscules, noms et valeurs). Deux paliers : (compte, IP
  source ; IPv6 par /64) à `MAX` échecs, puis compte toutes sources à
  `MAX_GLOBAL`. État par instance **et par listener** (LDAP et LDAPS) :
  le budget d'échecs est multiplié d'autant (écart assumé ; option état
  partagé PG plus tard). Réponse identique à un échec ordinaire (testée
  octet-identique hors msgid) mais latence différente (µs vs ~50 ms
  argon2) : choix assumé, la protection CPU prime. **Chaque rejet
  verrouillé est journalisé** (critère M6 plein) : `audit_bind_attempt`
  écrit `action='bind_failure'`, `detail="locked"`, `actor` = DN brut,
  aucun secret — une requête PG sur ce chemin protégé uniquement.
  Table plafonnée (65 536 entrées), fail-open au-delà (borne la RAM
  contre les bombardements de DN distincts).
- **Conventions d'`actor` dans l'audit** : tentatives de bind ordinaires
  = `actor` = userName (avec `resource_id` résolu si l'utilisateur
  existe) ; rejets lockout = `actor` = DN brut (jamais résolu, rien de
  divulgué). Les deux conventions coexistent, assumé.
- **Tokens SCIM** : `SCIM_BEARER_TOKEN` accepte une liste (rotation sans
  coupure, fail-closed si vide) ; la comparaison en temps constant par
  élément révèle l'*indice* du token qui matche — tous publics
  (configuration), écart nul en pratique.
- **Import LDIF** (`import-ldif`, README « Migrer depuis… ») : le seul
  chemin qui écrit un hash tel quel (`UserInput.imported_hash`, refusé
  s'il n'est pas d'un schéma que le bind vérifie) et des identifiants
  POSIX choisis (`UserInput.posix`, `GroupInput.gid_number`), `POST`
  seulement : `PUT`, SCIM et LDAP ne les lisent jamais. Les séquences
  `uid_number_seq` et `gid_number_seq` avancent au-delà des numéros
  repris. Lecture complète avant écriture (la syntaxe est tout ou rien),
  puis écriture entrée par entrée avec rapport, idempotente : l'existant
  est détecté par nom AVANT l'écriture, car PostgreSQL signalerait la
  collision d'`uid_number` plutôt que celle du nom.
- **Tokens SCIM nommés** : `SCIM_NAMED_TOKENS` (`nom:secret`, séparés par
  des virgules) s'ajoute à `SCIM_BEARER_TOKEN`, qui peut alors rester
  vide. Le nom est l'acteur de `audit_log` pour les écritures faites avec
  le token (`scim-client` pour la liste simple, nom réservé). Variable
  séparée plutôt qu'un format dans la liste simple : un token existant
  qui contient `:` ne change pas de sens. Noms et secrets uniques, nom
  limité à `[A-Za-z0-9._-]`.
- **Rétention d'audit** (`AUDIT_RETENTION_DAYS`, 90) : purge par
  processus en lots bornés, idempotente (multi-instance = purges
  doublées sans effet).

### Exploitation

- `/healthz` sans authentification (probe d'infrastructure, comme
  `/metrics`) ; jamais de secret ni d'accès base dans la réponse.
- **Drain asymétrique** à l'arrêt (SIGTERM) : SCIM drainé (deadline
  10 s), listeners LDAP refermés sans traquer les sessions établies —
  les clients LDAP réessaient ; comportement des annuaires en arrêt.
- systemd `Type=notify` : `READY=1` une fois les migrations, le cache et
  tous les listeners prêts, `STOPPING=1` au drain, watchdog optionnel ;
  sondes applicatives `/healthz` (vivant) et `/readyz` (prêt).
- Image builder Docker `rust:1.99` : le `Cargo.lock` verrouillé ne
  compile plus sur le plancher `rust-version = 1.85` (let-chains,
  `ar_archive_writer`) — le plancher workspace reste 1.85, l'image de
  build suit le toolchain qui compile le lock.
- Sauvegardes `pg_dump -Fc` : les dumps contiennent les hashs argon2 —
  répertoires de sauvegarde aussi sensibles que la base (cf. docs/PRA.md).

## Critères [humain] vérifiés

- **M4** — vérifié le 2026-10-13 avec les outils OpenLDAP 2.7.2 (paquet Arch `openldap`) contre le serveur réel : `ldapwhoami` en bind utilisateur (créé par SCIM) et bind readonly ; `ldapsearch` en scopes base (root DSE), one (`ou=people`), sub, filtres égalité / sous-chaîne / composé `(&(objectClass=groupOfNames)(member=…))`, attributs opérationnels (`entryUUID`, `pwdAccountLockedTime`) ; `ldapadd` refusé (53 `unwillingToPerform`) ; bind à mot de passe vide refusé (53).

## Décisions

Décisions tranchées par l'utilisateur le 2026-10-13 :

| # | Question | Décision |
|---|---|---|
| D1 | Serveur LDAP : `ldap3_proto`, BER/ASN.1 à la main, ou export LDIF ? | **`ldap3_proto`** |
| D2 | Autoriser la recherche anonyme, qui expose tout l'annuaire ? | **Non : compte de service `cn=readonly,dc=example,dc=org`** |
| D3 | Classes de groupe : `groupOfNames`, `posixGroup`, ou les deux ? | **Les deux, avec `posixGroup` auxiliaire (rfc2307bis) ; un groupe vide omet `member`** |
| D4 | Renommer un utilisateur change-t-il son DN ? | **Oui : DN calculé depuis `userName`, identité stable par `entryUUID`** |
| D5 | TLS natif ou terminé par un proxy ? | **LDAPS (636) natif, HTTPS par un proxy** |

Décisions tranchées par l'utilisateur le 2026-12-07 (« l'annuaire le plus optimisé possible pour tous les cas de figure », voir docs/REVUE-PRODUCTION.md) :

| # | Question | Décision |
|---|---|---|
| R1 | Garder les hash de mots de passe dans l'index RAM ? | **Oui** : le bind est servi depuis la RAM (PostgreSQL hors du chemin du bind), l'audit des binds part par un écrivain asynchrone tamponné, sans perte silencieuse. Les hash ne sortent toujours d'aucune vue ni d'aucun log. |
| R2 | Échelle cible ? | **Jusqu'à 1 million d'utilisateurs, 100 000 groupes, des groupes jusqu'à 100 000 membres.** Resync incrémental (filigrane de transactions) au lieu du reload complet ; mémoire mesurée et publiée. |
| R3 | Requêtes concurrentes sur une même connexion LDAP ? | **Oui** : les opérations hors bind s'exécutent en parallèle (RFC 4511), le bind reste exclusif, `abandon` annule l'opération visée. |

### Objectif de performance (2026-12-07)

Plus rapide qu'OpenDJ sur **tous** les chemins de lecture réalistes, mesurés avec groupes réalistes et filtres composés depuis le suffixe (tableau de docs/REVUE-PRODUCTION.md) ; aucune lecture LDAP/SCIM ne dépend de PostgreSQL ; une écriture ne bloque jamais les lectures.

### Index d'entrées LDAP (P0, 2026-12-08)

- La vue LDAP sert les utilisateurs et les groupes depuis des entrées
  précalculées, tenues par le cache du Core (`CacheObserver`). Elle n'a
  plus d'autre chemin (2026-12-10) : elle exige un annuaire indexable (un
  adapter dont `Directory::observe` rend un observateur : en pratique
  `CachedDirectory`) et `serve*` refuse de démarrer sinon (`InvalidInput`,
  « annuaire non indexable »). L'index se présente à la vue derrière le
  seam `EntrySource` (`search` d'une branche avec curseur, `by_name`) ;
  `ScriptedSource` (feature `test-support`) tient ce rôle pour les tests
  sans base.
- Indexés en égalité et en préfixe : `uid`, `cn`, `mail`, `memberOf`,
  `entryUUID`, `uidNumber`, `gidNumber`, `employeeNumber` (utilisateurs) ;
  `cn`, `member`, `entryUUID`, `gidNumber` (groupes). `objectClass` écarte
  une branche entière. Tout autre filtre parcourt les entrées.
- Une écriture en attente de PostgreSQL ne retarde aucune recherche LDAP
  ni aucune lecture SCIM (voir « Cache » ci-dessous).
- Coût : environ 3,4 Kio de plus par utilisateur (BENCH.md).

### Cache : écritures sans verrou, resync incrémental, bind en RAM (2026-12-08)

- **Écritures sans verrou** : une écriture SCIM passe par PostgreSQL sans
  verrou du cache, puis applique la ligne écrite sous le verrou, le temps
  d'une mise à jour d'index. Une écriture lente ou une base qui ne répond
  plus ne retarde ni les lectures ni les binds (testé : ligne verrouillée
  par une autre transaction pendant un `PUT`).
- **Garde de version** : une valeur n'est appliquée que si sa
  `meta.version` dépasse celle de l'index (au lieu de `meta.lastModified`,
  qui n'est pas monotone). Écritures locales, NOTIFY et resync convergent
  dans n'importe quel ordre.
- **Suppressions** : l'index garde une pierre tombale par id supprimé, tant
  qu'une lecture PostgreSQL commencée avant la suppression est en vol :
  une valeur lue avant la suppression ne ressuscite pas l'entrée.
- **Lecture de ses écritures** : l'écriture rend la main une fois l'index à
  jour. Si la relecture échoue après le commit, l'écriture réussit quand
  même ; l'index suit au NOTIFY ou au resync suivant (warning
  « index RAM en retard »).
- **Resync incrémental (R2)** : le chargement est un snapshot PostgreSQL
  avec son filigrane, chaque resync relit seulement les lignes et pierres
  tombales écrites depuis (`changes_since`). Le snapshot complet ne sert
  plus que si le filigrane a expiré (pierres tombales purgées) ou sur
  appel explicite de `reload()`. Il est construit hors verrou, et les
  écritures appliquées pendant sa lecture y sont reportées : l'échange ne
  fait reculer aucune entrée.
- **Écritures SQL directes** : rattrapées par le resync si elles avancent
  `change_xid` (un `INSERT` le fait par défaut). Un `DELETE` direct, sans
  pierre tombale, n'est vu que par `reload()`.
- **Bind en RAM (R1)** : l'index garde le hash du mot de passe ; le bind ne
  fait aucun aller-retour PostgreSQL et survit à une base injoignable
  (testé : pool fermé). Mêmes règles que le bind PostgreSQL : un seul
  calcul KDF par tentative, `active` testé après. Le re-hachage d'un hash
  hérité part en tâche de fond. Le hash ne sort par aucune lecture.
- **Filtrage SCIM en RAM** : le filtre est compilé en SQL sans être
  exécuté (mêmes refus que PostgreSQL), puis évalué sur les entrées de
  l'index. Les candidats viennent des index quand le filtre le permet
  (`id`, `userName`, `displayName`, `groups.value`, `members.value`,
  `manager.value`), sinon d'un parcours complet. Un test de propriété
  compare pages, ordre et `totalResults` à PostgreSQL sur des filtres
  aléatoires (`crates/core/tests/cache_filter.rs`). Limite connue :
  `lower()` de PostgreSQL et `to_lowercase` de Rust divergent sur le sigma
  final grec (`Σ` en fin de mot).
