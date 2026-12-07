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
- Chaque écriture passe par le Core avec son auteur et sa source (SCIM ou LDAP), et émet un événement `tracing`.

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

Classes : `inetOrgPerson`, `posixAccount`.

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

Classes : voir D3.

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

**Terminé quand :**
- chaque endpoint a un test d'intégration qui vérifie la forme de la réponse ;
- les cas limites de pagination (`startIndex` < 1, `count=0`, page après la fin) et le 404 SCIM sont testés.

### M2 : CRUD et filtrage

- `POST`, `PUT`, `PATCH`, `DELETE` sur `/Users` et `/Groups`.
- `POST` en doublon : 409 avec `scimType: uniqueness`.
- `PUT` remplace la ressource : un attribut modifiable omis est effacé, sauf `password` et `active`, qui sont conservés.
- Filtrage : grammaire `pest`, puis AST typé, puis SQL.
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

## Critères [humain] vérifiés

- **M4** — vérifié le 2026-10-13 avec les outils OpenLDAP 2.7.2 (paquet Arch `openldap`) contre le serveur réel : `ldapwhoami` en bind utilisateur (créé par SCIM) et bind readonly ; `ldapsearch` en scopes base (root DSE), one (`ou=people`), sub, filtres égalité / sous-chaîne / composé `(&(objectClass=groupOfNames)(member=…))`, attributs opérationnels (`entryUUID`, `pwdAccountLockedTime`) ; `ldapadd` refusé (53 `unwillingToPerform`) ; bind à mot de passe vide refusé (53).
- Un groupe vide omet `member` (D3) : un `groupOfNames` strict l'exigerait (écart RFC assumé).
- Les lectures sont servies par un index en RAM (`CachedDirectory`, voir BENCH.md) maintenu en write-through : la cohérence suppose que toutes les écritures passent par ce processus unique — vrai dans l'architecture (LDAP en lecture seule, SCIM seule voie d'écriture).

## Décisions

Décisions tranchées par l'utilisateur le 2026-10-13 :

| # | Question | Décision |
|---|---|---|
| D1 | Serveur LDAP : `ldap3_proto`, BER/ASN.1 à la main, ou export LDIF ? | **`ldap3_proto`** |
| D2 | Autoriser la recherche anonyme, qui expose tout l'annuaire ? | **Non : compte de service `cn=readonly,dc=example,dc=org`** |
| D3 | Classes de groupe : `groupOfNames`, `posixGroup`, ou les deux ? | **Les deux, avec `posixGroup` auxiliaire (rfc2307bis) ; un groupe vide omet `member`** |
| D4 | Renommer un utilisateur change-t-il son DN ? | **Oui : DN calculé depuis `userName`, identité stable par `entryUUID`** |
| D5 | TLS natif ou terminé par un proxy ? | **LDAPS (636) natif, HTTPS par un proxy** |
