# Documentation fonctionnelle : ldap_scim

Public visé : responsables d'identité, intégrateurs, équipes applicatives et exploitants qui veulent savoir **ce que fait l'annuaire**, pas comment il est codé. Pour le fonctionnement interne, voir [DOC-TECHNIQUE.md](DOC-TECHNIQUE.md). Pour les décisions qui font foi, voir [SPEC.md](../SPEC.md).

Sommaire

1. [À quoi sert l'annuaire](#1-à-quoi-sert-lannuaire)
2. [Acteurs et parcours](#2-acteurs-et-parcours)
3. [Les données](#3-les-données)
4. [Règles de gestion](#4-règles-de-gestion)
5. [Fonctions de la vue SCIM (écrire et lire)](#5-fonctions-de-la-vue-scim-écrire-et-lire)
6. [Fonctions de la vue LDAP (authentifier et rechercher)](#6-fonctions-de-la-vue-ldap-authentifier-et-rechercher)
7. [Correspondance SCIM ↔ LDAP](#7-correspondance-scim--ldap)
8. [Sécurité et conformité](#8-sécurité-et-conformité)
9. [Traçabilité (audit)](#9-traçabilité-audit)
10. [Cohérence entre les deux vues et entre les instances](#10-cohérence-entre-les-deux-vues-et-entre-les-instances)
11. [Reprise de l'existant (migration)](#11-reprise-de-lexistant-migration)
12. [Exploitation au quotidien](#12-exploitation-au-quotidien)
13. [Scénario de bout en bout](#13-scénario-de-bout-en-bout)
14. [Ce que l'annuaire ne fait pas](#14-ce-que-lannuaire-ne-fait-pas)
15. [Glossaire](#15-glossaire)

---

## 1. À quoi sert l'annuaire

ldap_scim est **l'annuaire central des comptes d'une organisation** : la liste de ses utilisateurs et de ses groupes, avec leurs mots de passe, qui sert de référence à toutes les applications.

Il répond à deux besoins qui s'opposaient jusqu'ici :

| Besoin | Qui | Comment |
|---|---|---|
| **Alimenter** l'annuaire : créer, modifier, désactiver, supprimer des comptes et des groupes | outils RH et fournisseurs d'identité (Okta, Entra ID, Workday…) | **SCIM 2.0**, une API web (HTTP/JSON) |
| **Consommer** l'annuaire : vérifier un mot de passe, retrouver un compte, lister les membres d'un groupe | applications historiques (Linux/SSSD, GitLab, Jenkins, Grafana, Keycloak…) | **LDAP v3**, le protocole d'annuaire que ces applications parlent depuis toujours |

**Une seule donnée, deux vues.** Ce qu'on écrit par SCIM est immédiatement ce qu'on lit par LDAP : il n'y a ni synchronisation à planifier ni copie à réconcilier.

```
  Outils RH / IdP ──(SCIM, écriture et lecture)──►┐
                                                  ├──► un annuaire unique
  Applications ─────(LDAP, authentification       │      (+ journal d'audit)
                     et recherche)───────────────►┘
```

Ce que l'on gagne :

- un seul endroit où désactiver un départ : le compte devient inutilisable partout à la fois ;
- les applications anciennes continuent de fonctionner sans être réécrites ;
- chaque modification et chaque tentative de connexion est tracée ;
- des lectures très rapides, et une authentification qui continue de fonctionner même si la base de données est momentanément injoignable ;
- la possibilité de reprendre un annuaire existant (OpenLDAP, OpenDJ, IBM SDS) sans réinitialiser les mots de passe.

## 2. Acteurs et parcours

| Acteur | Rôle | Ce qu'il fait |
|---|---|---|
| **Fournisseur d'identité / outil RH** | alimente | crée, modifie, désactive, supprime utilisateurs et groupes par SCIM, avec un *token* qui l'identifie |
| **Application cliente LDAP** | consomme | se connecte avec le compte de service, recherche des comptes et des groupes |
| **Utilisateur final** | s'authentifie | présente son identifiant et son mot de passe à une application, qui les fait vérifier par LDAP |
| **Administrateur de l'annuaire** | exploite | déploie, configure, fait tourner les tokens, importe, surveille, sauvegarde |
| **Auditeur / sécurité** | contrôle | consulte le journal d'audit et les métriques |

### Parcours principaux

1. **Arrivée d'un collaborateur.** L'outil RH crée l'utilisateur par SCIM (avec un mot de passe initial) ; il l'ajoute à ses groupes. Dès la réponse SCIM, il peut s'authentifier sur les applications LDAP.
2. **Changement de poste.** L'outil RH modifie le département, le manager ou les groupes ; les applications voient la nouvelle situation à leur prochaine recherche.
3. **Départ.** L'outil RH désactive le compte (`active: false`). La connexion est refusée immédiatement sur toutes les applications ; le compte reste visible, marqué comme verrouillé, jusqu'à sa suppression.
4. **Connexion applicative.** L'utilisateur saisit ses identifiants dans l'application, qui fait un *bind* LDAP : accepté si le compte est actif et le mot de passe correct.
5. **Recherche.** L'application retrouve un compte par identifiant ou e-mail, liste les membres d'un groupe, ou les groupes d'un compte.
6. **Reprise de l'existant.** L'administrateur importe un export LDIF de l'ancien annuaire : les comptes, groupes, numéros POSIX et mots de passe sont repris.
7. **Contrôle.** L'auditeur interroge le journal : qui a modifié quoi, quand, par quel canal, et qui a tenté de se connecter.

## 3. Les données

### 3.1 Utilisateur

| Attribut (nom SCIM) | Obligatoire | Description |
|---|---|---|
| `id` | auto | Identifiant unique attribué par l'annuaire, **immuable**. C'est l'identité stable du compte. |
| `externalId` | non | Identifiant du compte côté fournisseur d'identité, conservé tel quel (sensible à la casse). Sert au rapprochement. |
| `userName` | **oui** | Identifiant de connexion. **Unique**, sans tenir compte de la casse (`Alice` = `alice`). |
| `name.formatted`, `name.familyName`, `name.givenName` | non | Nom complet, nom, prénom. |
| `displayName` | non | Nom d'affichage. |
| `emails[]` | non | Adresses : `value`, `type` (`work`, `home`…), `primary`. |
| `active` | non (vrai par défaut) | `false` = compte désactivé : connexion impossible. |
| `password` | non | Mot de passe. **Écriture seule** : stocké haché, jamais relu ni renvoyé. |
| Extension *EnterpriseUser* : `employeeNumber`, `department`, `manager` | non | Matricule, service, responsable (un autre utilisateur de l'annuaire). |
| `groups[]` | **lecture seule** | Groupes dont l'utilisateur est membre, calculés automatiquement. |
| `meta` | auto | Type, dates de création et de modification, adresse de la ressource, version. |
| Identifiants POSIX (`uidNumber`, `gidNumber`, `homeDirectory`) | auto | Pour les systèmes Linux/Unix : attribués à la création, **stables à vie**, visibles côté LDAP seulement. |

### 3.2 Groupe

| Attribut | Obligatoire | Description |
|---|---|---|
| `id` | auto | Identifiant unique immuable. |
| `externalId` | non | Identifiant côté IdP. |
| `displayName` | **oui** | Nom du groupe. **Unique**, sans tenir compte de la casse. Il devient le nom d'entrée LDAP. |
| `members[]` | non | Les utilisateurs membres (par leur `id`). **C'est la seule façon de modifier l'appartenance.** |
| `meta` | auto | Comme pour l'utilisateur. |
| `gidNumber` | auto | Numéro de groupe POSIX, attribué à la création et stable (côté LDAP). |

Les groupes contiennent des utilisateurs, pas d'autres groupes (pas d'imbrication).

### 3.3 Notions communes

- **Absent, `null` et liste vide veulent tous dire « non renseigné »** (RFC 7643).
- Un utilisateur désactivé reste dans l'annuaire, avec toutes ses données ; il ne peut simplement plus s'authentifier.
- Le mot de passe n'apparaît **jamais** : ni dans les réponses SCIM, ni dans les recherches LDAP, ni dans les journaux.

## 4. Règles de gestion

| N° | Règle |
|---|---|
| RG-01 | Chaque utilisateur et chaque groupe reçoit un `id` unique (UUID) à sa création ; il ne change jamais. |
| RG-02 | `userName` est obligatoire et unique sans distinction de casse. Un doublon est refusé (HTTP 409). |
| RG-03 | `displayName` d'un groupe est obligatoire et unique sans distinction de casse. |
| RG-04 | L'appartenance à un groupe se modifie uniquement par les membres du groupe ; `groups` côté utilisateur est calculé. |
| RG-05 | Un membre de groupe ou un manager doit désigner un utilisateur existant, sinon la requête est refusée. |
| RG-06 | Supprimer un utilisateur le retire de ses groupes et vide le champ `manager` de ceux qu'il encadrait. |
| RG-07 | Un compte `active: false` ne peut pas se connecter (« identifiants invalides »). |
| RG-08 | Un mot de passe vide n'est jamais accepté à la connexion. |
| RG-09 | À la création, l'annuaire attribue `uidNumber`, `gidNumber`, `homeDirectory` (`/home/<userName>`) à l'utilisateur et `gidNumber` au groupe. Ces valeurs ne changent plus, même si le compte est renommé. |
| RG-10 | Renommer un utilisateur (`userName`) change son identifiant LDAP, mais son identité stable (`entryUUID`, qui vaut `id`) reste la même. |
| RG-11 | Remplacer une ressource (`PUT`) efface tout attribut modifiable omis, **sauf** `password` et `active`, qui sont conservés s'ils ne sont pas fournis. |
| RG-12 | Créer sans préciser `active` donne un compte actif. |
| RG-13 | Une modification partielle (`PATCH`) est **atomique** : toutes les opérations réussissent, ou aucune n'est appliquée. |
| RG-14 | Rejouer une requête est sans surprise : un `POST` répété répond 409, un `PUT` répété laisse le même état, un `DELETE` répété répond 404. |
| RG-15 | Toute écriture est tracée avec son auteur, sa source et l'heure, dans la même opération que l'écriture. |
| RG-16 | L'annuaire LDAP est en **lecture seule** : toute tentative d'écriture par LDAP est refusée. |
| RG-17 | Aucune recherche LDAP anonyme : il faut s'être authentifié (compte de service ou compte utilisateur). |

## 5. Fonctions de la vue SCIM (écrire et lire)

Adresse de base : `http(s)://<hôte>:8888/scim/v2` (HTTPS fourni par un proxy inverse). Tous les échanges utilisent `application/scim+json`. **Chaque requête doit porter un token** : `Authorization: Bearer <token>`. Sans token valide : 401.

### 5.1 Catalogue des fonctions

| Fonction | Requête | Résultat |
|---|---|---|
| Découvrir les capacités | `GET /ServiceProviderConfig`, `/ResourceTypes`, `/Schemas` | Description de ce que le service sait faire (uniquement ce qui est réellement implémenté) |
| Lister les utilisateurs | `GET /Users` | Page d'utilisateurs |
| Lire un utilisateur | `GET /Users/{id}` | La ressource |
| Créer un utilisateur | `POST /Users` | 201, la ressource créée (avec son adresse dans `Location`) |
| Remplacer un utilisateur | `PUT /Users/{id}` | 200, la ressource |
| Modifier partiellement | `PATCH /Users/{id}` | 200, la ressource |
| Supprimer | `DELETE /Users/{id}` | 204 |
| Mêmes fonctions pour les groupes | `/Groups`, `/Groups/{id}` | idem |

### 5.2 Lister : pagination, filtres, projection

- **Pagination** : `startIndex` (premier élément, à partir de 1) et `count` (taille de page : 100 par défaut, 200 au maximum, `0` pour ne demander que le total). La réponse porte `totalResults`, `startIndex`, `itemsPerPage` et `Resources`. Un `startIndex` inférieur à 1 est ramené à 1 ; au-delà de la fin, la page est vide mais le total reste exact. L'ordre est stable : utilisateurs par `userName`, groupes par `displayName`.
- **Filtres** (`?filter=…`) :
  - opérateurs `eq` (égal), `co` (contient), `sw` (commence par) ;
  - combinaisons `and`, `or`, parenthèses (`and` l'emporte sur `or`) ;
  - sans distinction de casse sur les noms d'attributs, opérateurs et valeurs de texte (sauf `externalId` et `employeeNumber`, comparés exactement) ;
  - sous-attributs : `name.givenName eq "Alice"` ;
  - filtres de valeur sur une liste : `emails[type eq "work" and value co "@example.org"]` exige **les deux conditions sur la même adresse**, alors que `emails.type eq "work" and emails.value co "x"` accepte deux adresses différentes ;
  - attributs filtrables — utilisateurs : `id`, `externalId`, `userName`, `active`, `displayName`, `employeeNumber`, `department`, `name.*`, `manager.value`, `emails.value/type/primary`, `groups.value` ; groupes : `id`, `externalId`, `displayName`, `members.value` ;
  - tout autre opérateur (`ne`, `gt`, `pr`…) ou toute erreur de syntaxe : 400 `invalidFilter`.
- **Projection** : `attributes=userName,emails` ne renvoie que ces attributs ; `excludedAttributes=members` renvoie tout sauf eux (utile pour les gros groupes). `id` et `schemas` sont toujours rendus.

Exemple : « tous les actifs du service Engineering dont le nom d'utilisateur commence par a » :

```
GET /scim/v2/Users?filter=active eq true and department eq "Engineering" and userName sw "a"&count=50
```

### 5.3 Créer, remplacer, modifier

```json
POST /scim/v2/Users
{
  "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
  "userName": "dave",
  "name": {"formatted": "Dave Martin", "familyName": "Martin", "givenName": "Dave"},
  "emails": [{"value": "dave@example.org", "type": "work", "primary": true}],
  "password": "un-mot-de-passe-initial",
  "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User": {
    "employeeNumber": "E0042", "department": "Engineering"
  }
}
```

Modification partielle (désactivation et ajout d'une adresse) :

```json
PATCH /scim/v2/Users/{id}
{
  "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
  "Operations": [
    {"op": "replace", "path": "active", "value": false},
    {"op": "add", "path": "emails", "value": [{"value": "dave.perso@example.org", "type": "home"}]}
  ]
}
```

Points à connaître :

- les opérations sont `add`, `replace`, `remove`, avec ou sans `path`, y compris sur un élément précis d'une liste (`emails[type eq "work"].value`) ; leur nom est reconnu en majuscules ou minuscules (Entra ID envoie `Add`, `Replace`) ;
- les noms d'attributs JSON sont acceptés sans distinction de casse (`userName`, `USERNAME`) ;
- `id`, `meta` ne se modifient pas ; `groups` n'est pas modifiable côté utilisateur ; `userName` et `active` ne peuvent pas être supprimés ;
- un attribut inconnu est refusé (400) au lieu d'être ignoré en silence ;
- ajouter des membres à un groupe : `PATCH` avec `add` sur `members`, ou `PUT` du groupe complet.

### 5.4 Erreurs

Toutes les erreurs ont le même format (`urn:ietf:params:scim:api:messages:2.0:Error`) avec `status`, `detail` et, quand il existe, `scimType`.

| Situation | Code | `scimType` |
|---|---|---|
| Filtre invalide, pagination non numérique | 400 | `invalidFilter` |
| Valeur ou attribut invalide, référence inconnue | 400 | `invalidValue` |
| Chemin de `PATCH` invalide | 400 | `invalidPath` |
| Token absent ou invalide | 401 | — |
| Ressource inexistante, route inconnue | 404 | — |
| Doublon de `userName` ou de nom de groupe | 409 | `uniqueness` |
| Corps de requête trop volumineux (> 1 Mio par défaut) | 413 | — |
| Service surchargé (trop de requêtes simultanées) | 503, `Retry-After: 1` | — |
| Requête trop longue (> 30 s par défaut) | 504 | — |
| Erreur interne (le détail n'est jamais divulgué) | 500 | — |

## 6. Fonctions de la vue LDAP (authentifier et rechercher)

Adresses : `ldap://<hôte>:1389` ; `ldaps://<hôte>:1636` si un certificat est configuré (TLS dès la connexion ; pas de StartTLS). Base de l'annuaire par défaut : `dc=example,dc=org`.

### 6.1 Structure de l'arbre

```
dc=example,dc=org
├── ou=people
│     └── uid=<userName>,ou=people,…        un utilisateur
├── ou=groups
│     └── cn=<displayName>,ou=groups,…      un groupe
└── cn=Subschema                             description du schéma (accessible par son nom)
```

La racine (*root DSE*, base vide) décrit les capacités du serveur.

### 6.2 Se connecter (bind)

Deux types de comptes :

| Compte | DN | Usage |
|---|---|---|
| **Compte de service** | `cn=readonly,dc=example,dc=org` (configurable) | utilisé par les applications pour rechercher |
| **Utilisateur** | `uid=<userName>,ou=people,dc=example,dc=org` | vérifier le mot de passe d'une personne |

Un bind réussit si le mot de passe est correct **et** si le compte est actif. Dans tous les autres cas (compte inconnu, mauvais mot de passe, compte désactivé, compte sans mot de passe), la réponse est **la même** (« identifiants invalides »), pour ne rien révéler sur l'existence des comptes. Un bind anonyme ou avec mot de passe vide est refusé.

**Verrouillage anti-force-brute.** Après 5 échecs en 60 secondes sur un même compte depuis une même adresse, ce compte est refusé pendant 5 minutes **depuis cette adresse** ; après 50 échecs toutes adresses confondues, il est refusé pour tout le monde pendant 5 minutes. Pendant le verrou, la réponse reste « identifiants invalides » et le mot de passe n'est même pas examiné. Les seuils sont réglables, et `0` désactive.

### 6.3 Rechercher (search)

- **Portée** : `base` (l'entrée seule), `one` (ses enfants directs), `sub` (toute la branche).
- **Filtres** : égalité `(uid=alice)`, présence `(mail=*)`, sous-chaîne `(uid=a*)`, et `&`, `|`, `!`. Les comparaisons ignorent la casse. Les comparaisons d'ordre (`>=`, `<=`), l'approximation (`~=`) et les filtres extensibles sont refusés.
- **Attributs demandés** : liste explicite, `*` (tous les attributs ordinaires), `+` (attributs opérationnels), `1.1` (aucun).
- **Limites** : 100 entrées par recherche si le client n'est pas en mode paginé (au-delà : `sizeLimitExceeded`) ; 60 secondes au plus par recherche ; filtres limités à 10 niveaux d'imbrication.
- **Pagination** (*Simple Paged Results*, RFC 2696) : le client demande des pages et énumère ainsi tout l'annuaire, au-delà de la limite de 100. Le coût d'une page ne dépend pas de sa position, et une écriture entre deux pages ne fait rien sauter ni répéter (cas de l'index habituel du serveur).
- **Comparaison** (`compare`) : « cet attribut a-t-il cette valeur ? », sans rapatrier l'entrée.
- **Who am I?** : le serveur dit sous quelle identité on est connecté.

Recherches typiques que les applications envoient :

| Besoin | Filtre |
|---|---|
| Retrouver un compte par identifiant | `(&(objectClass=inetOrgPerson)(uid=alice))` depuis la racine |
| Retrouver par e-mail | `(mail=alice@example.org)` |
| Groupes d'un utilisateur | `(&(objectClass=groupOfNames)(member=uid=alice,ou=people,dc=example,dc=org))` ou attribut `memberOf` du compte |
| Membres d'un groupe | lire `member` de `cn=engineering,ou=groups,…` |
| Comptes d'un service | `(departmentNumber=Engineering)` |

Exemples en ligne de commande :

```bash
ldapwhoami   -H ldap://hôte:1389 -x -D "uid=dave,ou=people,dc=example,dc=org" -w '…'
ldapsearch   -H ldap://hôte:1389 -x -D "cn=readonly,dc=example,dc=org" -w '…' \
             -b "dc=example,dc=org" "(uid=dave)" cn mail memberOf uidNumber entryUUID
```

### 6.4 Ce que LDAP refuse

`add`, `modify`, `delete`, `modrdn` : réponse « unwillingToPerform » (l'annuaire se modifie par SCIM uniquement). Les opérations étendues autres que *Who am I?* (StartTLS, changement de mot de passe) sont refusées.

### 6.5 Comportements de session

Une application peut envoyer plusieurs requêtes à la suite sur la même connexion sans attendre les réponses : elles sont traitées en parallèle. Un bind attend la fin des opérations en cours. Une connexion inactive depuis 5 minutes est fermée ; au-delà de 10 000 connexions simultanées, les nouvelles sont refusées avec un avis « occupé ».

## 7. Correspondance SCIM ↔ LDAP

### Utilisateur : `uid=<userName>,ou=people,dc=example,dc=org` (classes `inetOrgPerson`, `posixAccount`)

| SCIM | LDAP |
|---|---|
| `id` | `entryUUID` |
| `userName` | `uid` |
| `name.formatted`, sinon `displayName`, sinon `userName` | `cn` |
| `name.familyName`, sinon `userName` | `sn` |
| `name.givenName` | `givenName` |
| `displayName` | `displayName` |
| `emails[].value` | `mail` |
| `employeeNumber` | `employeeNumber` |
| `department` | `departmentNumber` |
| `manager` | `manager` (DN du responsable) |
| `groups` | `memberOf` (DN des groupes) |
| `active: false` | `pwdAccountLockedTime: 000001010000Z` (attribut opérationnel) + bind refusé |
| (attribués par l'annuaire) | `uidNumber`, `gidNumber`, `homeDirectory` |
| `password` | jamais exposé |

### Groupe : `cn=<displayName>,ou=groups,dc=example,dc=org` (classes `groupOfNames`, `posixGroup`)

| SCIM | LDAP |
|---|---|
| `id` | `entryUUID` |
| `displayName` | `cn` |
| `members[].value` | `member` (DN des utilisateurs) |
| (attribué) | `gidNumber` |

Particularités : les valeurs spéciales dans un nom (virgule, `+`, guillemets, etc.) sont échappées dans le DN selon la RFC 4514 ; un groupe vide n'a pas d'attribut `member` ; le nom d'une entrée suit le `userName` ou le `displayName`, tandis que son identité stable est `entryUUID`.

## 8. Sécurité et conformité

| Sujet | Ce que garantit l'annuaire |
|---|---|
| **Mots de passe** | stockés hachés (argon2id), jamais en clair, jamais renvoyés ni journalisés ; un mot de passe issu d'un ancien annuaire est converti en argon2id à la première connexion réussie |
| **Authentification SCIM** | token Bearer obligatoire partout ; plusieurs tokens possibles pour changer de token sans interruption ; tokens **nommés** pour savoir quel client a fait quoi |
| **Authentification LDAP** | pas d'anonyme ; un compte de service dédié ; verrouillage contre la force brute |
| **Divulgation** | mêmes réponses (et même temps de calcul) pour compte inconnu, mauvais mot de passe, compte désactivé |
| **Chiffrement** | LDAPS natif ; HTTPS via un proxy inverse |
| **Secrets de configuration** | fournis par l'environnement ou un fichier hors dépôt ; le service refuse de démarrer s'ils manquent |
| **Protection contre la surcharge** | limites de connexions, d'opérations simultanées, de taille de requête et de durée ; délestage SCIM (503) |
| **Sauvegardes** | contiennent les empreintes de mots de passe : à protéger comme la base elle-même |

Les endpoints d'infrastructure (`/metrics`, `/healthz`, `/readyz`) ne demandent pas de token : ils ne doivent être joignables que depuis le réseau d'exploitation.

## 9. Traçabilité (audit)

Le journal d'audit répond à : **qui, quoi, quand, par quel canal**.

| Événement | Contenu |
|---|---|
| Création, remplacement, modification, suppression d'un utilisateur ou d'un groupe | acteur (nom du token SCIM, `scim-client` pour le token simple, `import-ldif` pour une migration), source (`scim`, `import`), type et identifiant de la ressource, heure |
| Tentative de connexion LDAP, réussie ou non | identifiant tenté, résultat, heure |
| Connexion rejetée par le verrouillage | DN tenté, marquée « locked » |
| Connexion du compte de service | DN, résultat |

Propriétés :

- **aucun secret** n'y figure (ni mot de passe, ni empreinte) ;
- l'audit d'une écriture est inscrit **dans la même transaction** que l'écriture : pas d'écriture sans trace, pas de trace d'une écriture annulée ;
- l'audit des connexions est écrit en arrière-plan par lots (visible en base en une cinquantaine de millisecondes) et n'est jamais perdu en silence ; seul un arrêt brutal du processus peut perdre ce qui était encore en file ;
- conservation : **90 jours** par défaut (réglable) ; la purge est automatique et quotidienne.

Exemple d'interrogation :

```sql
SELECT occurred_at, source, actor, action, resource_type, resource_id
FROM audit_log ORDER BY id DESC LIMIT 10;
```

## 10. Cohérence entre les deux vues et entre les instances

- **Entre SCIM et LDAP** : la première recherche LDAP qui suit une réponse SCIM reflète la modification — création, changement, suppression, ajout ou retrait d'un membre (`member`, `memberOf`), désactivation et réactivation, renommage. Les numéros `uidNumber` et `gidNumber` restent identiques d'un redémarrage à l'autre.
- **Entre plusieurs instances** (derrière un répartiteur de charge) : une écriture faite sur une instance est visible sur les autres en quelques millisecondes (de l'ordre de 1 à 6 ms). Pendant cet instant, une lecture sur une autre instance peut encore voir l'ancienne valeur. Si une application a besoin de relire immédiatement ce qu'elle vient d'écrire, il faut la diriger vers la même instance (affinité au niveau du répartiteur).
- **Perte de base de données** : l'authentification et les lectures continuent de fonctionner (elles se servent de la mémoire) ; les écritures échouent. L'instance se déclare « non prête » aux sondes de disponibilité jusqu'au retour de la base.
- **Redémarrage** : l'annuaire se recharge entièrement depuis la base avant de servir ; aucun état n'est perdu (sauf l'audit des connexions encore en file lors d'un arrêt brutal).

## 11. Reprise de l'existant (migration)

La commande `ldap_scim_server import-ldif export.ldif` reprend un annuaire OpenLDAP, OpenDJ ou IBM SDS depuis un export LDIF (`slapcat`, `ldapsearch -LLL`).

| Dans le LDIF | Dans l'annuaire |
|---|---|
| `inetOrgPerson`, `person`, `organizationalPerson`, `posixAccount` | utilisateur (`uid` → `userName`) |
| `groupOfNames`, `groupOfUniqueNames`, `posixGroup` | groupe (`cn` → `displayName`) ; membres par `member`, `uniqueMember`, `memberUid` |
| `uidNumber`, `gidNumber`, `homeDirectory` | repris **tels quels** (les fichiers des serveurs appartiennent à ces numéros) |
| `userPassword` d'un schéma connu (`{SSHA}`, `{SHA}`, PBKDF2, bcrypt, sha-crypt, argon2) | conservé et converti en argon2id à la première connexion réussie : **les utilisateurs gardent leur mot de passe** |
| `userPassword` en clair ou sans schéma | haché en argon2id |
| `userPassword` d'un schéma non géré (`{MD5}`, `{SMD5}`, `{AES}`…) | compte créé **sans mot de passe**, avec avertissement |
| `pwdAccountLockedTime` | compte désactivé |
| `manager` | responsable (résolu après tous les comptes) |
| autres attributs | ignorés, comptés dans le rapport |

Déroulement conseillé :

1. `import-ldif --dry-run export.ldif` : traduit sans rien écrire et affiche le rapport ;
2. corriger ce qui doit l'être (erreurs de syntaxe avec numéro de ligne, avertissements) ;
3. `import-ldif export.ldif` : écrit ; le rapport liste ce qui est créé, ce qui existait déjà, les erreurs ;
4. relancer le même fichier est sans danger (les comptes déjà présents sont laissés tels quels) ; code de sortie 1 s'il reste une erreur d'entrée.

À savoir : les identifiants `id` sont nouveaux (l'`entryUUID` d'origine n'est pas repris) ; un membre qui n'est pas un compte importé ou existant (groupe imbriqué, compte hors fichier) est ignoré avec avertissement ; les comptes de démonstration `alice`, `bob`, `carol` et les groupes `engineering`, `sales` existent sur toute base fraîchement migrée et masquent un compte du même nom ; l'import est tracé dans l'audit (source `import`).

## 12. Exploitation au quotidien

| Activité | Comment |
|---|---|
| **Démarrer** | `ldap_scim_server` (sous-commande `serve`, par défaut) ; les migrations de base sont appliquées au démarrage ; refus de démarrer sans base, sans token SCIM ou sans mot de passe du compte de service |
| **Préparer la base** | `ldap_scim_server migrate` (idempotent, utile en tâche d'initialisation) |
| **Vérifier la disponibilité** | `/healthz` (le processus vit), `/readyz` (prêt à recevoir du trafic : base répond et cache à jour), commande `healthcheck` |
| **Changer de token SCIM** | ajouter le nouveau à la liste, déployer, basculer les clients, retirer l'ancien ; les tokens nommés permettent d'identifier chaque client dans l'audit |
| **Changer les paramètres de hachage** | modifier `PASSWORD_ARGON2_*` : chaque compte est re-haché à sa prochaine connexion réussie |
| **Surveiller** | `/metrics` (Prometheus) : débit et latences SCIM/LDAP, échecs de connexion et verrouillages, état du cache et de sa synchronisation, file d'audit, occupation du pool de base de données |
| **Sauvegarder** | `scripts/backup.sh` (sauvegarde quotidienne conseillée, 14 conservées) ; restauration pas à pas dans [PRA.md](PRA.md) ; la fréquence de sauvegarde fixe le RPO |
| **Arrêter** | signal d'arrêt standard : les requêtes en cours se terminent (10 s au plus), les clients LDAP se reconnectent ailleurs, sortie propre |
| **Monter en charge** | ajouter des instances derrière un répartiteur ; elles se synchronisent par la base |
| **Déployer** | image Docker (non-root, sans shell) ou service systemd durci |
| **Faire une démonstration** | `scripts/demo-seed.sh` remplit une base dédiée (5000 comptes, 5000 groupes, mot de passe commun `Demo-2026!`) ; `demo-app/start-demo.sh` lance l'annuaire et une application cliente qui s'y connecte en LDAP ([demo-app/README.md](../demo-app/README.md)) |

Paramètres fréquents : voir README « Configuration » (adresses d'écoute, DN de base, compte de service, certificat LDAPS, limites, rétention d'audit, verrouillage).

## 13. Scénario de bout en bout

L'outil RH embauche *Dave Martin* et l'ajoute au groupe *engineering* ; Dave se connecte à une application LDAP ; il quitte l'entreprise.

1. **Création.** `POST /scim/v2/Users` avec `userName: dave` et un mot de passe initial → 201, `id` attribué ; l'annuaire a aussi attribué `uidNumber`, `gidNumber`, `homeDirectory=/home/dave` ; une ligne d'audit `create` est inscrite au nom du token de l'outil RH.
2. **Appartenance.** `PATCH /scim/v2/Groups/{id-engineering}` avec `add` sur `members` → 200 ; le groupe porte maintenant Dave.
3. **Lecture LDAP.** `ldapsearch … "(uid=dave)" memberOf` renvoie `cn=engineering,ou=groups,…` ; `entryUUID` vaut l'`id` SCIM.
4. **Connexion.** L'application fait un bind `uid=dave,ou=people,dc=example,dc=org` avec son mot de passe → succès ; une ligne d'audit `bind_success` est inscrite.
5. **Essais malheureux.** Un mauvais mot de passe répété depuis une même adresse déclenche, au 5e échec, un verrouillage de 5 minutes ; chaque rejet est audité (`bind_failure`, « locked »).
6. **Départ.** `PATCH` avec `replace active false` → Dave ne peut plus se connecter ; en LDAP, son entrée porte `pwdAccountLockedTime`. Plus tard, `DELETE /scim/v2/Users/{id}` → 204 ; il disparaît de ses groupes et des recherches.

L'application de démonstration (`demo-app/`) rejoue les étapes 3 à 6 depuis un vrai client LDAP. Un compte retiré d'un groupe par SCIM perd les droits associés dès l'écran suivant ; un compte désactivé est renvoyé à la connexion.

## 14. Ce que l'annuaire ne fait pas

| Hors périmètre | Remarque |
|---|---|
| Opérations en masse SCIM (`/Bulk`), `/Me`, tri des résultats, contrôle de concurrence par ETag (`If-Match`) | l'ETag faible `meta.version` est présent mais non exploité |
| Écriture par LDAP (add, modify, delete, modrdn) | tout passe par SCIM |
| Authentification SASL, StartTLS | LDAPS natif à la place |
| Groupes imbriqués | un groupe contient des utilisateurs uniquement |
| Multi-organisations (multi-tenant) | un seul arbre `dc=…` |
| Changement de mot de passe par l'utilisateur (LDAP *password modify*, SCIM `changePassword`) | le mot de passe se pose par SCIM (`password`) |
| Opérateurs de filtre SCIM `ne`, `gt`, `ge`, `lt`, `le`, `ew`, `pr`, `not` | refusés en 400 `invalidFilter` |
| Chiffrement HTTP natif | utiliser un proxy inverse |

Particularités à garder en tête : un groupe vide n'expose pas d'attribut `member` ; `/metrics`, `/healthz`, `/readyz` ne sont pas authentifiés ; deux instances ne partagent pas leurs compteurs de verrouillage de bind ; la validation avec un fournisseur d'identité réel (Okta, Entra ID) reste un critère humain à constater (voir SPEC.md, M3).

## 15. Glossaire

| Terme | Définition |
|---|---|
| **SCIM** | *System for Cross-domain Identity Management* : API web standard pour provisionner des comptes (RFC 7643/7644) |
| **LDAP** | *Lightweight Directory Access Protocol* : protocole standard d'accès aux annuaires (RFC 4510 et suivantes) |
| **LDAPS** | LDAP chiffré par TLS dès la connexion |
| **IdP** | *Identity Provider* : fournisseur d'identité (Okta, Entra ID…) |
| **Bind** | authentification LDAP : on présente un DN et un mot de passe |
| **DN** | *Distinguished Name* : nom complet d'une entrée LDAP, p. ex. `uid=alice,ou=people,dc=example,dc=org` |
| **RDN** | partie la plus à gauche d'un DN (`uid=alice`) |
| **Compte de service** | compte technique (`cn=readonly,…`) utilisé par les applications pour rechercher |
| **`entryUUID`** | identifiant stable d'une entrée LDAP ; vaut l'`id` SCIM |
| **POSIX** | attributs d'un compte Unix (`uidNumber`, `gidNumber`, `homeDirectory`) |
| **`memberOf`** | attribut LDAP d'un utilisateur listant ses groupes |
| **Bearer token** | secret présenté dans l'en-tête `Authorization` pour utiliser l'API SCIM |
| **Token nommé** | token associé à un nom, qui devient l'acteur de l'audit |
| **Filtre SCIM** | expression de recherche de l'API (`userName eq "alice"`) |
| **`PATCH`** | modification partielle d'une ressource |
| **Audit** | journal des écritures et des connexions |
| **RPO / PRA** | perte de données maximale admise / plan de reprise d'activité |
| **Probe de liveness / readiness** | sondes « le processus vit » / « l'instance peut recevoir du trafic » |
| **Verrouillage (lockout)** | refus temporaire d'un compte après trop d'échecs de connexion |
| **Pierre tombale** | trace d'une suppression, conservée quelques jours pour que les instances rattrapent la suppression |
