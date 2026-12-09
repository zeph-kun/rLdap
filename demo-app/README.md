# Application de démonstration : consommer la vue LDAP

Une petite application métier qui s'appuie sur l'annuaire `ldap_scim`
exactement comme le ferait une application tierce : elle ne connaît que
LDAP (bind, recherches, groupes), jamais PostgreSQL de l'annuaire.

```
navigateur ──► frontend Next.js (:3000) ──► backend NestJS (:3001) ──► ldap_scim, vue LDAP (:1389)
               cookie httpOnly               JWT Bearer                └► PostgreSQL de l'appli (Prisma)
```

- **frontend/** : Next.js 16 (App Router, server components, server
  actions). Le navigateur ne parle qu'à Next ; le jeton reste dans un
  cookie httpOnly et n'est envoyé au backend que côté serveur.
- **backend/** : NestJS 12, `ldapts`, Prisma 7 (PostgreSQL),
  `@nestjs/authentication`. Écoute sur 127.0.0.1 uniquement.
- **Base de l'application** (`ldap_demo_app`) : ne contient que ce que
  l'application produit elle-même, à savoir l'utilisateur vu au moins une
  fois, identifié par son `entryUUID`, et l'audit des tentatives de
  connexion. Rien de ce que l'annuaire sait déjà n'y est copié.

## Ce que la démo montre

| Écran | Opérations LDAP |
|---|---|
| Connexion | recherche du DN par `(uid=…)` sous le compte de service, puis **bind** avec le mot de passe saisi, puis contrôle du **groupe d'accès** (`memberOf`) |
| Chaque requête | relecture de l'utilisateur par `(entryUUID=…)` : un compte désactivé ou sorti d'un groupe perd l'accès **à l'appel suivant**, sans attendre l'expiration du jeton |
| Mon profil / fiche | attributs `inetOrgPerson` et `posixAccount`, ligne hiérarchique en remontant `manager`, collaborateurs directs par `(manager=<dn>)`, groupes par `memberOf` |
| Annuaire, Groupes | recherches par sous-chaîne (`sizeLimit` 50), filtres échappés (`escapeFilter`, pas d'injection LDAP) |
| Détail d'un groupe | `member` comparé à une recherche `(memberOf=<dn>)` **paginée** (RFC 2696) : 4868 membres pour `tous-les-salaries` |
| Administration (groupe `dept-dsi`) | RootDSE, comptages paginés, audit des connexions lu dans la base de l'application (Prisma) |

Chaque écran affiche la durée des opérations LDAP qui l'ont produit.

## Lancer

```bash
cd ..                          # racine du dépôt ldap_scim
docker compose up -d           # PostgreSQL sur 127.0.0.1:55432
./scripts/demo-seed.sh         # une fois : 5000 comptes, 5000 groupes
cp demo-app/backend/.env.example demo-app/backend/.env
#   puis dans .env : LDAP_BIND_PASSWORD=demo-readonly, JWT_SECRET=<32 octets aléatoires>
./demo-app/start-demo.sh       # annuaire + backend + frontend, Ctrl-C pour arrêter
```

Ouvrir http://localhost:3000. Mot de passe commun : `Demo-2026!`.

| Compte | Intérêt |
|---|---|
| `charles.roger` | PDG : sommet de l'organigramme, 62 collaborateurs directs |
| `adam.millet` | membre de `dept-dsi` : voit la page Administration |
| `adam.chevallier` | compte désactivé (`pwdAccountLockedTime`) : connexion refusée |

Sans le script, lancez les trois composants séparément : annuaire
(variables dans `start-demo.sh`), puis `npm run db:migrate && npm run
build && npm run start:prod` dans `backend/`, puis `npm run build && npm
start` dans `frontend/`.

## Scénario en direct : une écriture SCIM, vue aussitôt par l'application

Connecté en `adam.millet`, dans un terminal :

```bash
TOKEN=demo-token; BASE=http://127.0.0.1:8888/scim/v2
H=(-H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/scim+json')
USER_ID=$(curl -s "${H[@]}" "$BASE/Users?filter=userName%20eq%20%22adam.millet%22" | jq -r '.Resources[0].id')
GROUP_ID=$(curl -s "${H[@]}" "$BASE/Groups?filter=displayName%20eq%20%22dept-dsi%22" | jq -r '.Resources[0].id')
patch() { curl -s -o /dev/null -w '%{http_code}\n' -X PATCH "${H[@]}" -d "$2" "$BASE/$1"; }
OP='"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"]'

# 1. Retirer adam.millet de dept-dsi : au rechargement, le menu Administration disparaît.
patch "Groups/$GROUP_ID" "{$OP,\"Operations\":[{\"op\":\"remove\",\"path\":\"members[value eq \\\"$USER_ID\\\"]\"}]}"
# 2. Le remettre : le menu revient.
patch "Groups/$GROUP_ID" "{$OP,\"Operations\":[{\"op\":\"add\",\"path\":\"members\",\"value\":[{\"value\":\"$USER_ID\"}]}]}"
# 3. Désactiver le compte : au clic suivant, retour à la connexion (« session terminée »).
patch "Users/$USER_ID" "{$OP,\"Operations\":[{\"op\":\"replace\",\"path\":\"active\",\"value\":false}]}"
# 4. Le réactiver.
patch "Users/$USER_ID" "{$OP,\"Operations\":[{\"op\":\"replace\",\"path\":\"active\",\"value\":true}]}"
```

La page Administration (en `adam.millet`) trace ensuite chaque tentative
avec son motif réel : mot de passe faux, uid inconnu, compte désactivé,
hors groupe d'accès. L'écran de connexion, lui, ne donne qu'un message
générique.

## Points d'attention

- **Mot de passe vide** : refusé par le backend avant tout bind. Un bind
  avec un DN et un mot de passe vide est un bind « non authentifié »
  (RFC 4513 §5.1.2), qu'un annuaire permissif accepterait.
- **Verrouillage** : l'annuaire verrouille un compte après 5 échecs par
  (compte, IP). Tous les binds partent du backend, donc 5 échecs depuis
  l'application verrouillent le compte pour 5 minutes.
- **Limite de 100 entrées** par recherche côté annuaire : les listes
  complètes passent par la pagination (`paged: { pageSize: 500 }`).
- **Prisma** : la CLI est fixée en 7.10.1, comme le client. Le tag npm
  `latest` de `prisma` pointe sur une 8.0.0-rc. `prisma migrate dev` ne
  génère plus le client : c'est `npm install` qui le fait (`postinstall`).
- **Next** : `cacheComponents` est désactivé, pour que chaque rendu relise
  l'annuaire.
