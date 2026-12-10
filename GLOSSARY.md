# Vue LDAP

Vocabulaire de la vue LDAP v3 de l'annuaire : comment elle obtient les entrées qu'elle sert. Le reste du vocabulaire du domaine est dans `docs/DOC-TECHNIQUE.md` et `docs/DOC-FONCTIONNELLE.md`.

## Langage

**Index d'entrées**:
Les `LdapEntry` précalculées de tous les utilisateurs et groupes, tenues à jour par le cache du Core (`CacheObserver`) et interrogées par le planificateur de filtres. C'est l'adapter de production d'une source d'entrées (`EntryIndex`).
_Avoid_: cache LDAP, index SQL

**Source d'entrées** (`EntrySource`):
Le seam par lequel la vue LDAP lit ses entrées : la recherche d'une branche à partir d'un curseur, et la lecture d'une entrée par son nom. Ses adapters sont l'index d'entrées (production) et `ScriptedSource` (tests sans base).
_Avoid_: backend de recherche, store

**Annuaire indexable**:
Un adapter de `Directory` dont `observe` rend un observateur, donc capable d'héberger l'index d'entrées (en pratique `CachedDirectory`). La vue LDAP refuse de démarrer sur tout autre annuaire.
_Avoid_: annuaire avec cache
