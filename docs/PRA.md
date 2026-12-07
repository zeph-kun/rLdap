# PRA : sauvegarde et restauration de l'annuaire

L'annuaire `ldap_scim` tient tout dans **une seule base PostgreSQL** :
une sauvegarde `pg_dump` de cette base suffit à reconstruire le service
complet (données, index RAM reconstruits au démarrage, séquences POSIX,
journal d'audit). RPO = fréquence de `scripts/backup.sh`, RTO = le temps
de restauration ci-dessous (minutes).

## 1. Sauvegarder

```bash
# Chaque soir, cron (utilisateur dédié, secrets via environnement) :
BACKUP_DIR=/var/backups/ldap_scim \
BACKUP_RETENTION=14 \
PGHOST=db.internal PGUSER=ldap_scim PGPASSWORD="$LDAP_SCIM_DB_PASSWORD" \
  /opt/ldap_scim/scripts/backup.sh
# ou, avec un DSN complet :
DATABASE_URL=postgresql://ldap_scim:*****@db.internal:5432/ldap_scim \
BACKUP_DIR=/var/backups/ldap_scim ./scripts/backup.sh
```

Le script (`set -euo pipefail`, idempotent) produit :

- `ldap_scim_<UTC>.dump` — format **custom** `pg_dump`, compression
  **zstd:3** native, `--no-owner --no-privileges` (la restauration ne
  dépend pas du rôle propriétaire d'origine) ;
- `ldap_scim_<UTC>.dump.sha256` — somme de contrôle ;
- et applique la **rétention** : seuls les `BACKUP_RETENTION` dumps les
  plus récents sont conservés (leur `.sha256` suit).

Cron conseillé : `17 2 * * * …backup.sh >> /var/log/ldap_scim_backup.log 2>&1`.

Vérifier une sauvegarde sans la restaurer (liste + schéma) :

```bash
pg_restore --list ldap_scim_<UTC>.dump | head   # entête + objets
(cd /var/backups/ldap_scim && sha256sum -c ldap_scim_<UTC>.dump.sha256)
```

## 2. Restaurer — procédure PAS À PAS

Prérequis : PostgreSQL 16+ (la compression zstd du dump `-Z zstd` est
apparue en 16), rôle de restauration autorisé à `CREATE DATABASE`, dump
et `.sha256` à portée.

1. **Arrêter les écrivains.** Personne ne doit écrire pendant/après le
   choix du point de restauration :
   ```bash
   systemctl stop ldap-scim          # ou : docker stop ldap_scim
   ```

2. **Vérifier le dump** (interruption ici si la somme ne correspond pas) :
   ```bash
   cd /var/backups/ldap_scim
   sha256sum -c ldap_scim_<UTC>.dump.sha256
   ```

3. **Renommer la base cassée** (ne pas la supprimer tout de suite :
   c'est votre plan B pendant l'incident) :
   ```bash
   psql -h db.internal -U ldap_scim -d postgres \
     -c "ALTER DATABASE ldap_scim RENAME TO ldap_scim_broken_$(date +%s)"
   ```

4. **Créer la base vide** et **restaurer** :
   ```bash
   psql -h db.internal -U ldap_scim -d postgres -c "CREATE DATABASE ldap_scim"
   pg_restore -h db.internal -U ldap_scim \
     --no-owner --no-privileges --dbname=ldap_scim \
     ldap_scim_<UTC>.dump
   ```
   `pg_restore` ne dit rien en cas de succès ; les erreurs se lisent
   sur stderr. La base contient données, index, contraintes,
   **séquences** et journal d'audit.

5. **Vérifier l'intégrité de la base restaurée** (avant de remettre le
   service) :
   ```sql
   -- volumes cohérents avec ce qu'on attend du point de restauration :
   SELECT 'users' AS t, count(*) FROM users
     UNION ALL SELECT 'groups', count(*) FROM groups
     UNION ALL SELECT 'memberships', count(*) FROM memberships
     UNION ALL SELECT 'audit_log', count(*) FROM audit_log;
   -- les séquences sont au-delà des lignes (invariant uidNumber stable) :
   SELECT last_value FROM uid_number_seq;   -- doit être > max(uid_number)
   SELECT last_value FROM gid_number_seq;
   ```

6. **Redémarrer le service** (il recharge l'index RAM au démarrage) :
   ```bash
   systemctl start ldap-scim               # ou : docker start ldap_scim
   curl -s http://localhost:8888/healthz   # {"status":"ok",...}
   ldapwhoami -H ldap://localhost:1389 -x \
     -D "cn=readonly,dc=example,dc=org" -w "$LDAP_READONLY_PASSWORD"
   ```

7. **Purger la base cassée** seulement après stabilisation :
   ```bash
   psql -h db.internal -U ldap_scim -d postgres \
     -c "DROP DATABASE ldap_scim_broken_<ts>"
   ```

### Variante : perte totale de l'instance PostgreSQL

Restaurer sur une instance neuve : installer PostgreSQL, créer le rôle
`ldap_scim` (mot de passe par l'environnement), puis étapes 4-6
(`CREATE DATABASE` puis `pg_restore`).

## 3. Test réel de cette procédure (à rejouer après chaque évolution)

Exécuté le 2026-12-07 par l'agent A4, sur la base jetable
`ldap_scim_pra` de l'instance Docker `ldap_scim-postgres-1`
(PostgreSQL 17.11) — la base de production/dev `ldap_scim` n'a été que
**lue** (pg_dump), jamais écrite :

```bash
# 1. Sauvegarde (pg_dump -Fc --compress=zstd:3 --no-owner --no-privileges)
$ BACKUP_DIR=/tmp/a4-backups BACKUP_RETENTION=3 ./scripts/backup.sh
backup.sh: sauvegarde /tmp/a4-backups/ldap_scim_20261207T200953Z.dump (500K), rétention 3 dumps

# rétention vérifiée : 5 exécutions successives => 3 dumps restants
$ (cd /tmp/a4-backups && sha256sum -c *.sha256)
ldap_scim_20261207T200950Z.dump: Réussi (×3)

# 2. Base jetable recréée, puis restauration (étape 4 du PAS À PAS)
$ psql -U ldap_scim -d postgres -c "DROP DATABASE IF EXISTS ldap_scim_pra" \
                            -c "CREATE DATABASE ldap_scim_pra"
$ pg_restore --no-owner --no-privileges --dbname=ldap_scim_pra \
    ldap_scim_20261207T200953Z.dump
# (aucune sortie : succès)

# 3. Vérification (étape 5) : identique à la source, séquences incluses
ldap_scim_pra : users 3, groups 2, memberships 3, audit_log 56 119
ldap_scim     : users 3, groups 2, memberships 3, audit_log 56 119   (source)
uid_number_seq.last_value = 30004 (source : 30004), nextval = 30005,
gid_number_seq.last_value = 10002 : les uidNumber/gidNumber restent stables
après restauration (invariant SPEC).
```

**Résultat : procédure validée de bout en bout** (sauvegarde → somme de
contrôle → restauration → données et séquences identiques à la source).

## 4. À consigner dans le plan d'exploitation

- Fréquence de sauvegarde = RPO accepté (défaut : quotidien, rétention
  14 jours). L'audit (`audit_log`) est la donnée la plus volumineuse :
  sa rétention applicative est pilotée par `AUDIT_RETENTION_DAYS`.
- Tester une restauration **après chaque changement de schéma**
  (migration) : un dump doit toujours se restaurer sur un PostgreSQL
  de version >= celle du dump.
- Les dumps contiennent les **hashs de mots de passe** (argon2id) :
  les répertoires de sauvegarde ont le même niveau de sensibilité que
  la base (chiffrer au repos, restreindre les accès).
