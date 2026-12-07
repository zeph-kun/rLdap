#!/usr/bin/env bash
# A4 (exploitation prod) : sauvegarde PostgreSQL de l'annuaire.
#
# pg_dump en format « custom » (compressé nativement par PostgreSQL,
# restaurable par pg_restore, sectionnable) + rétention des N fichiers
# les plus récents. Idempotent : ré-exécutable à tout moment, sans
# effet de bord (le fichier porte l'heure UTC, il n'écrase rien).
#
# Connexion/secrets via l'environnement, jamais en argument :
#   DATABASE_URL    DSN complet (prioritaire)
#                   ex. postgresql://ldap_scim:*****@db:5432/ldap_scim
#   ou PGHOST / PGPORT / PGUSER / PGPASSWORD (pg_dump les lit lui-même)
# Paramètres :
#   BACKUP_DIR        répertoire de sortie (défaut ./backups)
#   BACKUP_RETENTION  nombre de dumps conservés (défaut 14)
#   BACKUP_DB         base à sauvegarder si pas de DATABASE_URL
#                     (défaut ldap_scim)
#
# Usage : BACKUP_DIR=/var/backups/ldap_scim ./scripts/backup.sh
# Cron conseillé (daily) : voir docs/PRA.md.
set -euo pipefail

readonly PROG="$(basename "$0")"

: "${BACKUP_DIR:=./backups}"
: "${BACKUP_RETENTION:=14}"
: "${BACKUP_DB:=ldap_scim}"

# Rétention saine ? Un opérateur qui tape « 0 » viderait l'historique.
if ! [[ "$BACKUP_RETENTION" =~ ^[1-9][0-9]*$ ]]; then
    echo "$PROG: BACKUP_RETENTION doit être un entier >= 1 (reu: $BACKUP_RETENTION)" >&2
    exit 2
fi

# Un dump à moitié écrit ne doit jamais passer pour une sauvegarde :
# on écrit dans un .part, vérifié puis renommé (atomique pour le lecteur).
mkdir -p "$BACKUP_DIR"
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
dest="$BACKUP_DIR/ldap_scim_${stamp}.dump"
part="${dest}.part"

# En cas d'échec : pas de .part résiduel (trap ERR + exit).
cleanup() { rm -f -- "$part" "$part.sha256"; }
trap cleanup ERR

# -Fc : format custom. Compression explicite zstd (niveau 3) : rapide,
# fort, natif PostgreSQL 15+ ; --no-owner/--no-privileges : la
# restauration ne dépend pas du rôle propriétaire d'origine.
# Sortie sur stdout redirigée (pas de --file) : compatible
# `docker exec -i`, restauration en pipe, et le .part reste local.
dump_args=(--format=custom --compress=zstd:3 --no-owner --no-privileges)
if [ -n "${DATABASE_URL:-}" ]; then
    pg_dump "${dump_args[@]}" "$DATABASE_URL" > "$part"
else
    pg_dump "${dump_args[@]}" "$BACKUP_DB" > "$part"
fi

# Somme de contrôle : un bit mort se voit à la restauration, pas avant.
# Elle référence le nom FINAL du dump (vérifiable par `sha256sum -c`
# depuis le répertoire de sauvegarde).
sum="$(sha256sum -- "$part" | cut -d' ' -f1)"
printf '%s  %s\n' "$sum" "$(basename "$dest")" > "$part.sha256"
mv -- "$part" "$dest"
mv -- "$part.sha256" "$dest.sha256"
trap - ERR

# Rétention : garder les BACKUP_RETENTION dumps les plus récents
# (tri par date de modification), leur .sha256 suit.
find "$BACKUP_DIR" -maxdepth 1 -name 'ldap_scim_*.dump' -printf '%T@ %f\n' \
    | sort -rn \
    | awk -v keep="$BACKUP_RETENTION" 'NR > keep { $1=""; sub(/^ /,""); print }' \
    | while IFS= read -r old; do
        rm -f -- "$BACKUP_DIR/$old" "$BACKUP_DIR/$old.sha256"
        echo "$PROG: rétention : $old supprimé"
    done

# Bilan sur stdout (parseable par le supervision) : chemin + taille.
size="$(du -h -- "$dest" | cut -f1)"
echo "$PROG: sauvegarde $dest ($size), rétention $BACKUP_RETENTION dumps"
