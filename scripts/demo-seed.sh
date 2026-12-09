#!/usr/bin/env bash
# Remplit une base de démonstration : ~5000 utilisateurs, ~5000 groupes.
#
# Génère un LDIF fictif (scripts/demo_ldif.py, déterministe) puis le
# charge par `ldap_scim_server import-ldif` : même chemin qu'une vraie
# migration, écritures auditées (source `import`) et NOTIFY vers les
# instances qui servent déjà. La base de dev `ldap_scim` n'est pas touchée.
#
# Paramètres (environnement) :
#   DEMO_DB        base cible, créée si absente (défaut ldap_scim_demo)
#   DEMO_USERS     nombre d'utilisateurs (défaut 5000)
#   DEMO_GROUPS    nombre de groupes (défaut 5000)
#   DEMO_PASSWORD  mot de passe commun des comptes (défaut Demo-2026!)
#   DEMO_SEED      graine du générateur (défaut 2026)
#   PG_HOSTPORT    PostgreSQL du docker compose (défaut localhost:55432)
#   LDAP_BASE_DN   racine de l'annuaire (défaut dc=example,dc=org)
# Option :
#   --reset        supprime et recrée la base avant l'import
#
# Usage : ./scripts/demo-seed.sh [--reset]
# Puis  : DATABASE_URL=postgresql://ldap_scim:ldap_scim@localhost:55432/ldap_scim_demo \
#         SCIM_BEARER_TOKEN=… LDAP_READONLY_PASSWORD=… ldap_scim_server
set -euo pipefail

readonly ROOT="$(cd "$(dirname "$0")/.." && pwd)"
: "${DEMO_DB:=ldap_scim_demo}"
: "${DEMO_USERS:=5000}"
: "${DEMO_GROUPS:=5000}"
: "${DEMO_PASSWORD:=Demo-2026!}"
: "${DEMO_SEED:=2026}"
: "${PG_HOSTPORT:=localhost:55432}"
: "${LDAP_BASE_DN:=dc=example,dc=org}"
: "${POSTGRES_PASSWORD:=ldap_scim}"

reset=0
case "${1:-}" in
    --reset) reset=1 ;;
    "") ;;
    *) echo "usage : $0 [--reset]" >&2; exit 2 ;;
esac

if ! [[ "$DEMO_DB" =~ ^[a-z_][a-z0-9_]*$ ]]; then
    echo "DEMO_DB invalide : $DEMO_DB" >&2; exit 2
fi
if [[ "$DEMO_DB" == "ldap_scim" ]]; then
    echo "refus : DEMO_DB=ldap_scim est la base de dev" >&2; exit 2
fi

psql_admin() {
    docker compose -f "$ROOT/docker-compose.yml" exec -T postgres \
        psql -v ON_ERROR_STOP=1 -U ldap_scim -d postgres -Atq "$@"
}

echo "==> Base $DEMO_DB"
if (( reset )); then
    psql_admin -c "DROP DATABASE IF EXISTS $DEMO_DB WITH (FORCE)"
fi
if [[ -z "$(psql_admin -c "SELECT 1 FROM pg_database WHERE datname = '$DEMO_DB'")" ]]; then
    psql_admin -c "CREATE DATABASE $DEMO_DB"
fi

bin="$ROOT/target/release/ldap_scim_server"
echo "==> Binaire (cargo build --release)"
cargo build -q --release -p ldap_scim_server --manifest-path "$ROOT/Cargo.toml"

export DATABASE_URL="postgresql://ldap_scim:${POSTGRES_PASSWORD}@${PG_HOSTPORT}/${DEMO_DB}"
export LDAP_BASE_DN

echo "==> Migrations"
"$bin" migrate

ldif="$(mktemp --suffix=.ldif)"
trap 'rm -f "$ldif"' EXIT
echo "==> Génération du LDIF"
python3 "$ROOT/scripts/demo_ldif.py" --users "$DEMO_USERS" --groups "$DEMO_GROUPS" \
    --seed "$DEMO_SEED" --password "$DEMO_PASSWORD" --base-dn "$LDAP_BASE_DN" -o "$ldif"

echo "==> Import"
start=$SECONDS
"$bin" import-ldif "$ldif" | grep -v '^AVERTISSEMENT' || true
echo "Import terminé en $((SECONDS - start)) s."

ceo="$(grep -m1 '^uid: ' "$ldif" | cut -d' ' -f2)"
echo
echo "Base prête : $DATABASE_URL"
echo "Comptes : mot de passe commun « $DEMO_PASSWORD » (ex. uid=$ceo, le PDG)."
echo "Groupes : tous-les-salaries, dept-*, site-*, equipe-*, app-*, projet-*, liste-*, gt-*."
