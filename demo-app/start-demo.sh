#!/usr/bin/env bash
# Lance la démo complète : annuaire ldap_scim (base ldap_scim_demo), backend
# NestJS, frontend Next. Ctrl-C arrête les trois.
#
# Prérequis : `docker compose up -d` à la racine, puis une fois
# `../scripts/demo-seed.sh` (5000 comptes, 5000 groupes).
#
#   annuaire  SCIM http://127.0.0.1:8888/scim/v2  (token : demo-token)
#             LDAP ldap://127.0.0.1:1389          (cn=readonly / demo-readonly)
#   backend   http://127.0.0.1:3001
#   frontend  http://localhost:3000
set -euo pipefail

readonly HERE="$(cd "$(dirname "$0")" && pwd)"
readonly ROOT="$(cd "$HERE/.." && pwd)"
: "${POSTGRES_PASSWORD:=ldap_scim}"

pids=()
cleanup() {
    trap - EXIT INT TERM
    for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
    wait 2>/dev/null || true
}
trap cleanup EXIT INT TERM

wait_http() { # url, nom
    for _ in $(seq 60); do curl -sf -o /dev/null "$1" && return 0; sleep 0.5; done
    echo "$2 ne répond pas sur $1" >&2; exit 1
}

echo "==> Builds"
cargo build -q --release -p ldap_scim_server --manifest-path "$ROOT/Cargo.toml"
[[ -d "$HERE/backend/node_modules" ]] || (cd "$HERE/backend" && npm install)
[[ -d "$HERE/frontend/node_modules" ]] || (cd "$HERE/frontend" && npm install)
[[ -f "$HERE/backend/.env" ]] || { echo "backend/.env absent : copiez .env.example" >&2; exit 1; }
[[ -f "$HERE/frontend/.env.local" ]] || cp "$HERE/frontend/.env.example" "$HERE/frontend/.env.local"
(cd "$HERE/backend" && npm run -s db:migrate >/dev/null && npm run -s build)
(cd "$HERE/frontend" && npm run -s build >/dev/null)

echo "==> Annuaire (ldap_scim sur la base ldap_scim_demo)"
DATABASE_URL="postgresql://ldap_scim:${POSTGRES_PASSWORD}@localhost:55432/ldap_scim_demo" \
SCIM_BEARER_TOKEN=demo-token LDAP_READONLY_PASSWORD=demo-readonly \
SCIM_BIND=127.0.0.1:8888 LDAP_BIND=127.0.0.1:1389 LDAP_TLS_BIND=127.0.0.1:1636 \
RUST_LOG=warn "$ROOT/target/release/ldap_scim_server" &
pids+=($!)
wait_http http://127.0.0.1:8888/readyz annuaire

echo "==> Backend"
(cd "$HERE/backend" && exec node dist/main.js) &
pids+=($!)
wait_http http://127.0.0.1:3001/health backend

echo "==> Frontend"
(cd "$HERE/frontend" && exec npx next start -H 127.0.0.1 -p 3000) &
pids+=($!)
wait_http http://127.0.0.1:3000/login frontend

cat <<'EOF'

Démo prête : http://localhost:3000   (mot de passe commun : Demo-2026!)
  charles.roger    PDG
  adam.millet      DSI : voit la page Administration
  adam.chevallier  compte désactivé : connexion refusée
Ctrl-C pour tout arrêter.
EOF
wait
