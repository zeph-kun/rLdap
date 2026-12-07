# ldap_scim — image de production (A4).
# Construction : docker build -t ldap_scim:latest .
# Le contexte doit être la racine du dépôt (Cargo.toml workspace) ;
# .dockerignore exclut target/ pour garder un contexte léger.

# ----------------------------------------------------------------- builder
# 1.99 (et non le plancher rust-version=1.85 du workspace) : le graphe
# verrouillé contient cc 1.13 -> ar_archive_writer 0.5, qui exige un rustc
# plus récent (let-chains). Le plancher du workspace reste 1.85 ; l'image
# de build doit suivre le toolchain qui compile Cargo.lock.
FROM rust:1.99-slim-bookworm AS builder
WORKDIR /app
# Dépendances d'abord : le cache BuildKit les conserve entre les builds,
# seules les sources recompilent (cargo build --locked, reproductible).
COPY Cargo.toml Cargo.lock ./
COPY crates crates
COPY migrations migrations
# --mount=cache : le registre et target/ survivent aux builds successifs.
RUN --mount=type=cache,target=/app/target \
    --mount=type=cache,target=/usr/local/cargo/registry \
    cargo build --release --locked -p ldap_scim_server \
 && cp target/release/ldap_scim_server /ldap_scim_server

# ----------------------------------------------------------------- runtime
FROM debian:bookworm-slim AS runtime
# curl pour le HEALTHCHECK uniquement ; inutilisé par le binaire.
RUN apt-get update \
 && apt-get install -y --no-install-recommends curl ca-certificates \
 && rm -rf /var/lib/apt/lists/*
# Compte dédié : rien ne tourne en root.
RUN useradd --system --uid 10001 --no-create-home ldap-scim
WORKDIR /app
COPY --from=builder /ldap_scim_server /app/bin/ldap_scim_server
# Les migrations sont EMBARQUÉES dans le binaire (sqlx::migrate!) : pas
# besoin du répertoire migrations/ dans l'image.
USER ldap-scim
# Les secrets viennent de l'environnement au démarrage (-e / env_file) :
# DATABASE_URL, SCIM_BEARER_TOKEN, LDAP_READONLY_PASSWORD...
EXPOSE 8888 1389 1636
ENV RUST_LOG=info
# Probe : /healthz est SANS authentification (contrat A4), réponse
# garantie sans base — ne jamais dépendre du Bearer ici.
HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
  CMD curl -fsS http://127.0.0.1:8888/healthz || exit 1
ENTRYPOINT ["/app/bin/ldap_scim_server"]
