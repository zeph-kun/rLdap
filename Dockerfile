# syntax=docker/dockerfile:1
# ldap_scim — image de production.
#
# Construction : docker build -t ldap_scim:latest .
#   (machine partagée : --build-arg BUILD_JOBS=4 borne la compilation)
# Le contexte doit être la racine du dépôt (Cargo.toml workspace) ;
# .dockerignore exclut target/ et les worktrees pour garder un contexte
# léger.
#
# Utilisation :
#   docker run ... ldap_scim:latest              # serve (défaut)
#   docker run ... ldap_scim:latest migrate      # job d'initialisation
#   docker run ... ldap_scim:latest healthcheck  # sonde (code 0/1)

# ----------------------------------------------------------------- builder
# 1.99 : la chaîne de rust-toolchain.toml et de la CI (rust-version du
# workspace : le Cargo.lock verrouillé ne compile pas en dessous). Même
# Debian que l'image d'exécution (trixie) : même glibc.
FROM rust:1.99-slim-trixie AS builder
WORKDIR /app
# Parallélisme de compilation optionnel (vide : tous les cœurs).
ARG BUILD_JOBS
# Dépendances d'abord : le cache BuildKit les conserve entre les builds,
# seules les sources recompilent (cargo build --locked, reproductible).
COPY Cargo.toml Cargo.lock ./
COPY crates crates
COPY migrations migrations
# --mount=cache : le registre et target/ survivent aux builds successifs.
RUN --mount=type=cache,target=/app/target \
    --mount=type=cache,target=/usr/local/cargo/registry \
    cargo build --release --locked -p ldap_scim_server ${BUILD_JOBS:+--jobs "$BUILD_JOBS"} \
 && cp target/release/ldap_scim_server /ldap_scim_server

# ----------------------------------------------------------------- runtime
# Distroless « cc » (Debian 13) : glibc, libgcc et les certificats racine,
# rien d'autre — ni shell, ni gestionnaire de paquets, ni curl. Le binaire
# n'a besoin de rien de plus (ldd : libc, libm, libgcc_s), ses migrations
# sont embarquées et la sonde de santé est sa propre sous-commande.
# Tag « nonroot » : rien ne tourne en root (uid/gid 65532).
FROM gcr.io/distroless/cc-debian13:nonroot AS runtime
COPY --from=builder /ldap_scim_server /app/bin/ldap_scim_server
USER nonroot:nonroot
# Les secrets viennent de l'environnement au démarrage (-e / env_file) :
# DATABASE_URL, SCIM_BEARER_TOKEN, LDAP_READONLY_PASSWORD...
EXPOSE 8888 1389 1636
ENV RUST_LOG=info
# Probe : /healthz est SANS authentification (contrat A4), réponse
# garantie sans base — ne jamais dépendre du Bearer ici. La sonde lit
# SCIM_BIND (0.0.0.0 devient 127.0.0.1) et sort 0 sur un 200, 1 sinon.
# start-period : migrations + chargement de l'index RAM au démarrage.
HEALTHCHECK --interval=15s --timeout=3s --start-period=60s --retries=3 \
  CMD ["/app/bin/ldap_scim_server", "healthcheck"]
ENTRYPOINT ["/app/bin/ldap_scim_server"]
CMD ["serve"]
