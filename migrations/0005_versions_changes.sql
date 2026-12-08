-- Version par ligne et filigrane de changements (décision R2 : resync
-- incrémental au lieu du reload complet).
--
-- `version` : compteur d'écritures de la ligne. Chaque écriture du Core
-- fait `version = version + 1` sous le verrou de ligne : la valeur est
-- strictement monotone dans l'ordre des commits, contrairement à
-- `updated_at = now()` qui vaut l'heure de DÉBUT de transaction (une
-- transaction commencée tôt et commitée tard écrirait un horodatage plus
-- ancien que celui de sa concurrente). Exposée en SCIM sous
-- `meta.version` (ETag faible, RFC 7644 §3.14).
--
-- `change_xid` : identifiant (64 bits, jamais recyclé) de la dernière
-- transaction qui a écrit la ligne. Le resync incrémental relit les
-- lignes dont `change_xid` est supérieur ou égal au filigrane, qui est le
-- `xmin` du snapshot de la lecture précédente (voir `pg/sync.rs`).

ALTER TABLE users
    ADD COLUMN version    bigint NOT NULL DEFAULT 1,
    ADD COLUMN change_xid xid8   NOT NULL DEFAULT pg_current_xact_id();

ALTER TABLE groups
    ADD COLUMN version    bigint NOT NULL DEFAULT 1,
    ADD COLUMN change_xid xid8   NOT NULL DEFAULT pg_current_xact_id();

CREATE INDEX users_change_xid_idx ON users (change_xid);
CREATE INDEX groups_change_xid_idx ON groups (change_xid);

-- Supprimer un utilisateur remet à NULL le `manager_id` des personnes
-- qu'il encadre (et incrémente leur version) : sans index, chaque
-- suppression parcourrait toute la table.
CREATE INDEX users_manager_id_idx ON users (manager_id);

-- `externalId eq "…"` : requête de rapprochement des IdP.
CREATE INDEX users_external_id_idx ON users (external_id);
CREATE INDEX groups_external_id_idx ON groups (external_id);

-- Pierres tombales : une suppression n'a plus de ligne à relire, elle
-- laisse donc une trace datée par le xid de la transaction qui supprime.
-- Purgées après un délai (7 jours par défaut, `purge_tombstones_older_than`).
CREATE TABLE directory_tombstones (
    kind       text        NOT NULL CHECK (kind IN ('user', 'group')),
    id         uuid        NOT NULL,
    change_xid xid8        NOT NULL DEFAULT pg_current_xact_id(),
    deleted_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (kind, id)
);

CREATE INDEX directory_tombstones_change_xid_idx ON directory_tombstones (change_xid);

-- Horizon de purge : le plus grand `change_xid` parmi les pierres tombales
-- purgées. Un filigrane inférieur ou égal ne peut plus garantir qu'aucune
-- suppression n'a été perdue : le consommateur doit refaire un snapshot.
-- Une seule ligne (au plus).
CREATE TABLE directory_purge_horizon (
    singleton  boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    purged_xid xid8    NOT NULL
);
