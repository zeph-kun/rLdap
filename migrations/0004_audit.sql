-- M6 : journal d'audit persistant des écritures et des tentatives de bind.
-- « Qui, quoi, quand, depuis quelle source » (SPEC.md M6). Le Core est le
-- seul à écrire ici, DANS LA MÊME TRANSACTION que l'écriture qu'il audite.
--
-- AUCUNE donnée secrète : ni mot de passe, ni hash (invariant sécurité
-- SPEC.md). `actor` est le DN/userName tenté ou 'scim-client' ; `detail`
-- ne porte que des attributs publics (ex. userName).

CREATE TABLE audit_log (
    id            bigserial PRIMARY KEY,
    occurred_at   timestamptz NOT NULL DEFAULT now(),
    source        text NOT NULL,             -- 'scim' | 'ldap'
    actor         text NOT NULL,            -- ex. bind DN tenté ou 'scim-client'
    action        text NOT NULL,            -- 'create'|'replace'|'patch'|'delete'|'bind_success'|'bind_failure'
    resource_type text,                     -- 'user' | 'group'
    resource_id   uuid,
    detail        jsonb
);

CREATE INDEX audit_log_occurred_at_idx ON audit_log (occurred_at);
CREATE INDEX audit_log_resource_idx ON audit_log (resource_type, resource_id);
