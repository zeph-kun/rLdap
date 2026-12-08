-- A2 : partitionnement mensuel d'audit_log (docs/REVUE-PRODUCTION.md,
-- chantier « Audit »). À 1 000 binds/s, la table reçoit 86 millions de
-- lignes par jour : la rétention supprime désormais une partition d'un
-- bloc (DROP TABLE) au lieu de DELETE ligne à ligne.
--
-- - Partitions par mois CALENDAIRE UTC sur `occurred_at`, nommées
--   `audit_log_pAAAAMM` ; clé primaire `(id, occurred_at)` (la clé de
--   partitionnement doit en faire partie).
-- - Partition par défaut `audit_log_default` : rien n'est jamais refusé,
--   même une ligne hors des mois créés (horloge déréglée, import).
-- - `audit_log_ensure_partitions(de, à)` crée les mois manquants ; le
--   binaire l'appelle au démarrage puis chaque jour pour le mois courant
--   et les deux suivants.
-- - Les données existantes sont conservées, `id` compris (même séquence).
--
-- Colonnes, sémantique et invariant inchangés (0004) : AUCUNE donnée
-- secrète dans l'audit.

ALTER TABLE audit_log RENAME TO audit_log_0004;
ALTER INDEX audit_log_pkey RENAME TO audit_log_0004_pkey;
ALTER INDEX audit_log_occurred_at_idx RENAME TO audit_log_0004_occurred_at_idx;
ALTER INDEX audit_log_resource_idx RENAME TO audit_log_0004_resource_idx;
-- La séquence survit à l'ancienne table : les id restent croissants.
ALTER SEQUENCE audit_log_id_seq OWNED BY NONE;

CREATE TABLE audit_log (
    id            bigint NOT NULL DEFAULT nextval('audit_log_id_seq'),
    occurred_at   timestamptz NOT NULL DEFAULT now(),
    source        text NOT NULL,             -- 'scim' | 'ldap'
    actor         text NOT NULL,             -- ex. bind DN tenté ou 'scim-client'
    action        text NOT NULL,             -- 'create'|'replace'|'patch'|'delete'|'bind_success'|'bind_failure'
    resource_type text,                      -- 'user' | 'group'
    resource_id   uuid,
    detail        jsonb,
    PRIMARY KEY (id, occurred_at)
) PARTITION BY RANGE (occurred_at);

ALTER SEQUENCE audit_log_id_seq OWNED BY audit_log.id;

CREATE INDEX audit_log_occurred_at_idx ON audit_log (occurred_at);
CREATE INDEX audit_log_resource_idx ON audit_log (resource_type, resource_id);

CREATE TABLE audit_log_default PARTITION OF audit_log DEFAULT;

-- Partitions d'audit_log : nom, bornes [lower_bound, upper_bound) et
-- partition par défaut (bornes NULL). Lue par la purge de rétention.
CREATE FUNCTION audit_log_partitions()
RETURNS TABLE (name text, lower_bound timestamptz, upper_bound timestamptz, is_default boolean)
LANGUAGE sql STABLE AS $$
    SELECT c.relname::text,
           (regexp_match(b.expr, 'FROM \(''([^'']+)''\)'))[1]::timestamptz,
           (regexp_match(b.expr, 'TO \(''([^'']+)''\)'))[1]::timestamptz,
           b.expr = 'DEFAULT'
    FROM pg_inherits i
    JOIN pg_class c ON c.oid = i.inhrelid
    CROSS JOIN LATERAL (SELECT pg_get_expr(c.relpartbound, c.oid) AS expr) b
    WHERE i.inhparent = 'audit_log'::regclass
$$;

-- Crée les partitions mensuelles (UTC) couvrant [p_from, p_to], sans
-- toucher aux mois déjà présents ; retourne le nombre de partitions
-- créées. Les lignes de ces mois déjà tombées dans la partition par
-- défaut y sont déplacées (sinon l'ATTACH échouerait). ATTACH, et non
-- CREATE … PARTITION OF : il ne prend qu'un verrou SHARE UPDATE EXCLUSIVE
-- sur audit_log, les insertions continuent pendant la création.
CREATE FUNCTION audit_log_ensure_partitions(p_from timestamptz, p_to timestamptz)
RETURNS integer LANGUAGE plpgsql AS $$
DECLARE
    m       timestamp := date_trunc('month', p_from AT TIME ZONE 'UTC');
    last_m  timestamp := date_trunc('month', p_to AT TIME ZONE 'UTC');
    lo      timestamptz;
    hi      timestamptz;
    part    text;
    created integer := 0;
BEGIN
    -- Plusieurs instances démarrent ensemble : une seule crée chaque mois.
    PERFORM pg_advisory_xact_lock(hashtext('ldap_scim.audit_log_partitions'));
    WHILE m <= last_m LOOP
        part := 'audit_log_p' || to_char(m, 'YYYYMM');
        IF to_regclass(part) IS NULL THEN
            lo := m AT TIME ZONE 'UTC';
            hi := (m + interval '1 month') AT TIME ZONE 'UTC';
            EXECUTE format('CREATE TABLE %I (LIKE audit_log INCLUDING DEFAULTS)', part);
            EXECUTE format(
                'WITH moved AS (DELETE FROM audit_log_default '
                || 'WHERE occurred_at >= $1 AND occurred_at < $2 RETURNING *) '
                || 'INSERT INTO %I SELECT * FROM moved', part)
                USING lo, hi;
            EXECUTE format('ALTER TABLE audit_log ATTACH PARTITION %I FOR VALUES FROM (%L) TO (%L)',
                           part, lo, hi);
            created := created + 1;
        END IF;
        m := m + interval '1 month';
    END LOOP;
    RETURN created;
END
$$;

-- Les mois de l'historique, puis le mois courant et les deux suivants.
SELECT audit_log_ensure_partitions(
    COALESCE((SELECT min(occurred_at) FROM audit_log_0004), now()),
    now() + interval '2 months');

INSERT INTO audit_log (id, occurred_at, source, actor, action, resource_type, resource_id, detail)
SELECT id, occurred_at, source, actor, action, resource_type, resource_id, detail
FROM audit_log_0004;

DROP TABLE audit_log_0004;
