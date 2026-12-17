\set ON_ERROR_STOP on
\getenv expected_generation EXPECTED_GENERATION
\getenv allow_initialize ALLOW_INITIALIZE
\getenv approved_primary APPROVED_PRIMARY
\set gateway_role sigilo_gateway
\set runtime_role sigilo_lifecycle

BEGIN;
SELECT pg_advisory_xact_lock(9173055825431);
CREATE TABLE IF NOT EXISTS control.helm_primary (
  singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
  started_at timestamptz NOT NULL
);
REVOKE ALL ON control.helm_primary FROM PUBLIC;

-- Adopt only the fresh database allocated to this release.
WITH initial AS (
  INSERT INTO control.system_state (generation, public_allowed_by_environment)
  SELECT :'expected_generation'::uuid, true
  WHERE :'allow_initialize'::boolean AND NOT EXISTS (SELECT FROM control.system_state)
  RETURNING singleton
)
INSERT INTO control.helm_primary (started_at)
SELECT pg_postmaster_start_time() FROM initial;

SELECT EXISTS (
  SELECT FROM control.system_state WHERE singleton AND generation = :'expected_generation'::uuid
) AS correct_generation \gset
\if :correct_generation
\else
  \echo 'PostgreSQL generation differs from the Helm release. Keep access closed.'
  SELECT 1/0;
\endif

UPDATE control.helm_primary SET started_at = pg_postmaster_start_time()
WHERE singleton AND NULLIF(:'approved_primary', '')::timestamptz = pg_postmaster_start_time()
  AND NOT pg_is_in_recovery();
SELECT EXISTS (
  SELECT FROM control.helm_primary WHERE singleton AND started_at = pg_postmaster_start_time()
) AS approved \gset
\if :approved
\else
  \echo 'PostgreSQL primary changed. Validate the recovery before approving its start time.'
  SELECT 1/0;
\endif

INSERT INTO control.policy_versions (version, ttl_min_seconds, ttl_default_seconds, ttl_max_seconds,
    custom_ttl_enabled, max_plaintext_bytes, public_enabled, public_epoch, api_enabled, audit_retention_days)
VALUES (1, 300, 3600, 86400, true, 16384, true, 1, true, 90)
ON CONFLICT DO NOTHING;
INSERT INTO control.policy_current (version) VALUES (1) ON CONFLICT DO NOTHING;
\ir grant-gateway.sql
\ir grant-lifecycle.sql
GRANT USAGE ON SCHEMA control TO sigilo_lease;
GRANT SELECT (singleton, generation) ON control.system_state TO sigilo_lease;
GRANT SELECT ON control.helm_primary TO sigilo_lease;
COMMIT;
