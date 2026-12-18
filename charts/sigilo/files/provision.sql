\set ON_ERROR_STOP on
\getenv schema_password SCHEMA_PASSWORD
\getenv gateway_password GATEWAY_PASSWORD
\getenv core_password CORE_PASSWORD
\getenv lease_password LEASE_PASSWORD
BEGIN;
SELECT pg_advisory_xact_lock(9173055825431);
SELECT format('CREATE ROLE %I LOGIN PASSWORD %L', input.role, input.password)
FROM (VALUES ('sigilo_schema', :'schema_password'), ('sigilo_gateway', :'gateway_password'),
             ('sigilo_lifecycle', :'core_password'), ('sigilo_lease', :'lease_password')) AS input(role, password)
WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = input.role)
\gexec
ALTER DATABASE sigilo OWNER TO sigilo_schema;
REVOKE ALL ON DATABASE sigilo FROM PUBLIC;
GRANT CONNECT ON DATABASE sigilo TO sigilo_gateway, sigilo_lifecycle, sigilo_lease;
GRANT EXECUTE ON FUNCTION pg_control_system(), pg_control_checkpoint() TO sigilo_lease;
COMMIT;
