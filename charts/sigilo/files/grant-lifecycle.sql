-- Run as the migration owner with psql -v runtime_role=<existing-role>.
GRANT USAGE ON SCHEMA control, iam, lifecycle, audit TO :"runtime_role";
GRANT EXECUTE ON FUNCTION control.lock_lifecycle_policy() TO :"runtime_role";
GRANT SELECT ON iam.principals, iam.principal_grants TO :"runtime_role";
GRANT SELECT, INSERT, UPDATE (watermark) ON control.clock_floor TO :"runtime_role";
GRANT SELECT, INSERT, UPDATE (state, activated_at, terminal_at, terminal_reason) ON lifecycle.secret_metadata TO :"runtime_role";
GRANT INSERT ON control.durability_receipts, audit.events TO :"runtime_role";
GRANT EXECUTE ON FUNCTION control.lock_api_policy(), iam.check_api_token(uuid,uuid,text) TO :"runtime_role";
