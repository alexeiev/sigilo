-- Run as the migration owner with psql -v gateway_role=<existing-role>.
GRANT USAGE ON SCHEMA control, iam, lifecycle TO :"gateway_role";
GRANT SELECT (singleton, generation) ON control.system_state TO :"gateway_role";
GRANT SELECT ON iam.principals, iam.principal_grants, iam.principal_roles TO :"gateway_role";
GRANT SELECT ON lifecycle.management_metadata TO :"gateway_role";
GRANT EXECUTE ON FUNCTION control.lock_lifecycle_policy() TO :"gateway_role";
GRANT USAGE ON SCHEMA audit TO :"gateway_role";
GRANT INSERT ON audit.auth_events TO :"gateway_role";
GRANT SELECT ON audit.management_history, iam.api_token_metadata TO :"gateway_role";
GRANT EXECUTE ON FUNCTION control.lock_api_policy(), control.admin_policy(uuid),
  control.update_policy(uuid,bigint,integer,integer,integer,boolean,integer,boolean,boolean,integer) TO :"gateway_role";
GRANT EXECUTE ON FUNCTION iam.check_api_token(uuid,uuid,text), iam.resolve_api_token(bytea,text),
  iam.issue_api_token(uuid,uuid,bytea,text[],integer), iam.revoke_api_token(uuid,uuid) TO :"gateway_role";
GRANT EXECUTE ON FUNCTION audit.purge_expired() TO :"gateway_role";
GRANT SELECT ON iam.local_administrator, iam.local_accounts TO :"gateway_role";
GRANT EXECUTE ON FUNCTION iam.bootstrap_local_admin(uuid, bytea, bytea) TO :"gateway_role";
GRANT SELECT, INSERT, UPDATE ON iam.provider_settings TO :"gateway_role";
GRANT UPDATE (display_name) ON iam.principals TO :"gateway_role";
GRANT EXECUTE ON FUNCTION iam.set_auditor(uuid, uuid, boolean) TO :"gateway_role";
GRANT EXECUTE ON FUNCTION iam.manage_local_account(uuid,uuid,text,text,text,text,bytea,bytea) TO :"gateway_role";
