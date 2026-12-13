CREATE OR REPLACE FUNCTION iam.bootstrap_local_admin(actor uuid, password_salt bytea, password_digest bytea)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(915136077);
    IF EXISTS (SELECT 1 FROM iam.local_administrator) THEN
        RETURN false;
    END IF;
    INSERT INTO iam.principals (id, provider_id, trust_domain, subject, kind)
    VALUES (actor, 'local', 'urn:sigilo:local', 'admin', 'human');
    INSERT INTO iam.principal_roles VALUES (actor, 'Admin');
    INSERT INTO iam.principal_grants (principal_id, capability)
    VALUES (actor, 'create'), (actor, 'read'), (actor, 'revoke');
    INSERT INTO iam.local_administrator (principal_id, salt, password_hash)
    VALUES (actor, password_salt, password_digest);
    INSERT INTO audit.auth_events (principal_id, provider_id, event_type)
    VALUES (actor, 'local', 'auth.login_succeeded');
    RETURN true;
END;
$$;

INSERT INTO iam.principal_grants (principal_id, capability)
SELECT a.principal_id, grant_to_add.capability
FROM iam.local_administrator a
JOIN iam.principals p ON p.id = a.principal_id
CROSS JOIN (VALUES ('create'), ('read'), ('revoke')) AS grant_to_add(capability)
WHERE p.provider_id = 'local' AND p.trust_domain = 'urn:sigilo:local'
  AND p.subject = 'admin' AND p.kind = 'human'
ON CONFLICT DO NOTHING;
