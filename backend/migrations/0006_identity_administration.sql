CREATE TABLE iam.local_administrator (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    principal_id uuid NOT NULL UNIQUE REFERENCES iam.principals(id),
    salt bytea NOT NULL CHECK (octet_length(salt) = 16),
    password_hash bytea NOT NULL CHECK (octet_length(password_hash) = 32)
);

CREATE FUNCTION iam.bootstrap_local_admin(actor uuid, password_salt bytea, password_digest bytea)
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
    INSERT INTO iam.local_administrator (principal_id, salt, password_hash)
    VALUES (actor, password_salt, password_digest);
    INSERT INTO audit.auth_events (principal_id, provider_id, event_type)
    VALUES (actor, 'local', 'auth.login_succeeded');
    RETURN true;
END;
$$;

CREATE TABLE iam.provider_settings (
    provider_id text PRIMARY KEY CHECK (provider_id ~ '^[a-z][a-z0-9-]{0,31}$' AND provider_id <> 'local'),
    label text NOT NULL CHECK (char_length(label) BETWEEN 1 AND 80),
    enabled boolean NOT NULL,
    tested_revision text CHECK (tested_revision ~ '^[0-9a-f]{64}$')
);

REVOKE ALL ON iam.local_administrator, iam.provider_settings FROM PUBLIC;
REVOKE ALL ON FUNCTION iam.bootstrap_local_admin(uuid, bytea, bytea) FROM PUBLIC;

ALTER TABLE audit.auth_events DROP CONSTRAINT auth_events_event_type_check,
    ADD CONSTRAINT auth_events_event_type_check CHECK (event_type IN (
        'auth.login_succeeded', 'auth.login_denied', 'auth.logout',
        'auth.provider_enabled', 'auth.provider_disabled', 'auth.provider_test_succeeded'
    ));
