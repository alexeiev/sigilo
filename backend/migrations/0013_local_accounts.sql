CREATE TABLE iam.local_accounts (
    principal_id uuid PRIMARY KEY REFERENCES iam.principals(id),
    salt bytea NOT NULL CHECK (octet_length(salt)=16),
    password_hash bytea NOT NULL CHECK (octet_length(password_hash)=32),
    revision uuid NOT NULL DEFAULT gen_random_uuid()
);
INSERT INTO iam.local_accounts (principal_id,salt,password_hash)
SELECT principal_id,salt,password_hash FROM iam.local_administrator;
ALTER TABLE iam.local_administrator DROP COLUMN salt, DROP COLUMN password_hash;
UPDATE iam.principals SET display_name=COALESCE(display_name,'admin')
WHERE id IN (SELECT principal_id FROM iam.local_administrator);
INSERT INTO iam.principal_grants
SELECT principal_id,'recipient' FROM iam.local_administrator ON CONFLICT DO NOTHING;

ALTER TABLE audit.management_events DROP CONSTRAINT management_events_event_type_check,
    ADD CONSTRAINT management_events_event_type_check CHECK (event_type IN (
        'policy.updated','token.created','token.revoked','iam.auditor_granted','iam.auditor_revoked',
        'iam.local_created','iam.local_updated','iam.local_disabled','iam.local_enabled','iam.local_removed'
    ));

CREATE FUNCTION iam.set_local_role(target uuid, assigned_role text) RETURNS void
LANGUAGE sql SET search_path=pg_catalog AS $$
    DELETE FROM iam.principal_roles WHERE principal_id=target;
    INSERT INTO iam.principal_roles VALUES (target,assigned_role);
    DELETE FROM iam.principal_grants WHERE principal_id=target;
    INSERT INTO iam.principal_grants VALUES (target,'read'),(target,'recipient');
    INSERT INTO iam.principal_grants (principal_id,capability)
    SELECT target,capability FROM (VALUES ('create'),('revoke')) AS g(capability)
    WHERE assigned_role IN ('Admin','User');
$$;

CREATE OR REPLACE FUNCTION iam.bootstrap_local_admin(actor uuid,password_salt bytea,password_digest bytea)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(915136077);
    IF EXISTS (SELECT 1 FROM iam.local_administrator) THEN RETURN false; END IF;
    INSERT INTO iam.principals (id,provider_id,trust_domain,subject,kind,display_name)
    VALUES (actor,'local','urn:sigilo:local','admin','human','admin');
    PERFORM iam.set_local_role(actor,'Admin');
    INSERT INTO iam.local_accounts (principal_id,salt,password_hash) VALUES (actor,password_salt,password_digest);
    INSERT INTO iam.local_administrator (principal_id) VALUES (actor);
    INSERT INTO audit.management_events (principal_id,resource_id,event_type) VALUES (actor,actor,'iam.local_created');
    RETURN true;
END;
$$;

CREATE FUNCTION iam.manage_local_account(actor uuid,target uuid,operation text,login text,label text,
    assigned_role text,password_salt bytea,password_digest bytea) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE
    enabled_before boolean;
    admin_before boolean;
    audit_type text;
BEGIN
    PERFORM pg_advisory_xact_lock(915136077);
    PERFORM control.lock_lifecycle_policy();
    IF NOT EXISTS (SELECT FROM iam.principals p JOIN iam.principal_roles r ON r.principal_id=p.id
        WHERE p.id=actor AND p.enabled AND p.kind='human' AND r.role='Admin') THEN
        RAISE EXCEPTION 'user administration denied' USING ERRCODE='SG001';
    END IF;
    IF operation IN ('create','edit') AND (assigned_role IS NULL OR assigned_role NOT IN ('Admin','User','Auditor')
        OR label IS NULL OR char_length(label) NOT BETWEEN 1 AND 100 OR password_digest IS NULL OR password_salt IS NULL) THEN
        RAISE EXCEPTION 'invalid local account' USING ERRCODE='22023';
    END IF;
    IF operation='create' THEN
        IF login IS NULL OR login !~ '^[a-z0-9][a-z0-9._-]{2,63}$' OR login='admin' THEN
            RAISE EXCEPTION 'invalid local login' USING ERRCODE='22023';
        END IF;
        INSERT INTO iam.principals (id,provider_id,trust_domain,subject,kind,display_name)
        VALUES (target,'local','urn:sigilo:local',login,'human',label)
        ON CONFLICT (provider_id,trust_domain,subject) DO NOTHING;
        IF NOT FOUND THEN RAISE EXCEPTION 'local login already exists' USING ERRCODE='SG003'; END IF;
        INSERT INTO iam.local_accounts (principal_id,salt,password_hash) VALUES (target,password_salt,password_digest);
        PERFORM iam.set_local_role(target,assigned_role);
        audit_type := 'iam.local_created';
    ELSE
        SELECT p.enabled, EXISTS (SELECT FROM iam.principal_roles WHERE principal_id=target AND role='Admin')
        INTO enabled_before,admin_before
        FROM iam.principals p JOIN iam.local_accounts a ON a.principal_id=p.id WHERE p.id=target FOR UPDATE OF p;
        IF NOT FOUND THEN RETURN false; END IF;
        IF (operation IN ('disable','remove') OR operation='edit' AND assigned_role<>'Admin') AND admin_before THEN
            IF actor=target OR (enabled_before AND NOT EXISTS (
                SELECT FROM iam.local_accounts a JOIN iam.principals p ON p.id=a.principal_id
                JOIN iam.principal_roles r ON r.principal_id=p.id
                WHERE p.id<>target AND p.enabled AND r.role='Admin')) THEN
                RAISE EXCEPTION 'must retain a local administrator' USING ERRCODE='SG003';
            END IF;
        END IF;
        CASE operation
        WHEN 'edit' THEN
            UPDATE iam.principals SET display_name=label WHERE id=target;
            PERFORM iam.set_local_role(target,assigned_role);
            UPDATE iam.local_accounts SET salt=password_salt,password_hash=password_digest WHERE principal_id=target;
            audit_type := 'iam.local_updated';
        WHEN 'disable', 'enable' THEN
            IF enabled_before=(operation='enable') THEN RETURN true; END IF;
            UPDATE iam.principals SET enabled=(operation='enable') WHERE id=target;
            audit_type := CASE WHEN operation='enable' THEN 'iam.local_enabled' ELSE 'iam.local_disabled' END;
        WHEN 'remove' THEN
            DELETE FROM iam.local_accounts WHERE principal_id=target;
            DELETE FROM iam.principal_roles WHERE principal_id=target;
            DELETE FROM iam.principal_grants WHERE principal_id=target;
            UPDATE iam.principals SET enabled=false,subject='retired:'||target::text WHERE id=target;
            audit_type := 'iam.local_removed';
        ELSE
            RAISE EXCEPTION 'invalid local account operation' USING ERRCODE='22023';
        END CASE;
        IF operation IN ('disable','remove','edit') THEN
            UPDATE iam.local_accounts SET revision=gen_random_uuid() WHERE principal_id=target;
            UPDATE iam.api_tokens SET revoked_at=clock_timestamp() WHERE principal_id=target AND revoked_at IS NULL;
        END IF;
    END IF;
    INSERT INTO audit.management_events (principal_id,resource_id,event_type) VALUES (actor,target,audit_type);
    RETURN true;
END;
$$;
REVOKE ALL ON iam.local_accounts FROM PUBLIC;
REVOKE ALL ON FUNCTION iam.set_local_role(uuid,text), iam.manage_local_account(uuid,uuid,text,text,text,text,bytea,bytea) FROM PUBLIC;

CREATE OR REPLACE FUNCTION iam.set_auditor(actor uuid, target uuid, granted boolean)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
    changed boolean;
BEGIN
    PERFORM control.lock_lifecycle_policy();
    IF NOT EXISTS (
        SELECT 1 FROM iam.principals p JOIN iam.principal_roles r ON r.principal_id=p.id
        WHERE p.id=actor AND p.enabled AND p.kind='human' AND r.role='Admin'
    ) THEN
        RAISE EXCEPTION 'user administration denied' USING ERRCODE='SG001';
    END IF;

    PERFORM 1 FROM iam.principals WHERE id=target AND provider_id<>'local' AND kind='human' AND (enabled OR NOT granted) FOR UPDATE;
    IF NOT FOUND THEN
        RETURN false;
    END IF;

    IF granted THEN
        INSERT INTO iam.principal_roles (principal_id, role) VALUES (target, 'Auditor') ON CONFLICT DO NOTHING;
    ELSE
        DELETE FROM iam.principal_roles WHERE principal_id=target AND role='Auditor';
    END IF;
    changed := FOUND;
    IF changed THEN
        INSERT INTO audit.management_events (principal_id, resource_id, event_type)
        VALUES (actor, target, CASE WHEN granted THEN 'iam.auditor_granted' ELSE 'iam.auditor_revoked' END);
    END IF;
    RETURN true;
END;
$$;
