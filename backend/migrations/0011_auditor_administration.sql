ALTER TABLE audit.management_events DROP CONSTRAINT management_events_event_type_check,
    ADD CONSTRAINT management_events_event_type_check CHECK (event_type IN (
        'policy.updated', 'token.created', 'token.revoked', 'iam.auditor_granted', 'iam.auditor_revoked'
    ));

CREATE FUNCTION iam.set_auditor(actor uuid, target uuid, granted boolean)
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

    PERFORM 1 FROM iam.principals WHERE id=target AND kind='human' AND (enabled OR NOT granted) FOR UPDATE;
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

REVOKE ALL ON FUNCTION iam.set_auditor(uuid, uuid, boolean) FROM PUBLIC;
