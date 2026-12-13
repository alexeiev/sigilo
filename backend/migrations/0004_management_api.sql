CREATE TABLE iam.api_tokens (
    id uuid PRIMARY KEY,
    principal_id uuid NOT NULL REFERENCES iam.principals(id),
    generation uuid NOT NULL,
    digest bytea NOT NULL UNIQUE CHECK (octet_length(digest)=32),
    scopes text[] NOT NULL CHECK (cardinality(scopes) BETWEEN 1 AND 3 AND
        scopes <@ ARRAY['secrets:create','secrets:read','secrets:revoke']::text[]),
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK (expires_at > created_at),
    revoked_at timestamptz CHECK (revoked_at >= created_at)
);
CREATE INDEX api_tokens_owner_history ON iam.api_tokens(principal_id, generation, created_at DESC, id DESC);

CREATE VIEW iam.api_token_metadata WITH (security_barrier = true) AS
SELECT id, principal_id, generation, scopes, created_at, expires_at, revoked_at
FROM iam.api_tokens;

CREATE TABLE audit.management_events (
    event_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    principal_id uuid NOT NULL REFERENCES iam.principals(id),
    resource_id uuid,
    event_type text NOT NULL CHECK (event_type IN ('policy.updated', 'token.created', 'token.revoked'))
);
CREATE INDEX management_events_history ON audit.management_events(occurred_at DESC, event_id DESC);

CREATE VIEW audit.management_history WITH (security_barrier = true) AS
SELECT event_id, occurred_at, kind AS event_type, 'succeeded'::text AS outcome,
       actor_id AS principal_id, secret_id AS resource_id, operation_id AS correlation_id
  FROM audit.events
UNION ALL
SELECT event_id, occurred_at,
       CASE WHEN event_type='auth.login_denied' THEN 'auth.login_failed' ELSE event_type END,
       CASE WHEN event_type='auth.login_denied' THEN 'denied' ELSE 'succeeded' END,
       principal_id, NULL::uuid, event_id
  FROM audit.auth_events
UNION ALL
SELECT event_id, occurred_at, event_type, 'succeeded', principal_id, resource_id, event_id
  FROM audit.management_events;

CREATE FUNCTION control.lock_api_policy()
RETURNS TABLE (generation uuid, api_enabled boolean, audit_retention_days integer)
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS $$
    SELECT p.generation, v.api_enabled, v.audit_retention_days
    FROM control.lock_lifecycle_policy() p
    JOIN control.policy_versions v ON v.version=p.version
$$;

CREATE FUNCTION iam.check_api_token(token uuid, actor uuid, requested text)
RETURNS timestamptz
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
    cfg record;
    found_token iam.api_tokens%ROWTYPE;
BEGIN
    SELECT * INTO STRICT cfg FROM control.lock_api_policy();
    IF NOT cfg.api_enabled THEN
        RETURN NULL;
    END IF;
    SELECT t.* INTO found_token FROM iam.api_tokens t
      WHERE t.id=token AND t.principal_id=actor AND t.generation=cfg.generation
      FOR SHARE;
    IF NOT FOUND OR found_token.revoked_at IS NOT NULL OR
       found_token.expires_at <= clock_timestamp() + interval '250 milliseconds' OR
       NOT EXISTS (
           SELECT 1 FROM iam.principals p JOIN iam.principal_grants g ON g.principal_id=p.id
           WHERE p.id=actor AND p.enabled AND ('secrets:' || g.capability)=ANY(found_token.scopes)
             AND (requested='' OR ('secrets:' || g.capability)=requested)
       ) THEN
        RETURN NULL;
    END IF;
    RETURN found_token.expires_at;
END;
$$;

CREATE FUNCTION iam.resolve_api_token(fingerprint bytea, requested text)
RETURNS TABLE (id uuid, principal_id uuid, expires_at timestamptz)
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS $$
    SELECT t.id, t.principal_id, iam.check_api_token(t.id,t.principal_id,requested)
    FROM iam.api_tokens t WHERE t.digest=fingerprint
$$;

CREATE FUNCTION iam.issue_api_token(actor uuid, token uuid, fingerprint bytea, requested text[], seconds integer)
RETURNS SETOF iam.api_token_metadata
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
    cfg record;
    observed timestamptz;
BEGIN
    SELECT * INTO STRICT cfg FROM control.lock_api_policy();
    IF NOT cfg.api_enabled OR NOT EXISTS (
        SELECT 1 FROM iam.principals p WHERE p.id=actor AND p.enabled AND p.kind='human'
    ) OR EXISTS (
        SELECT 1 FROM unnest(requested) s(scope)
        WHERE NOT EXISTS (SELECT 1 FROM iam.principal_grants g
                           WHERE g.principal_id=actor AND ('secrets:' || g.capability)=s.scope)
    ) THEN
        RAISE EXCEPTION 'token operation denied' USING ERRCODE='SG001';
    END IF;
    IF seconds NOT BETWEEN 300 AND 2592000 OR cardinality(requested) NOT BETWEEN 1 AND 3 OR
       cardinality(requested) <> (SELECT count(DISTINCT s) FROM unnest(requested) s) THEN
        RAISE EXCEPTION 'invalid token request' USING ERRCODE='22023';
    END IF;
    observed := clock_timestamp();
    INSERT INTO iam.api_tokens(id,principal_id,generation,digest,scopes,created_at,expires_at)
      VALUES (token,actor,cfg.generation,fingerprint,requested,observed,observed+make_interval(secs=>seconds));
    INSERT INTO audit.management_events(principal_id,resource_id,event_type) VALUES (actor,token,'token.created');
    RETURN QUERY SELECT m.* FROM iam.api_token_metadata m WHERE m.id=token;
END;
$$;

CREATE FUNCTION iam.revoke_api_token(actor uuid, token uuid)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
    cfg record;
    found_token iam.api_tokens%ROWTYPE;
BEGIN
    SELECT * INTO STRICT cfg FROM control.lock_api_policy();
    IF NOT EXISTS (SELECT 1 FROM iam.principals p WHERE p.id=actor AND p.enabled AND p.kind='human') THEN
        RAISE EXCEPTION 'token operation denied' USING ERRCODE='SG001';
    END IF;
    SELECT t.* INTO found_token FROM iam.api_tokens t
       WHERE t.id=token AND t.principal_id=actor AND t.generation=cfg.generation FOR UPDATE;
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    IF found_token.revoked_at IS NULL THEN
        UPDATE iam.api_tokens SET revoked_at=GREATEST(clock_timestamp(),found_token.created_at) WHERE id=token;
        INSERT INTO audit.management_events(principal_id,resource_id,event_type) VALUES (actor,token,'token.revoked');
    END IF;
    RETURN true;
END;
$$;

CREATE FUNCTION control.admin_policy(actor uuid)
RETURNS SETOF control.policy_versions
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE locked record;
BEGIN
    SELECT * INTO STRICT locked FROM control.lock_lifecycle_policy();
    IF NOT EXISTS (
        SELECT 1 FROM iam.principal_roles r JOIN iam.principals p ON p.id=r.principal_id
        WHERE r.principal_id=actor AND r.role='Admin' AND p.enabled AND p.kind='human'
    ) THEN
        RAISE EXCEPTION 'policy operation denied' USING ERRCODE='SG001';
    END IF;
    RETURN QUERY SELECT v.* FROM control.policy_versions v WHERE v.version=locked.version;
END;
$$;

CREATE FUNCTION control.update_policy(actor uuid, expected bigint, min_ttl integer, default_ttl integer,
    max_ttl integer, custom_ttl boolean, max_bytes integer, allow_public boolean, allow_api boolean, retention integer)
RETURNS SETOF control.policy_versions
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
    environment control.system_state%ROWTYPE;
    previous control.policy_versions%ROWTYPE;
    next_version bigint;
BEGIN
    SELECT * INTO STRICT environment FROM control.system_state WHERE singleton FOR UPDATE;
    SELECT v.* INTO STRICT previous FROM control.policy_current c
         JOIN control.policy_versions v ON v.version=c.version WHERE c.singleton FOR UPDATE OF c;
    IF NOT EXISTS (
        SELECT 1 FROM iam.principal_roles r JOIN iam.principals p ON p.id=r.principal_id
        WHERE r.principal_id=actor AND r.role='Admin' AND p.enabled AND p.kind='human'
    ) OR (allow_public AND NOT environment.public_allowed_by_environment) THEN
        RAISE EXCEPTION 'policy operation denied' USING ERRCODE='SG001';
    END IF;
    IF previous.version <> expected THEN
        RAISE EXCEPTION 'policy changed' USING ERRCODE='SG002';
    END IF;
    IF min_ttl < 300 OR min_ttl > default_ttl OR default_ttl > max_ttl OR max_ttl > 86400 OR
       max_bytes NOT BETWEEN 1 AND 16384 OR retention NOT BETWEEN 1 AND 365 THEN
        RAISE EXCEPTION 'invalid policy' USING ERRCODE='22023';
    END IF;
    SELECT max(v.version) + 1 INTO STRICT next_version FROM control.policy_versions v;
    INSERT INTO control.policy_versions VALUES (
        next_version,min_ttl,default_ttl,max_ttl,custom_ttl,max_bytes,allow_public,
        previous.public_epoch + CASE WHEN previous.public_enabled AND NOT allow_public THEN 1 ELSE 0 END,
        allow_api,retention);
    UPDATE control.policy_current SET version=next_version WHERE singleton;
    INSERT INTO audit.management_events(principal_id,event_type) VALUES (actor,'policy.updated');
    RETURN QUERY SELECT v.* FROM control.policy_versions v WHERE v.version=next_version;
END;
$$;

REVOKE ALL ON FUNCTION control.lock_api_policy() FROM PUBLIC;
REVOKE ALL ON FUNCTION iam.check_api_token(uuid,uuid,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION iam.resolve_api_token(bytea,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION iam.issue_api_token(uuid,uuid,bytea,text[],integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION iam.revoke_api_token(uuid,uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION control.admin_policy(uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION control.update_policy(uuid,bigint,integer,integer,integer,boolean,integer,boolean,boolean,integer) FROM PUBLIC;
