CREATE OR REPLACE FUNCTION iam.issue_api_token(actor uuid, token uuid, fingerprint bytea, requested text[], seconds integer)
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
    IF seconds NOT BETWEEN 300 AND 31536000 OR cardinality(requested) NOT BETWEEN 1 AND 3 OR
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
