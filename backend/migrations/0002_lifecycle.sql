CREATE TABLE iam.principals (
    id uuid PRIMARY KEY,
    provider_id text NOT NULL,
    trust_domain text NOT NULL,
    subject text NOT NULL,
    kind text NOT NULL CHECK (kind IN ('human', 'service')),
    enabled boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (provider_id, trust_domain, subject)
);

CREATE TABLE iam.principal_grants (
    principal_id uuid NOT NULL REFERENCES iam.principals(id),
    capability text NOT NULL CHECK (capability IN ('create', 'read', 'revoke', 'revoke_any', 'recipient')),
    PRIMARY KEY (principal_id, capability)
);

CREATE TABLE control.system_state (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    generation uuid NOT NULL,
    security_version bigint NOT NULL DEFAULT 1 CHECK (security_version > 0),
    public_allowed_by_environment boolean NOT NULL DEFAULT false
);

CREATE TABLE control.clock_floor (
    generation uuid PRIMARY KEY,
    watermark timestamptz NOT NULL
);

CREATE TABLE control.policy_versions (
    version bigint PRIMARY KEY CHECK (version > 0),
    ttl_min_seconds integer NOT NULL CHECK (ttl_min_seconds >= 300),
    ttl_default_seconds integer NOT NULL,
    ttl_max_seconds integer NOT NULL CHECK (ttl_max_seconds <= 86400),
    custom_ttl_enabled boolean NOT NULL,
    max_plaintext_bytes integer NOT NULL CHECK (max_plaintext_bytes BETWEEN 1 AND 16384),
    public_enabled boolean NOT NULL DEFAULT false,
    public_epoch bigint NOT NULL CHECK (public_epoch > 0),
    api_enabled boolean NOT NULL,
    audit_retention_days integer NOT NULL CHECK (audit_retention_days > 0),
    CHECK (ttl_min_seconds <= ttl_default_seconds AND ttl_default_seconds <= ttl_max_seconds)
);

CREATE TABLE control.policy_current (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    version bigint NOT NULL REFERENCES control.policy_versions(version)
);

-- Readers and management use the same lock order. Management takes exclusive
-- locks on the singleton rows before changing generation, grants or policy.
CREATE FUNCTION control.lock_lifecycle_policy()
RETURNS TABLE (generation uuid, version bigint, ttl_min_seconds integer, ttl_default_seconds integer,
               ttl_max_seconds integer, custom_ttl_enabled boolean, max_plaintext_bytes integer,
               public_enabled boolean, public_epoch bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
    system control.system_state%ROWTYPE;
    policy control.policy_versions%ROWTYPE;
BEGIN
    SELECT * INTO STRICT system FROM control.system_state WHERE singleton FOR SHARE;
    SELECT v.* INTO STRICT policy
      FROM control.policy_current c
      JOIN control.policy_versions v ON v.version = c.version
      WHERE c.singleton FOR SHARE OF c;
    RETURN QUERY SELECT system.generation, policy.version, policy.ttl_min_seconds, policy.ttl_default_seconds,
                        policy.ttl_max_seconds, policy.custom_ttl_enabled, policy.max_plaintext_bytes,
                        system.public_allowed_by_environment AND policy.public_enabled, policy.public_epoch;
END;
$$;
REVOKE ALL ON FUNCTION control.lock_lifecycle_policy() FROM PUBLIC;

CREATE TABLE lifecycle.secret_metadata (
    id uuid PRIMARY KEY,
    creator_id uuid NOT NULL REFERENCES iam.principals(id),
    generation uuid NOT NULL,
    token_digest bytea NOT NULL CHECK (octet_length(token_digest) = 32),
    crypto_version smallint NOT NULL CHECK (crypto_version = 1),
    access_policy text NOT NULL CHECK (access_policy IN ('public', 'authenticated')),
    public_epoch bigint CHECK (public_epoch > 0),
    policy_version bigint NOT NULL REFERENCES control.policy_versions(version),
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK (expires_at > created_at),
    state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'active', 'consumed', 'expired', 'revoked')),
    activated_at timestamptz,
    terminal_at timestamptz,
    terminal_reason text,
    UNIQUE (generation, token_digest),
    CHECK ((access_policy = 'public') = (public_epoch IS NOT NULL)),
    CHECK ((state IN ('pending', 'active')) = (terminal_at IS NULL AND terminal_reason IS NULL)),
    CHECK ((terminal_at IS NULL) = (terminal_reason IS NULL)),
    CHECK (state NOT IN ('active', 'consumed') OR activated_at IS NOT NULL),
    CHECK (state <> 'pending' OR activated_at IS NULL),
    CHECK (activated_at IS NULL OR (created_at <= activated_at AND activated_at < expires_at)),
    CHECK (terminal_at IS NULL OR (created_at <= terminal_at AND (activated_at IS NULL OR activated_at <= terminal_at))),
    CHECK (terminal_reason IS NULL OR terminal_reason IN ('consume_authorized', 'deadline', 'creator_revoke', 'generation_cut', 'disabled_public', 'pending_abandoned'))
);

CREATE INDEX secret_creator_history ON lifecycle.secret_metadata(creator_id, created_at DESC, id DESC) WHERE activated_at IS NOT NULL;
CREATE INDEX secret_unfinished_deadline ON lifecycle.secret_metadata(expires_at, id) WHERE state IN ('pending', 'active');
CREATE INDEX secret_pending_created ON lifecycle.secret_metadata(created_at, id) WHERE state = 'pending';
CREATE INDEX secret_public_epoch ON lifecycle.secret_metadata(generation, public_epoch, id) WHERE state IN ('pending', 'active') AND access_policy = 'public';

CREATE FUNCTION lifecycle.enforce_transition() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.state <> 'pending' THEN
            RAISE EXCEPTION 'a link must start pending' USING ERRCODE = '23514';
        END IF;
        RETURN NEW;
    END IF;
    IF ROW(NEW.id, NEW.creator_id, NEW.generation, NEW.token_digest, NEW.crypto_version, NEW.access_policy,
           NEW.public_epoch, NEW.policy_version, NEW.created_at, NEW.expires_at)
       IS DISTINCT FROM
       ROW(OLD.id, OLD.creator_id, OLD.generation, OLD.token_digest, OLD.crypto_version, OLD.access_policy,
           OLD.public_epoch, OLD.policy_version, OLD.created_at, OLD.expires_at)
       OR (OLD.activated_at IS DISTINCT FROM NEW.activated_at
           AND NOT (OLD.state = 'pending' AND NEW.state = 'active'))
       OR NOT ((OLD.state = 'pending' AND NEW.state IN ('active', 'expired', 'revoked'))
            OR (OLD.state = 'active' AND NEW.state IN ('consumed', 'expired', 'revoked'))) THEN
        RAISE EXCEPTION 'invalid link transition' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER secret_transition BEFORE INSERT OR UPDATE ON lifecycle.secret_metadata
FOR EACH ROW EXECUTE FUNCTION lifecycle.enforce_transition();

CREATE TABLE control.durability_receipts (
    operation_id uuid PRIMARY KEY,
    generation uuid NOT NULL,
    kind text NOT NULL CHECK (kind IN ('secret.created', 'secret.consume_authorized', 'secret.expired', 'secret.revoked')),
    occurred_at timestamptz NOT NULL
);

CREATE TABLE audit.events (
    event_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    operation_id uuid NOT NULL UNIQUE,
    occurred_at timestamptz NOT NULL,
    actor_id uuid REFERENCES iam.principals(id),
    secret_id uuid NOT NULL,
    kind text NOT NULL CHECK (kind IN ('secret.created', 'secret.consume_authorized', 'secret.expired', 'secret.revoked')),
    policy_version bigint NOT NULL,
    reason text NOT NULL CHECK (reason IN ('activated', 'consume_authorized', 'deadline', 'creator_revoke', 'generation_cut', 'disabled_public', 'pending_abandoned'))
);
CREATE INDEX events_history ON audit.events(occurred_at DESC, event_id DESC);
