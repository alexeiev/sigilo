CREATE TABLE iam.principal_roles (
    principal_id uuid NOT NULL REFERENCES iam.principals(id),
    role text NOT NULL CHECK (role IN ('User', 'Automation', 'Auditor', 'Admin')),
    PRIMARY KEY (principal_id, role)
);

-- Project metadata without the capability digest or access to the volatile store.
CREATE VIEW lifecycle.management_metadata WITH (security_barrier = true) AS
SELECT id, creator_id, generation, state, access_policy, public_epoch, policy_version,
       created_at, expires_at, terminal_at
FROM lifecycle.secret_metadata
WHERE activated_at IS NOT NULL;

CREATE TABLE audit.auth_events (
    event_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    principal_id uuid REFERENCES iam.principals(id),
    provider_id text NOT NULL CHECK (provider_id ~ '^[a-z][a-z0-9-]{0,31}$'),
    event_type text NOT NULL CHECK (event_type IN ('auth.login_succeeded', 'auth.login_denied', 'auth.logout'))
);
CREATE INDEX auth_events_history ON audit.auth_events(occurred_at DESC, event_id DESC);
