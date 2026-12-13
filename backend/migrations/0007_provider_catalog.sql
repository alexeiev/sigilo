ALTER TABLE iam.provider_settings
    ADD COLUMN connection jsonb CHECK (connection IS NULL OR jsonb_typeof(connection) = 'object'),
    ADD COLUMN deleted boolean NOT NULL DEFAULT false CHECK (NOT deleted OR NOT enabled);

ALTER TABLE audit.auth_events DROP CONSTRAINT auth_events_event_type_check,
    ADD CONSTRAINT auth_events_event_type_check CHECK (event_type IN (
        'auth.login_succeeded', 'auth.login_denied', 'auth.logout',
        'auth.provider_enabled', 'auth.provider_disabled', 'auth.provider_test_succeeded',
        'auth.provider_created', 'auth.provider_updated', 'auth.provider_deleted'
    ));
