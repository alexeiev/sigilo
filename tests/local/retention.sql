-- Synthetic audit rows only. One old row per input table is removed.
INSERT INTO audit.events(operation_id, occurred_at, secret_id, kind, policy_version, reason) VALUES
 ('00000000-0000-4000-8000-000000000101', now()-interval '91 days',
  '00000000-0000-4000-8000-000000000102', 'secret.created', 1, 'activated'),
 ('00000000-0000-4000-8000-000000000103', now()-interval '89 days',
  '00000000-0000-4000-8000-000000000104', 'secret.created', 1, 'activated');
INSERT INTO audit.auth_events(event_id, occurred_at, provider_id, event_type) VALUES
 ('00000000-0000-4000-8000-000000000105', now()-interval '91 days', 'kc', 'auth.login_denied');
INSERT INTO audit.management_events(event_id, occurred_at, principal_id, event_type) VALUES
 ('00000000-0000-4000-8000-000000000106', now()-interval '91 days',
 '00000000-0000-4000-8000-000000000006', 'policy.updated');
INSERT INTO audit.retention_runs(run_id, occurred_at, cutoff, lifecycle_events, auth_events, management_events, retention_runs) VALUES
 ('00000000-0000-4000-8000-000000000107', now()-interval '91 days', now()-interval '180 days', 1, 0, 0, 0);
