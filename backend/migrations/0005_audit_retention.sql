CREATE TABLE audit.retention_runs (
    run_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    occurred_at timestamptz NOT NULL,
    cutoff timestamptz NOT NULL,
    lifecycle_events integer NOT NULL,
    auth_events integer NOT NULL,
    management_events integer NOT NULL,
    retention_runs integer NOT NULL
);
CREATE INDEX retention_runs_history ON audit.retention_runs(occurred_at, run_id);

CREATE FUNCTION audit.purge_expired()
RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
    retention_days integer;
    observed timestamptz;
    cutoff_at timestamptz;
    lifecycle_count integer;
    auth_count integer;
    management_count integer;
    retention_count integer;
    total integer;
BEGIN
    IF NOT pg_try_advisory_xact_lock(915500317) THEN
        RETURN 0;
    END IF;
    -- The same shared locks as audit readers pin policy and generation for this batch.
    SELECT audit_retention_days INTO STRICT retention_days FROM control.lock_api_policy();
    observed := clock_timestamp();
    cutoff_at := observed - make_interval(days => retention_days);

    DELETE FROM audit.events AS e USING (
        SELECT event_id FROM audit.events WHERE occurred_at < cutoff_at
        ORDER BY occurred_at, event_id LIMIT 500 FOR UPDATE SKIP LOCKED
    ) AS expired WHERE e.event_id = expired.event_id;
    GET DIAGNOSTICS lifecycle_count = ROW_COUNT;

    DELETE FROM audit.auth_events AS e USING (
        SELECT event_id FROM audit.auth_events WHERE occurred_at < cutoff_at
        ORDER BY occurred_at, event_id LIMIT 500 FOR UPDATE SKIP LOCKED
    ) AS expired WHERE e.event_id = expired.event_id;
    GET DIAGNOSTICS auth_count = ROW_COUNT;

    DELETE FROM audit.management_events AS e USING (
        SELECT event_id FROM audit.management_events WHERE occurred_at < cutoff_at
        ORDER BY occurred_at, event_id LIMIT 500 FOR UPDATE SKIP LOCKED
    ) AS expired WHERE e.event_id = expired.event_id;
    GET DIAGNOSTICS management_count = ROW_COUNT;

    DELETE FROM audit.retention_runs AS r USING (
        SELECT run_id FROM audit.retention_runs WHERE occurred_at < cutoff_at
        ORDER BY occurred_at, run_id LIMIT 500 FOR UPDATE SKIP LOCKED
    ) AS expired WHERE r.run_id = expired.run_id;
    GET DIAGNOSTICS retention_count = ROW_COUNT;

    total := lifecycle_count + auth_count + management_count + retention_count;
    IF total > 0 THEN
        INSERT INTO audit.retention_runs VALUES (
            gen_random_uuid(), observed, cutoff_at, lifecycle_count, auth_count, management_count, retention_count
        );
    END IF;
    RETURN total;
END;
$$;
REVOKE ALL ON FUNCTION audit.purge_expired() FROM PUBLIC;
