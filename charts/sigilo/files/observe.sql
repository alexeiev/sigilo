\set ON_ERROR_STOP on
BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL TIME ZONE 'UTC';
WITH observed AS MATERIALIZED (
  SELECT generation::text AS generation, pg_postmaster_start_time() AS started,
         (pg_control_system()).system_identifier::text AS system_id,
         (pg_control_checkpoint()).timeline_id AS timeline,
         pg_current_wal_flush_lsn() AS lsn, clock_timestamp() AS sample
  FROM control.system_state
  WHERE singleton AND generation = :'generation'::uuid
    AND NOT pg_is_in_recovery()
    AND current_setting('fsync') = 'on'
    AND current_setting('synchronous_commit') = 'on'
    AND current_setting('synchronous_standby_names') = ''
), previous AS (
  SELECT :'witness'::jsonb AS value
), evaluated AS (
  SELECT o.*, p.value AS old, a.anchors,
         COALESCE(p.value->>'generation' = o.generation
           AND p.value->>'system_id' = o.system_id
           AND (p.value->>'timeline')::integer = o.timeline
           AND (p.value->>'lsn')::pg_lsn <= o.lsn
           AND (p.value->>'sample')::timestamptz <= o.sample, false) AS db_continues,
         a.matches
  FROM observed o CROSS JOIN previous p
  CROSS JOIN LATERAL control.sno_lease_audit(COALESCE(p.value->'anchors','[]'::jsonb)) a
)
SELECT CASE
         WHEN db_continues AND (old->>'started')::timestamptz = started THEN 'same-primary'
         WHEN db_continues AND matches AND jsonb_typeof(old->'anchors') = 'array'
           AND (jsonb_array_length(old->'anchors') > 0 OR :'allow_empty'::boolean)
           AND (old->>'started')::timestamptz < started THEN 'continuous-restart'
         ELSE 'needs-approval'
       END,
       (started = :'approved_started'::timestamptz)::text,
       replace(encode(convert_to(jsonb_build_object(
         'generation', generation, 'started', started, 'system_id', system_id,
         'timeline', timeline, 'lsn', lsn, 'sample', sample, 'anchors', anchors
       )::text,'UTF8'),'base64'), chr(10), ''),
       replace(encode(convert_to(jsonb_build_object(
         'generation', generation, 'primary_started_at', started,
         'not_after', sample + interval '14 minutes'
       )::text,'UTF8'),'base64'), chr(10), '')
FROM evaluated;
COMMIT;
