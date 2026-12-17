\set ON_ERROR_STOP on
\getenv expected_generation EXPECTED_GENERATION
SELECT json_build_object('generation', s.generation, 'primary_started_at', p.started_at,
                         'not_after', clock_timestamp() + interval '12 minutes')
FROM control.system_state s JOIN control.helm_primary p USING (singleton)
WHERE s.generation = :'expected_generation'::uuid
  AND p.started_at = pg_postmaster_start_time()
  AND NOT pg_is_in_recovery()
  AND current_setting('fsync') = 'on'
  AND current_setting('synchronous_standby_names') = '';
