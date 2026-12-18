-- Install as the owner of the audit tables. The lease role receives proof data only.
BEGIN;
CREATE OR REPLACE FUNCTION control.sno_lease_audit(previous jsonb)
RETURNS TABLE (matches boolean, anchors jsonb)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog SET TimeZone = 'UTC'
AS $$
WITH saved AS (
  SELECT stream, id, digest
  FROM jsonb_to_recordset(previous) AS x(stream text, id uuid, digest text)
), recent AS (
  SELECT 'lifecycle' AS stream, event_id AS id, to_jsonb(e) AS row
  FROM (SELECT * FROM audit.events ORDER BY occurred_at DESC, event_id DESC LIMIT 16) e
  UNION ALL
  SELECT 'auth', event_id, to_jsonb(e)
  FROM (SELECT * FROM audit.auth_events ORDER BY occurred_at DESC, event_id DESC LIMIT 16) e
  UNION ALL
  SELECT 'management', event_id, to_jsonb(e)
  FROM (SELECT * FROM audit.management_events ORDER BY occurred_at DESC, event_id DESC LIMIT 16) e
), checked AS (
  SELECT s.digest, CASE s.stream
    WHEN 'lifecycle' THEN (SELECT to_jsonb(e) FROM audit.events e WHERE e.event_id = s.id)
    WHEN 'auth' THEN (SELECT to_jsonb(e) FROM audit.auth_events e WHERE e.event_id = s.id)
    WHEN 'management' THEN (SELECT to_jsonb(e) FROM audit.management_events e WHERE e.event_id = s.id)
    END AS row
  FROM saved s
)
SELECT NOT EXISTS (
  SELECT FROM checked WHERE digest IS DISTINCT FROM encode(sha256(convert_to(row::text, 'UTF8')), 'hex')
), COALESCE((
  SELECT jsonb_agg(jsonb_build_object('stream',stream,'id',id,
             'digest',encode(sha256(convert_to(row::text, 'UTF8')), 'hex')) ORDER BY stream,id)
  FROM recent
), '[]'::jsonb);
$$;
REVOKE ALL ON FUNCTION control.sno_lease_audit(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION control.sno_lease_audit(jsonb) TO sigilo_lease;
COMMIT;
