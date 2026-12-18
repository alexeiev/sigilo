# Sourced only inside run-recovery.sh for the disposable PITR fixture.
pitr_before='00000000-0000-4000-8000-000000000910'
pitr_after='00000000-0000-4000-8000-000000000911'

pitr_sql_file() {
  local container=$1
  shift
  docker exec -i --user postgres "$container" psql -X -U postgres -d sigilo -v ON_ERROR_STOP=1 -qtA "$@"
}

pitr_backup_done() {
  docker exec "$recovery_pg" test -f /run/sigilo/backup-verified
}

pitr_prepare() {
  docker run --rm -d --name "$recovery_pg" --network "$recovery_network" -p 127.0.0.1::5432 \
    --tmpfs /var/lib/postgresql:rw,nosuid,nodev --tmpfs /run/sigilo:rw,nosuid,nodev \
    --mount "type=bind,src=$tmp/standby,dst=/smoke,readonly" \
    --mount "type=volume,src=$pitr_archive,dst=/sigilo-wal,readonly" \
    -e "FIXTURE_PRIMARY=$pg" --entrypoint sh "$pg_image" -ec '
      for file in server.key server.crt ca.crt pg_hba.conf pgpass; do
        install -o postgres -g postgres -m 0600 /smoke/"$file" /run/sigilo/"$file"
      done
      install -d -o postgres -g postgres -m 0700 "$PGDATA"
      gosu postgres pg_basebackup --checkpoint=fast -X stream -D "$PGDATA" \
        -d "host=$FIXTURE_PRIMARY user=sigilo_replica sslmode=verify-full sslrootcert=/run/sigilo/ca.crt passfile=/run/sigilo/pgpass"
      gosu postgres pg_verifybackup "$PGDATA"
      touch /run/sigilo/backup-verified
      timeout 120 sh -c "until test -f /run/sigilo/replay; do sleep 0.1; done"
      gosu postgres touch "$PGDATA/recovery.signal"
      restore=$(printf "cp /sigilo-wal/%%f %%p")
      exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/run/sigilo/server.crt \
        -c ssl_key_file=/run/sigilo/server.key -c hba_file=/run/sigilo/pg_hba.conf \
        -c fsync=on -c synchronous_commit=on -c log_statement=none -c archive_mode=off \
        -c "restore_command=$restore" -c recovery_target_name=sigilo_g5_04 \
        -c recovery_target_timeline=current -c recovery_target_action=promote
    ' >/dev/null
  for ((n=0; n<80; n++)); do
    if pitr_backup_done >/dev/null 2>&1; then break; fi
    sleep 0.25
  done
  pitr_backup_done || { docker logs --tail 10 "$recovery_pg" >&2; return 1; }
  psql -qc "INSERT INTO audit.auth_events(event_id,provider_id,event_type)
    VALUES ('$pitr_before','kc','auth.login_denied')"
  # The proof function is provisioned on the primary and included in continuous WAL.
  psql -qc 'CREATE ROLE sigilo_lease NOLOGIN; GRANT USAGE ON SCHEMA control TO sigilo_lease; GRANT SELECT ON control.system_state TO sigilo_lease; GRANT EXECUTE ON FUNCTION pg_control_system(), pg_control_checkpoint() TO sigilo_lease;'
  pitr_sql_file "$pg" < "$root/charts/sigilo/files/audit-proof.sql"
  pitr_point=$(psql -qtAc "WITH point AS MATERIALIZED (SELECT pg_create_restore_point('sigilo_g5_04') AS lsn)
    SELECT pg_walfile_name(lsn) || ' ' || extract(epoch FROM clock_timestamp()) FROM point")
  read -r pitr_target_wal pitr_target_epoch <<< "$pitr_point"
  [[ "$pitr_target_wal" =~ ^[0-9A-F]{24}$ ]]
}

pitr_fence() {
  psql -qc "INSERT INTO audit.auth_events(event_id,provider_id,event_type)
    VALUES ('$pitr_after','kc','auth.login_denied')"
  pitr_lease_witness=$(pitr_sql_file "$pg" -v allow_empty=false -v witness='{}' -v generation="$(psql -qtAc 'SELECT generation FROM control.system_state WHERE singleton')" \
    -v approved_started="$(psql -qtAc 'SELECT pg_postmaster_start_time()')" \
    < "$root/charts/sigilo/files/observe.sql" | cut -d '|' -f 3)
  [[ -n "$pitr_lease_witness" ]]
  pitr_after_wal=$(psql -qtAc 'SELECT pg_walfile_name(pg_current_wal_insert_lsn())')
  [[ "$pitr_after_wal" =~ ^[0-9A-F]{24}$ ]]
  psql -qtAc 'SELECT pg_switch_wal()' >/dev/null
  wal_archived() {
    docker exec "$recovery_pg" test -s "/sigilo-wal/$pitr_target_wal" &&
      docker exec "$recovery_pg" test -s "/sigilo-wal/$pitr_after_wal"
  }
  wait_for wal_archived

  # Isolate the recovery connection while the old PostgreSQL and HTTP paths still work.
  docker network disconnect "$recovery_network" "$pg"
  [[ "$(psql -qtAc 'SELECT pg_is_in_recovery()')" == f ]]
  pitr_freeze_epoch=$(psql -qtAc 'SELECT extract(epoch FROM clock_timestamp())')
  pitr_freeze_tick=$(python3 -c 'import time; print(time.monotonic())')
  mv "$tmp/core.lease" "$tmp/pitr-previous.lease"
  recovery_check fenced
  recovery_check fenced "$core_port_b"
  # Check that restoring the file cannot unlock a process that observed the fence.
  cp "$tmp/pitr-previous.lease" "$tmp/pitr-reappearance.lease"
  mv "$tmp/pitr-reappearance.lease" "$tmp/core.lease"
  recovery_check fenced
  recovery_check fenced "$core_port_b"
  mv "$tmp/core.lease" "$tmp/pitr-reappearance.lease"
  printf 'G5-04: devolver a lease aos processos fechados manteve a recusa.\n'

  # Confirmation scans uncompressed metadata artifacts inside this disposable lab.
  {
    docker exec "$recovery_pg" sh -ec 'tar -cf - -C "$PGDATA" .'
    docker exec "$recovery_pg" tar -cf - -C /sigilo-wal .
  } | recovery_check archive
}

pitr_replay() {
  mv "$tmp/pitr-previous.lease" "$tmp/core.lease"
  docker exec "$recovery_pg" touch /run/sigilo/replay
  pitr_promoted() { [[ "$(standby_sql 'SELECT pg_is_in_recovery()')" == f ]]; }
  if ! wait_for pitr_promoted; then
    docker logs --tail 20 "$recovery_pg" >&2
    return 1
  fi
  [[ "$(standby_sql "SELECT count(*) FROM audit.auth_events WHERE event_id='$pitr_before'")" == 1 ]]
  [[ "$(standby_sql "SELECT count(*) FROM audit.auth_events WHERE event_id='$pitr_after'")" == 0 ]]
  [[ "$(standby_sql 'SELECT timeline_id FROM pg_control_checkpoint()')" -gt 1 ]]
  local witness observation
  witness=$(python3 -c 'import base64,sys; print(base64.b64decode(sys.argv[1]).decode())' "$pitr_lease_witness")
  observation=$(pitr_sql_file "$recovery_pg" \
    -v allow_empty=false -v witness="$witness" -v generation="$(standby_sql 'SELECT generation FROM control.system_state WHERE singleton')" -v approved_started="$(standby_sql 'SELECT pg_postmaster_start_time()')" \
    < "$root/charts/sigilo/files/observe.sql")
  [[ "$observation" == needs-approval\|true\|* ]]
  printf 'Lease dev: o primário promovido pelo PITR exige aprovação explícita.\n'

  printf 'G5-04: backup validado, WAL arquivado e PITR por ponto nomeado em nova timeline. Evento anterior presente e posterior ausente.\n'
}

pitr_measure() {
  python3 - "$pitr_freeze_tick" "$pitr_target_epoch" "$pitr_freeze_epoch" <<'PY'
from decimal import Decimal
import sys
import time

elapsed = time.monotonic() - float(sys.argv[1])
gap = Decimal(sys.argv[3]) - Decimal(sys.argv[2])
assert gap >= 0
print(f'G5-04: do freeze ao smoke reaberto {elapsed:.3f}s. Janela do ponto recuperado ao freeze {gap:.3f}s no ensaio local.')
PY
}
