#!/bin/sh
set -eu
candidate=/run/sigilo-lease/candidate
lease=/run/sigilo-lease-runtime/lease.json
child=

stop_child() {
    if [ -n "$child" ]; then
        kill -TERM "$child" 2>/dev/null || true
        ( sleep 8; kill -KILL "$child" 2>/dev/null || true ) &
        watchdog=$!
        wait "$child" || true
        kill "$watchdog" 2>/dev/null || true
        wait "$watchdog" 2>/dev/null || true
        child=
    fi
}
trap 'stop_child; exit 0' TERM INT

while :; do
    while [ ! -s "$candidate" ] || [ "$(cat "$candidate")" = '{}' ]; do sleep 2; done
    cp "$candidate" "$lease"
    "$@" &
    child=$!
    snapshot=$(sha256sum "$lease")
    while kill -0 "$child" 2>/dev/null; do
        digest=$(sha256sum "$candidate" 2>/dev/null || true)
        if [ "${snapshot%% *}" != "${digest%% *}" ]; then
            stop_child
            break
        fi
        sleep 2
    done
    if [ -n "$child" ]; then
        wait "$child" || exit $?
        exit 0
    fi
done
