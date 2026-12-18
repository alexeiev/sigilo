#!/usr/bin/env python3
"""Upgrade the existing Sigilo dev lease CronJob in the selected OpenShift cluster."""

import argparse
import copy
import json
from pathlib import Path
import subprocess
import uuid


ROOT = Path(__file__).resolve().parent
LEASE_SQL = ROOT.parents[1] / "charts/sigilo/files"
NAMESPACE = "sigilo-dev"
LEASE = "sigilo-active-lease"
GUARD = "sigilo-dev-primary"
SCRIPTS = "sigilo-dev-lease-scripts"
CRON = "sigilo-dev-lease"


def oc(*args, stdin=None):
    return subprocess.check_output(
        ["oc", "--request-timeout=20s", "-n", NAMESPACE, *args], input=stdin, text=True
    )


def get(kind, name):
    return json.loads(oc("get", kind, name, "-o", "json"))


def patch(kind, name, operations):
    return oc("patch", kind, name, "--type=json", "-p", json.dumps(operations))


def replace_data(name, current, data):
    return patch("configmap", name, [
        {"op": "test", "path": "/metadata/resourceVersion", "value": current["metadata"]["resourceVersion"]},
        {"op": "replace", "path": "/data", "value": data},
    ])


def cron_at_version(current, spec):
    return patch("cronjob", CRON, [
        {"op": "test", "path": "/metadata/resourceVersion", "value": current["metadata"]["resourceVersion"]},
        {"op": "replace", "path": "/spec", "value": spec},
    ])


def approved_identity():
    query = """
SELECT json_build_object('generation', generation::text, 'started', pg_postmaster_start_time()::text)
FROM control.system_state
WHERE singleton AND NOT pg_is_in_recovery() AND current_setting('fsync') = 'on'
  AND current_setting('synchronous_commit') = 'on'
  AND current_setting('synchronous_standby_names') = '';
"""
    return json.loads(oc("exec", "-i", "sigilo-pg-0", "--", "sh", "-ec",
                         'exec psql -XqAt -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB"', stdin=query))


def approve(started, generation):
    identity = approved_identity()
    if identity != {"generation": generation, "started": started}:
        raise SystemExit("The exact PostgreSQL generation and start time must match.")
    current = get("configmap", GUARD)
    replace_data(GUARD, current, {"generation": generation, "primary-started": started,
                                "approval-id": str(uuid.uuid4()), "mode": "active"})


def install():
    cron = get("cronjob", CRON)
    if cron["status"].get("active"):
        raise SystemExit("Retry when the current CronJob execution finishes.")
    guard = get("configmap", GUARD)
    if "approval-id" in guard["data"]:
        raise SystemExit("Automation is already configured.")
    identity = approved_identity()
    if identity != {"generation": guard["data"]["generation"], "started": guard["data"]["primary-started"]}:
        raise SystemExit("Approve the currently running PostgreSQL primary before the first installation.")

    spec = copy.deepcopy(cron["spec"])
    spec["schedule"] = "* * * * *"
    spec["startingDeadlineSeconds"] = 45
    pod = spec["jobTemplate"]["spec"]["template"]["spec"]
    assert pod["serviceAccountName"] == CRON
    assert [c["name"] for c in pod["initContainers"]] == ["postgres-identity"]
    pod["initContainers"][0]["command"] = ["/bin/bash", "/run/scripts/probe.sh"]
    pod["initContainers"][0].pop("args", None)
    pod["initContainers"][0]["volumeMounts"].append(
        {"name": "witness", "mountPath": "/run/witness", "readOnly": True}
    )
    pod["volumes"].append({"name": "witness", "configMap": {"name": LEASE}})
    scripts = {name: (ROOT / name).read_text() for name in ("probe.sh", "renew.sh")}
    scripts["observe.sql"] = (LEASE_SQL / "observe.sql").read_text()

    # Keep the existing renewal path active until the new resources are prepared.
    oc("exec", "-i", "sigilo-pg-0", "--", "sh", "-ec",
       'exec psql -Xq -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB"',
       stdin=(LEASE_SQL / "audit-proof.sql").read_text())
    role = get("role", CRON)
    added = [
        {"apiGroups": [""], "resources": ["configmaps"], "resourceNames": [GUARD], "verbs": ["get"]},
        {"apiGroups": [""], "resources": ["persistentvolumeclaims"], "resourceNames": ["sigilo-postgres"], "verbs": ["get"]},
    ]
    patch("role", CRON, [
        {"op": "test", "path": "/metadata/resourceVersion", "value": role["metadata"]["resourceVersion"]},
        {"op": "replace", "path": "/rules", "value": role["rules"] + [rule for rule in added if rule not in role["rules"]]},
    ])
    versioned_scripts = f"{SCRIPTS}-recovery"
    next(v for v in pod["volumes"] if v["name"] == "scripts")["configMap"]["name"] = versioned_scripts
    oc("apply", "-f", "-", stdin=json.dumps({
        "apiVersion": "v1", "kind": "ConfigMap",
        "metadata": {"name": versioned_scripts, "namespace": NAMESPACE}, "data": scripts,
    }))
    suspended = copy.deepcopy(cron["spec"])
    suspended["suspend"] = True
    cron_at_version(get("cronjob", CRON), suspended)
    try:
        frozen = get("cronjob", CRON)
        if frozen["status"].get("active"):
            raise RuntimeError("The previous renewal is still active; retry.")
        lease = get("configmap", LEASE)
        replace_data(LEASE, lease, {**lease["data"], "checkpoint": "", "pvc-uid": "", "approval-used": ""})
        approve(identity["started"], identity["generation"])
        cron_at_version(get("cronjob", CRON), spec)
    except Exception:
        current = get("cronjob", CRON)
        if current["spec"].get("suspend"):
            cron_at_version(current, cron["spec"])
            replace_data(GUARD, get("configmap", GUARD), guard["data"])
        raise
    print("Installed lease renewal with one-minute observations.")


def restore_hold():
    # The caller runs this before altering storage and checks that no lease is in flight.
    current = get("configmap", GUARD)
    replace_data(GUARD, current, {**current["data"], "mode": "restore-hold"})
    for _ in range(3):
        current = get("configmap", LEASE)
        try:
            replace_data(LEASE, current, {**current["data"], "lease.json": "{}"})
        except subprocess.CalledProcessError:
            continue
        print("Renewal blocked and current lease invalidated. Wait for Gateway and core to become unready before restore.")
        return
    raise SystemExit("Restore hold set, but the current lease could not be invalidated. Do not start the restore.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("install")
    sub.add_parser("restore-hold")
    sub.add_parser("identity")
    approval = sub.add_parser("approve")
    approval.add_argument("--generation", required=True)
    approval.add_argument("--started", required=True)
    args = parser.parse_args()
    if args.action == "install":
        install()
    elif args.action == "restore-hold":
        restore_hold()
    elif args.action == "identity":
        print(json.dumps(approved_identity()))
    else:
        approve(args.started, args.generation)
        print("Primary approved for renewal. The CronJob consumes this approval once.")


if __name__ == "__main__":
    main()
