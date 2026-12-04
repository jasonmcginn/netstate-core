"""The baseline store: what each managed host is accepted to expose.

A baseline is a DECIDED SNAPSHOT (Jason, 2026-10-26): Red records what it observes
as "pending", the manager accepts it in the console (which records the decision in
the audit log), and only then does it become the accepted baseline Red compares
against. Drift from an accepted baseline is what Red raises.

    baseline.json:
      { "<host>": { "ip": ..., "observed": [ports], "accepted": [ports] | null,
                    "accepted_by": ..., "accepted_time": ..., "updated": ... } }
"""
import json
import os
import tempfile
import time

BASELINE_FILE = os.environ.get("RED_BASELINE", "/baseline/baseline.json")


def load():
    try:
        with open(BASELINE_FILE, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def save(data):
    os.makedirs(os.path.dirname(BASELINE_FILE), exist_ok=True)
    tmp = BASELINE_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, sort_keys=True)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, BASELINE_FILE)


def observe(data, host, ip, ports):
    """Record the latest observation for a host (does not change what's accepted)."""
    entry = data.setdefault(host, {"ip": ip, "observed": [], "accepted": None})
    entry["ip"] = ip
    entry["observed"] = list(ports)
    entry["updated"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    return entry


def accept(data, host, by):
    """Promote a host's current observation to its accepted baseline."""
    entry = data.get(host)
    if not entry:
        return None
    entry["accepted"] = list(entry.get("observed", []))
    entry["accepted_by"] = by
    entry["accepted_time"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    return entry
