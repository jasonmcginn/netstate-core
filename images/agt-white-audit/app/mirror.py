"""The mirror: watch the findings and incidents stores and copy every new record
into the audit log as a compact entry, so the audit log is one chronological,
tamper-evident record of everything the agents have surfaced.

Each source record is mirrored once. We remember what we have mirrored by its own
hash (findings and incidents are themselves hash-chained), kept in this agent's
state, so a restart doesn't double-write.
"""
import json
import os
import time

from . import chain

FINDINGS_DIR = os.environ.get("AUDIT_FINDINGS", "/findings")
INCIDENTS_FILE = os.environ.get("AUDIT_INCIDENTS", "/incidents/incidents.jsonl")
PROPOSALS_FILE = os.environ.get("AUDIT_PROPOSALS", "/proposals/proposals.jsonl")
AUDIT_FILE = os.environ.get("AUDIT_FILE", "/audit/audit.jsonl")
STATE_FILE = os.environ.get("AUDIT_STATE", "/state/audit.json")


def _load_seen():
    try:
        with open(STATE_FILE, encoding="utf-8") as f:
            return set(json.load(f).get("mirrored", []))
    except (OSError, ValueError):
        return set()


def _save_seen(seen):
    os.makedirs(os.path.dirname(STATE_FILE), exist_ok=True)
    keep = list(seen)[-20000:]
    tmp = STATE_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({"mirrored": keep}, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, STATE_FILE)


def _entry_for(kind, rec):
    """Compact audit entry for a finding or an incident."""
    return {
        "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "actor": rec.get("agent", "unknown"),
        "action": f"{kind}.raised",
        "severity": rec.get("severity", ""),
        "ref": rec.get("key", ""),
        "src": rec.get("src", ""),
        "summary": rec.get("summary", ""),
        "source_time": rec.get("time", ""),
    }


def sweep(seen):
    """One pass: append an audit entry for each not-yet-seen finding/incident."""
    added = 0
    sources = []
    try:
        for name in sorted(os.listdir(FINDINGS_DIR)):
            if name.endswith(".jsonl"):
                sources.append(("finding", os.path.join(FINDINGS_DIR, name)))
    except OSError:
        pass
    sources.append(("incident", INCIDENTS_FILE))
    sources.append(("proposal", PROPOSALS_FILE))

    for kind, path in sources:
        for rec in chain.read_all(path):
            h = rec.get("hash")
            if not h or h in seen:
                continue
            chain.append(AUDIT_FILE, _entry_for(kind, rec))
            seen.add(h)
            added += 1
    return added


def run(interval, log):
    seen = _load_seen()
    log(f"mirror watching findings + incidents; {len(seen)} records already recorded")
    # Record that the logger started, so the trail shows restarts.
    chain.append(AUDIT_FILE, {
        "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "actor": "agt-white-audit", "action": "audit.started",
        "severity": "", "ref": "", "src": "", "summary": "Audit Logger started",
        "source_time": "",
    })
    while True:
        try:
            if sweep(seen):
                _save_seen(seen)
        except Exception as e:  # noqa: BLE001
            log(f"mirror error ({e.__class__.__name__}: {e}); retrying")
        time.sleep(interval)
