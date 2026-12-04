"""The findings store: append-only, hash-chained, one file per agent.

Each line is a JSON finding carrying the hash of the line before it, so a
changed, deleted or truncated finding breaks the chain and shows where. This is
the same integrity contract the audit log uses (Framework Spec 2.9).
"""
import hashlib
import json
import os
import tempfile
import time

GENESIS = "0" * 64


def _hash(prev, body):
    return hashlib.sha256((prev + "\n" + body).encode("utf-8")).hexdigest()


def last_hash(path):
    """The hash of the final finding, or the genesis value if the file is empty."""
    if not os.path.isfile(path) or os.path.getsize(path) == 0:
        return GENESIS
    with open(path, "rb") as f:
        f.seek(max(0, os.path.getsize(path) - 65536))
        tail = f.read().decode("utf-8", "replace").splitlines()
    for line in reversed(tail):
        line = line.strip()
        if not line:
            continue
        try:
            return json.loads(line)["hash"]
        except (ValueError, KeyError):
            return GENESIS
    return GENESIS


def append(path, agent, finding):
    """Append one finding, chained to the last. Returns the stored record."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    prev = last_hash(path)
    record = {
        "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "agent": agent,
        "category": finding["category"],
        "severity": finding["severity"],
        "src": finding.get("src", ""),
        "summary": finding["summary"],
        "evidence": finding.get("evidence", {}),
        "key": finding.get("key", ""),
        "prev": prev,
    }
    body = json.dumps(record, sort_keys=True)
    record["hash"] = _hash(prev, body)
    line = json.dumps(record, sort_keys=True) + "\n"
    # Append durably: write, flush, fsync.
    with open(path, "a", encoding="utf-8") as f:
        f.write(line)
        f.flush()
        os.fsync(f.fileno())
    return record


def recent_keys(path, limit=500):
    """The `key`s of the most recent findings, for de-duplication."""
    if not os.path.isfile(path):
        return set()
    with open(path, "rb") as f:
        f.seek(max(0, os.path.getsize(path) - 131072))
        tail = f.read().decode("utf-8", "replace").splitlines()
    keys = set()
    for line in tail[-limit:]:
        line = line.strip()
        if not line:
            continue
        try:
            keys.add(json.loads(line)["key"])
        except (ValueError, KeyError):
            continue
    return keys
