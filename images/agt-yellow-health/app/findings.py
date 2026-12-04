"""Red's findings store: append-only, hash-chained, one file for this agent, in the
shared findings folder so the console and the Audit Logger pick them up like any
other finding. Same integrity contract as the other stores.
"""
import hashlib
import json
import os

GENESIS = "0" * 64


def _hash(prev, body):
    return hashlib.sha256((prev + "\n" + body).encode("utf-8")).hexdigest()


def last_hash(path):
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


def append(path, record):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    prev = last_hash(path)
    rec = dict(record)
    rec["prev"] = prev
    body = json.dumps(rec, sort_keys=True)
    rec["hash"] = _hash(prev, body)
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec, sort_keys=True) + "\n")
        f.flush()
        os.fsync(f.fileno())
    return rec


def recent_keys(path, limit=500):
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
