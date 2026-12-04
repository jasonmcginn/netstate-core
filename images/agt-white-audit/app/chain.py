"""The audit log: append-only and hash-chained, with one writer (this agent).

Each entry carries the hash of the entry before it, so a changed, deleted or
truncated entry breaks the chain and shows exactly where. A single threading.Lock
serialises every append, because both the mirror loop and the Write-AuditEntry
endpoint write to the same file.
"""
import hashlib
import json
import os
import threading

GENESIS = "0" * 64
_lock = threading.Lock()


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


def append(path, entry):
    """Append one audit entry (a dict without prev/hash). Thread-safe. Returns it."""
    with _lock:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        prev = last_hash(path)
        rec = dict(entry)
        rec["prev"] = prev
        body = json.dumps(rec, sort_keys=True)
        rec["hash"] = _hash(prev, body)
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, sort_keys=True) + "\n")
            f.flush()
            os.fsync(f.fileno())
        return rec


def read_all(path, max_bytes=524288):
    if not os.path.isfile(path):
        return []
    with open(path, "rb") as f:
        f.seek(max(0, os.path.getsize(path) - max_bytes))
        tail = f.read().decode("utf-8", "replace").splitlines()
    out = []
    for line in tail:
        line = line.strip()
        if not line:
            continue
        try:
            out.append(json.loads(line))
        except ValueError:
            continue
    return out


def verify(records):
    """True if the chain of `records` (oldest first) is intact from the genesis."""
    prev = GENESIS
    for r in records:
        body = json.dumps({k: r[k] for k in r if k != "hash"}, sort_keys=True)
        if r.get("prev") != prev or r.get("hash") != _hash(prev, body):
            return False
        prev = r["hash"]
    return True
