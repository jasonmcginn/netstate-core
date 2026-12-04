"""Append-only, hash-chained record store (the proposals log). Same integrity
contract as the findings, incidents and audit logs: each record carries the
previous record's hash, so a change breaks the chain and shows where.

A proposal is never edited after it is written. A decision on it (approve, reject,
mark done) is a separate record added later by the Approvals flow, so the proposal
itself stays immutable.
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


def read_all(path, max_bytes=262144):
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
