"""agt-white-briefer: White's Decision Briefer.

For each of Yellow's proposals it gathers the three things a manager needs to decide,
the incident that caused it, the proposed fix, and the Policy Checker's verdict, and
writes one short **brief** to the briefs store, which the console shows beside the
proposal's Approve / Reject. It reads and asks; it never changes a proposal or acts.
One brief per proposal. Template now (brief.py); a model writes the prose later, held
to the same rule: add no fact that isn't in the inputs.
"""
import json
import os
import time
import urllib.error
import urllib.request

from . import brief, store

AGENT = "agt-white-briefer"
INTERVAL = int(os.environ.get("BRIEFER_INTERVAL", "10"))
POLICY_URL = os.environ.get("CORE_POLICY", "http://agt-white-policy:8000")
PROPOSALS_FILE = os.environ.get("BRIEFER_PROPOSALS", "/proposals/proposals.jsonl")
INCIDENTS_FILE = os.environ.get("BRIEFER_INCIDENTS", "/incidents/incidents.jsonl")
BRIEFS_FILE = os.environ.get("BRIEFER_BRIEFS", "/briefs/briefs.jsonl")
STATE_FILE = os.environ.get("BRIEFER_STATE", "/state/briefer.json")


def log(msg):
    print(f"[{AGENT}] {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} {msg}", flush=True)


def load_seen():
    try:
        with open(STATE_FILE, encoding="utf-8") as f:
            return set(json.load(f).get("briefed", []))
    except (OSError, ValueError):
        return set()


def save_seen(seen):
    os.makedirs(os.path.dirname(STATE_FILE), exist_ok=True)
    tmp = STATE_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({"briefed": list(seen)[-10000:]}, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, STATE_FILE)


def incident_by_ref(ref):
    """The incident whose hash matches ref, or None."""
    if not ref:
        return None
    for rec in store.read_all(INCIDENTS_FILE):
        if rec.get("hash") == ref:
            return rec
    return None


def policy_verdict(ref):
    """Ask the Policy Checker about a proposal; a clear 'not reached' result if it's down."""
    try:
        req = urllib.request.Request(
            POLICY_URL + "/call",
            data=json.dumps({"function": "Test-PolicyCompliance", "args": {"ref": ref}}).encode(),
            headers={"Content-Type": "application/json"}, method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as r:
            body = json.loads(r.read())
        if body.get("ok"):
            res = body["result"]
            res["known"] = True
            return res
    except (urllib.error.URLError, OSError, ValueError):
        pass
    return {"pass": False, "rule": "unreachable", "reason": "Policy Checker not reachable.", "known": False}


def run_once(seen):
    briefed = 0
    for proposal in store.read_all(PROPOSALS_FILE):
        ref = proposal.get("hash")
        if not ref or ref in seen:
            continue
        incident = incident_by_ref(proposal.get("incident_ref", "")) or {}
        policy = policy_verdict(ref)
        if not policy.get("known"):
            # leave it for the next cycle rather than briefing "not checked"
            continue
        body = brief.build(incident, proposal, policy)
        record = {
            "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "agent": AGENT, "proposal_ref": ref,
            "incident_ref": proposal.get("incident_ref", ""),
            "category": body["category"], "severity": body["severity"], "host": body["host"],
            "headline": body["headline"], "lines": body["lines"],
            "bottom_line": body["bottom_line"], "policy_pass": body["policy_pass"],
            "key": ref,
        }
        store.append(BRIEFS_FILE, record)
        seen.add(ref)
        briefed += 1
        log(f"brief for {proposal.get('severity')} {body['category']} on {body['host']} "
            f"({'clear' if body['policy_pass'] else 'blocked'})")
    return briefed


def main():
    log(f"starting; interval={INTERVAL}s, policy={POLICY_URL}")
    seen = load_seen()
    log(f"resuming; {len(seen)} proposal(s) already briefed")
    while True:
        try:
            if run_once(seen):
                save_seen(seen)
        except Exception as e:  # noqa: BLE001
            log(f"cycle error ({e.__class__.__name__}: {e}); retrying")
        time.sleep(INTERVAL)


if __name__ == "__main__":
    main()
