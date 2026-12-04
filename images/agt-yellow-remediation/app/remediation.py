"""agt-yellow-remediation: Yellow's Remediation Proposer.

For each incident routed to Yellow it finds the runbook that covers the incident's
category (runbooks.py, reading CORE_CONFIG_ROOT/runbooks), fills the runbook's steps
from the incident (the `{src}` and similar placeholders), and writes one **proposal**:
the exact steps, each with its undo, UNRUN. It proposes once per incident; it never
runs anything. A person approves and runs it (Framework Spec 4.5).

Get-Runbook is local to the Proposer for now; it moves to a shared core-mcp-runbooks
server when a second agent needs runbooks. The proposal's contract does not change.
"""
import json
import os
import time

from . import runbooks, store

AGENT = "agt-yellow-remediation"
INTERVAL = int(os.environ.get("REMEDIATION_INTERVAL", "10"))
INCIDENTS_FILE = os.environ.get("REMEDIATION_INCIDENTS", "/incidents/incidents.jsonl")
PROPOSALS_FILE = os.environ.get("REMEDIATION_PROPOSALS", "/proposals/proposals.jsonl")
STATE_FILE = os.environ.get("REMEDIATION_STATE", "/state/remediation.json")
# Only propose for incidents Triage routed to Yellow.
ROUTE = os.environ.get("REMEDIATION_ROUTE", "yellow")


def log(msg):
    print(f"[{AGENT}] {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} {msg}", flush=True)


def load_seen():
    try:
        with open(STATE_FILE, encoding="utf-8") as f:
            return set(json.load(f).get("proposed", []))
    except (OSError, ValueError):
        return set()


def save_seen(seen):
    os.makedirs(os.path.dirname(STATE_FILE), exist_ok=True)
    tmp = STATE_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({"proposed": list(seen)[-10000:]}, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, STATE_FILE)


def _reversible(steps):
    """True if every step that changes something carries a real undo (not blank,
    not just a comment). A proposal with an un-undoable change is flagged 'no undo'."""
    for st in steps:
        if not st.get("changes"):
            continue
        undo = (st.get("undo") or "").strip()
        if not undo or undo.lstrip().startswith("#") or undo.lstrip().startswith("("):
            return False
    return True


def build_proposal(incident, runbook):
    """Fill a runbook from an incident into an unrun proposal. Nothing here runs."""
    values = {
        "src": incident.get("src", ""),
        "severity": incident.get("severity", ""),
        "category": incident.get("category", ""),
        # exposure incidents carry the host and the specific ports to close
        "host": incident.get("host", "") or incident.get("src", ""),
        "ip": incident.get("src", ""),
        "ports": incident.get("ports", ""),
        # service-health incidents carry the service that is down
        "service": incident.get("service", ""),
    }
    steps = runbooks.fill(runbook, values)
    return {
        "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "agent": AGENT,
        "incident_ref": incident.get("hash", ""),
        "incident_key": incident.get("key", ""),
        "src": incident.get("src", ""),
        "severity": incident.get("severity", ""),
        "category": incident.get("category", ""),
        "runbook": runbook.get("id", ""),
        "runbook_title": runbook.get("title", ""),
        "summary": f"Proposed fix for {incident.get('category', 'incident')} from {incident.get('src', '?')}: {runbook.get('title', '')}",
        "steps": steps,
        "reversible": _reversible(steps),
        "status": "proposed",       # immutable; a decision on it is recorded separately
        "key": incident.get("hash", ""),
    }


def run_once(seen):
    raised = 0
    for incident in store.read_all(INCIDENTS_FILE):
        ref = incident.get("hash")
        if not ref or ref in seen:
            continue
        if ROUTE not in (incident.get("route") or []):
            seen.add(ref)               # not ours; remember so we don't re-check
            continue
        runbook = runbooks.match(incident.get("category", ""))
        if not runbook:
            log(f"no runbook for category '{incident.get('category')}'; skipping {incident.get('src')}")
            seen.add(ref)
            continue
        proposal = build_proposal(incident, runbook)
        store.append(PROPOSALS_FILE, proposal)
        seen.add(ref)
        raised += 1
        undo = "reversible" if proposal["reversible"] else "NO UNDO"
        log(f"proposal for {incident.get('severity')} {incident.get('category')} from {incident.get('src')} "
            f"using '{runbook.get('id')}' ({len(proposal['steps'])} steps, {undo}, unrun)")
    return raised


def main():
    log(f"starting; route={ROUTE}, interval={INTERVAL}s, runbooks={runbooks.RUNBOOKS_DIR}")
    # The runbooks are a read-only config mount; if it's empty we still run and wait.
    rb = runbooks.load_all()
    log(f"{len(rb)} runbook(s) loaded: {', '.join(sorted(rb)) or 'none yet'}")
    seen = load_seen()
    log(f"resuming; {len(seen)} incidents already considered")
    while True:
        try:
            if run_once(seen):
                save_seen(seen)
        except Exception as e:  # noqa: BLE001
            log(f"cycle error ({e.__class__.__name__}: {e}); retrying")
        time.sleep(INTERVAL)


if __name__ == "__main__":
    main()
