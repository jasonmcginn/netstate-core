"""agt-blue-triage: Blue's Triage.

Every few seconds it reads the recent findings and does two things. For the Monitor's
scan-style findings it asks core-mcp-logs for the current firewall-drop and
auth-failure summaries, correlates them by source, and raises one rated incident per
source per window. For Red's leaking-port findings it assesses the exposure (danger if
abused vs. risk of being abused) and raises one rated 'exposure' incident per leaking
set. It writes incidents; it never acts. It raises a fresh incident only when
something is new in the window or its severity has gone up, so a steady problem
becomes one rated incident, not a stream.
"""
import json
import os
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

from . import correlate, exposure, health, store

AGENT = "agt-blue-triage"
MCP = os.environ.get("CORE_MCP_LOGS", "http://core-mcp-logs:8000")
INTERVAL = int(os.environ.get("TRIAGE_INTERVAL", "10"))
WINDOW = int(os.environ.get("TRIAGE_WINDOW", "600"))          # correlation window, seconds
FINDINGS_DIR = os.environ.get("TRIAGE_FINDINGS", "/findings")
INCIDENTS_FILE = os.environ.get("TRIAGE_INCIDENTS", "/incidents/incidents.jsonl")
STATE_FILE = os.environ.get("TRIAGE_STATE", "/state/triage.json")


def log(msg):
    print(f"[{AGENT}] {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} {msg}", flush=True)


def call_mcp(function, args=None):
    req = urllib.request.Request(
        MCP + "/call",
        data=json.dumps({"function": function, "args": args or {}}).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as r:
        body = json.loads(r.read())
    if not body.get("ok"):
        raise RuntimeError(body.get("error", "call failed"))
    return body["result"]


def wait_for_mcp():
    for _ in range(60):
        try:
            with urllib.request.urlopen(MCP + "/health", timeout=3) as r:
                if json.loads(r.read()).get("ok"):
                    return True
        except (urllib.error.URLError, OSError, ValueError):
            pass
        time.sleep(2)
    return False


def load_state():
    try:
        with open(STATE_FILE, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {"raised": {}, "exposure": {}, "health": {}}


def save_state(state):
    os.makedirs(os.path.dirname(STATE_FILE), exist_ok=True)
    tmp = STATE_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(state, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, STATE_FILE)


def _parse_time(s):
    try:
        return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
    except (ValueError, TypeError):
        return 0.0


# Triage has two paths. The scan correlator (correlate.py) groups the Monitor's
# scan-style findings by source and rates each source. The exposure assessor
# (exposure.py) takes Red's leaking-port findings one at a time and rates danger vs
# risk. Each path writes incidents; neither acts. These are the scan path's
# categories; leaking-port goes to the exposure path, other Red findings
# (baseline-pending, port-closed, host-down) are surfaced in the console, not triaged.
SCAN_CATEGORIES = {"port-scan", "host-sweep", "repeated-drops"}


def _recent_records(now):
    """Every finding from the last WINDOW seconds, across all agents' findings files."""
    out = []
    try:
        files = [f for f in os.listdir(FINDINGS_DIR) if f.endswith(".jsonl")]
    except OSError:
        files = []
    for name in files:
        for rec in store.read_all(os.path.join(FINDINGS_DIR, name)):
            if now - _parse_time(rec.get("time", "")) <= WINDOW:
                out.append(rec)
    return out


def recent_findings(records):
    """The Monitor's scan-style findings, grouped: src -> set of categories."""
    by_src = {}
    for rec in records:
        if rec.get("category") not in SCAN_CATEGORIES:
            continue
        src = rec.get("src")
        if src:
            by_src.setdefault(src, set()).add(rec.get("category", ""))
    return by_src


def _latest_by_key(records, category):
    """Findings of one category, newest kept per finding key."""
    latest = {}
    for rec in records:
        if rec.get("category") != category:
            continue
        key = rec.get("key", "")
        if key and (key not in latest or rec.get("time", "") >= latest[key].get("time", "")):
            latest[key] = rec
    return list(latest.values())


def exposure_findings(records):
    """Red's leaking-port findings, newest per finding key."""
    return _latest_by_key(records, "leaking-port")


def health_findings(records):
    """The Health Checker's service-down findings, newest per finding key."""
    return _latest_by_key(records, "service-down")


def run_exposure(state, records):
    """Turn Red's leaking-port findings into rated exposure incidents. One incident
    per leaking set (finding key), re-raised only if its severity has gone up."""
    raised = 0
    for finding in exposure_findings(records):
        body = exposure.assess(finding)
        if not body:
            continue
        key = body["evidence"].get("from_finding") or finding.get("key", "")
        prev_sev = state["exposure"].get(key)
        if prev_sev is not None and exposure.severity_rank(body["severity"]) <= exposure.severity_rank(prev_sev):
            continue
        record = {
            "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "agent": AGENT, "src": finding.get("src", ""),
            "host": body["host"], "ports": body["ports"],
            "category": body["category"], "severity": body["severity"],
            "summary": body["summary"], "evidence": body["evidence"],
            "route": body["route"], "key": key,
        }
        store.append(INCIDENTS_FILE, record)
        state["exposure"][key] = body["severity"]
        raised += 1
        log(f"incident [{body['severity']}] exposure on {body['host']} ({finding.get('src')}) "
            f"ports {body['ports']} -> {', '.join(body['route'])}")
    return raised


def run_health(state, records):
    """Turn the Health Checker's service-down findings into rated service-health
    incidents, one per finding (which already carries one per outage), routed to Yellow."""
    raised = 0
    for finding in health_findings(records):
        body = health.assess(finding)
        if not body:
            continue
        key = body["evidence"].get("from_finding") or finding.get("key", "")
        if key in state["health"]:
            continue
        record = {
            "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "agent": AGENT, "src": finding.get("src", ""),
            "host": body["host"], "service": body["service"], "port": body["port"],
            "category": body["category"], "severity": body["severity"],
            "summary": body["summary"], "evidence": body["evidence"],
            "route": body["route"], "key": key,
        }
        store.append(INCIDENTS_FILE, record)
        state["health"][key] = body["severity"]
        raised += 1
        log(f"incident [{body['severity']}] service-health {body['service']} on {body['host']} "
            f"({finding.get('src')}) -> {', '.join(body['route'])}")
    return raised


def run_once(state):
    now = time.time()
    bucket = int(now // WINDOW)
    records = _recent_records(now)
    by_src = recent_findings(records)
    raised = run_exposure(state, records) + run_health(state, records)
    try:
        fw = {r["src"]: r for r in call_mcp("Get-FirewallDrops").get("sources", [])}
    except Exception:  # noqa: BLE001
        fw = {}
    try:
        auth = {r["src"]: r for r in call_mcp("Find-AuthFailures").get("sources", [])}
    except Exception:  # noqa: BLE001
        auth = {}

    # Consider every source that has a finding or a failed login (fw drops alone,
    # without a finding, are already the Monitor's job to surface first).
    sources = set(by_src) | set(auth)
    for src in sorted(sources):
        body = correlate.correlate(src, by_src.get(src, set()), fw.get(src), auth.get(src))
        if not body:
            continue
        key = f"{src}|{bucket}"
        prev_sev = state["raised"].get(key)
        if prev_sev is not None and correlate.severity_rank(body["severity"]) <= correlate.severity_rank(prev_sev):
            continue  # already raised this window at the same or higher severity
        record = {
            "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "agent": AGENT, "src": src,
            "category": body["category"], "severity": body["severity"],
            "summary": body["summary"], "evidence": body["evidence"],
            "route": body["route"], "key": key,
        }
        store.append(INCIDENTS_FILE, record)
        state["raised"][key] = body["severity"]
        raised += 1
        log(f"incident [{body['severity']}] {body['category']} from {src} -> {', '.join(body['route'])}: {body['summary']}")
    return raised


def main():
    log(f"starting; window={WINDOW}s, interval={INTERVAL}s, mcp={MCP}")
    if not wait_for_mcp():
        log("core-mcp-logs never answered; exiting so Docker restarts me")
        raise SystemExit(1)
    state = load_state()
    state.setdefault("raised", {})
    state.setdefault("exposure", {})
    state.setdefault("health", {})
    log(f"resuming; {len(state['raised'])} scan, {len(state['exposure'])} exposure, "
        f"{len(state['health'])} health key(s) remembered")
    while True:
        try:
            if run_once(state):
                save_state(state)
            # keep the remembered-keys maps from growing without bound
            if len(state["raised"]) > 5000:
                state["raised"] = dict(list(state["raised"].items())[-2000:])
            if len(state["exposure"]) > 5000:
                state["exposure"] = dict(list(state["exposure"].items())[-2000:])
            if len(state["health"]) > 5000:
                state["health"] = dict(list(state["health"].items())[-2000:])
        except Exception as e:  # noqa: BLE001
            log(f"cycle error ({e.__class__.__name__}: {e}); retrying")
        time.sleep(INTERVAL)


if __name__ == "__main__":
    main()
