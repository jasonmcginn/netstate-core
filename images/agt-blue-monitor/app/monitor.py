"""agt-blue-monitor: Blue's Monitor.

Every few seconds it asks core-mcp-logs for new firewall events since where it
last stopped, runs the detection rules, and raises any new findings. It keeps its
cursor on disk, so a restart carries on from where it left off (Framework Spec 2.9:
nothing is skipped or reviewed twice). It can only raise findings; it never acts.
"""
import json
import os
import time
import urllib.error
import urllib.request

from . import findings, rules

AGENT = "agt-blue-monitor"
MCP = os.environ.get("CORE_MCP_LOGS", "http://core-mcp-logs:8000")
SOURCE = os.environ.get("MONITOR_SOURCE", "fw")
INTERVAL = int(os.environ.get("MONITOR_INTERVAL", "5"))
STATE_FILE = os.environ.get("MONITOR_STATE", "/state/cursor.json")
FINDINGS_FILE = os.environ.get("MONITOR_FINDINGS", f"/findings/{AGENT}.jsonl")


def log(msg):
    print(f"[{AGENT}] {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} {msg}", flush=True)


def load_cursor():
    try:
        with open(STATE_FILE, encoding="utf-8") as f:
            return int(json.load(f).get(SOURCE, 0))
    except (OSError, ValueError, KeyError):
        return 0


def save_cursor(cursor):
    os.makedirs(os.path.dirname(STATE_FILE), exist_ok=True)
    data = {}
    try:
        with open(STATE_FILE, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        data = {}
    data[SOURCE] = int(cursor)
    tmp = STATE_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, STATE_FILE)  # atomic: a crash mid-write keeps the old cursor


def call_mcp(function, args):
    req = urllib.request.Request(
        MCP + "/call",
        data=json.dumps({"function": function, "args": args}).encode(),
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
                    log(f"core-mcp-logs is up at {MCP}")
                    return True
        except (urllib.error.URLError, OSError, ValueError):
            pass
        time.sleep(2)
    return False


def run_once(cursor, seen):
    result = call_mcp("Get-NewEvents", {"source": SOURCE, "cursor": cursor})
    events = result.get("events", [])
    new_cursor = int(result.get("cursor", cursor))
    raised = 0
    if events:
        for f in rules.detect(events):
            if f["key"] in seen:
                continue             # already raised this pattern in this window
            rec = findings.append(FINDINGS_FILE, AGENT, f)
            seen.add(f["key"])
            raised += 1
            log(f"finding [{rec['severity']}] {rec['category']} from {rec['src']}: {rec['summary']}")
    return new_cursor, raised, len(events)


def main():
    log(f"starting; source={SOURCE}, interval={INTERVAL}s, mcp={MCP}")
    if not wait_for_mcp():
        log("core-mcp-logs never answered; exiting so Docker restarts me")
        raise SystemExit(1)
    cursor = load_cursor()
    seen = findings.recent_keys(FINDINGS_FILE)
    log(f"resuming at cursor {cursor}; {len(seen)} recent finding keys loaded")
    while True:
        try:
            cursor, raised, n = run_once(cursor, seen)
            save_cursor(cursor)
            if len(seen) > 2000:
                seen = findings.recent_keys(FINDINGS_FILE)
        except Exception as e:  # noqa: BLE001 - never die on one bad cycle
            log(f"cycle error ({e.__class__.__name__}: {e}); retrying")
        time.sleep(INTERVAL)


if __name__ == "__main__":
    main()
