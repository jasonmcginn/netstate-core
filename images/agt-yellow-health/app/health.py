"""agt-yellow-health: Yellow's Health Checker.

On a timer it connects to each service the firewall lets it reach (HEALTH_CHECKS,
built from its allow rules by Deploy-Core) and records whether it answered and how
fast. It raises a finding when a service that should be up stops answering (after a
short confirm, so a blip doesn't cry wolf) and a note when it comes back. It connects
and closes; it never changes a host. Findings go to the shared findings store so the
console and the Audit Logger pick them up, and Triage rates a down service into an
incident like any other finding.
"""
import json
import os
import time

from . import checks, findings, probe

AGENT = "agt-yellow-health"
INTERVAL = int(os.environ.get("HEALTH_INTERVAL", "30"))
CONFIRM = int(os.environ.get("HEALTH_CONFIRM", "2"))      # consecutive fails before "down"
TIMEOUT = float(os.environ.get("HEALTH_TIMEOUT", "3"))
CHECKS = os.environ.get("HEALTH_CHECKS", "")              # name=ip:kind:detail;... from Deploy-Core
FINDINGS_FILE = os.environ.get("HEALTH_FINDINGS", f"/findings/{AGENT}.jsonl")
STATE_FILE = os.environ.get("HEALTH_STATE", "/state/health.json")


def log(msg):
    print(f"[{AGENT}] {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} {msg}", flush=True)


def load_state():
    try:
        with open(STATE_FILE, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def save_state(state):
    os.makedirs(os.path.dirname(STATE_FILE), exist_ok=True)
    tmp = STATE_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(state, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, STATE_FILE)


def _finding(category, severity, chk, summary, extra):
    ev = {"host": chk["name"], "ip": chk["ip"], "kind": chk["kind"],
          "port": chk["port"], "service": chk["service"]}
    ev.update(extra)
    key = f"{chk['name']}|{category}|{chk['port'] or chk['kind']}|{int(time.time())}"
    return {
        "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "agent": AGENT, "category": category, "severity": severity,
        "src": chk["ip"], "host": chk["name"], "service": chk["service"],
        "summary": summary, "evidence": ev, "key": key,
    }


def run_once(active, state):
    for chk in active:
        up, latency = probe.tcp_check(chk["ip"], chk["port"], TIMEOUT)
        st = state.setdefault(chk["id"], {"status": "unknown", "fails": 0})
        where = f"{chk['service']} on {chk['name']} ({chk['ip']}:{chk['port']})"
        if up:
            st["fails"] = 0
            if st["status"] == "down":
                findings.append(FINDINGS_FILE, _finding(
                    "service-recovered", "low", chk,
                    f"{where} is answering again ({latency} ms).", {"latency_ms": latency}))
                log(f"recovered: {where} ({latency} ms)")
            st["status"] = "up"
            st["latency_ms"] = latency
        else:
            st["fails"] = st.get("fails", 0) + 1
            if st["fails"] >= CONFIRM and st["status"] != "down":
                findings.append(FINDINGS_FILE, _finding(
                    "service-down", "high", chk,
                    f"{where} is not answering (failed {st['fails']} checks in a row).",
                    {"latency_ms": None, "fails": st["fails"]}))
                log(f"DOWN: {where} after {st['fails']} fails")
                st["status"] = "down"


def main():
    active = checks.parse(CHECKS)
    tcp = [c for c in active if c["kind"] == "tcp"]
    skipped = [c for c in active if c["kind"] != "tcp"]
    log(f"starting; interval={INTERVAL}s, confirm={CONFIRM}; "
        f"checking {', '.join(c['id'] for c in tcp) or '(none)'}")
    if skipped:
        log(f"not run in v1 (needs ICMP): {', '.join(c['id'] for c in skipped)}")
    state = load_state()
    while True:
        try:
            run_once(tcp, state)
            save_state(state)
        except Exception as e:  # noqa: BLE001
            log(f"cycle error ({e.__class__.__name__}: {e}); retrying")
        time.sleep(INTERVAL)


if __name__ == "__main__":
    main()
