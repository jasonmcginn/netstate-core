"""agt-red-emulator: Red's baseline watcher.

On a timer it probes each managed host lightly (which of a small set of ports are
open, and whether it pings), updates its picture of what each host exposes, and:
  - if the host has no accepted baseline yet, raises a "baseline pending" finding and
    waits for the manager to accept it in the console;
  - once a baseline is accepted, raises a finding when what it sees drifts from it:
    a new "leaking" port, a port that has closed, or a host that stopped answering.

It reads the audit log to learn when a baseline has been accepted (the manager's
decision), and promotes that host's current observation to its accepted baseline.
It is recon only: it probes, it never changes a host.
"""
import json
import os
import time

from . import baseline, findings, probe

AGENT = "agt-red-emulator"
INTERVAL = int(os.environ.get("RED_INTERVAL", "30"))
TARGETS = os.environ.get("RED_TARGETS", "")          # "name=ip;name=ip", set by Deploy-Core
FINDINGS_FILE = os.environ.get("RED_FINDINGS", f"/findings/{AGENT}.jsonl")
AUDIT_FILE = os.environ.get("RED_AUDIT", "/audit/audit.jsonl")
STATE_FILE = os.environ.get("RED_STATE", "/state/red.json")

# Ports that are worse to find newly open than others (a shell, a database, RDP...).
RISKY = {23, 445, 3306, 3389, 4444, 5432, 5900, 6379}


def log(msg):
    print(f"[{AGENT}] {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} {msg}", flush=True)


def parse_targets():
    out = []
    for part in TARGETS.split(";"):
        part = part.strip()
        if "=" in part:
            name, ip = part.split("=", 1)
            out.append((name.strip(), ip.strip()))
    return out


def load_state():
    try:
        with open(STATE_FILE, encoding="utf-8") as f:
            d = json.load(f)
        return set(d.get("accept_seen", [])), set(d.get("raised", []))
    except (OSError, ValueError):
        return set(), set()


def save_state(accept_seen, raised):
    os.makedirs(os.path.dirname(STATE_FILE), exist_ok=True)
    tmp = STATE_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({"accept_seen": list(accept_seen)[-5000:], "raised": list(raised)[-5000:]}, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, STATE_FILE)


def audit_tail(max_bytes=262144):
    try:
        with open(AUDIT_FILE, "rb") as f:
            f.seek(max(0, os.path.getsize(AUDIT_FILE) - max_bytes))
            lines = f.read().decode("utf-8", "replace").splitlines()
    except OSError:
        return []
    out = []
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            out.append(json.loads(line))
        except ValueError:
            continue
    return out


def apply_acceptances(data, accept_seen):
    """Promote any host whose baseline the manager has accepted (from the audit log)."""
    changed = False
    for entry in audit_tail():
        if entry.get("action") != "baseline.accepted":
            continue
        h = entry.get("hash")
        if not h or h in accept_seen:
            continue
        host = entry.get("ref", "")
        who = entry.get("actor", "")
        if baseline.accept(data, host, who):
            log(f"baseline for {host} accepted by {who}: {baseline.load().get(host, {}).get('observed', [])}")
            changed = True
        accept_seen.add(h)
    return changed


def _finding(category, severity, src, summary, evidence, key):
    return {
        "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "agent": AGENT, "category": category, "severity": severity,
        "src": src, "summary": summary, "evidence": evidence, "key": key,
    }


def check_host(name, ip, entry, raised):
    """Compare a host's current observation to its accepted baseline and raise findings."""
    out = []
    observed = set(entry.get("observed", []))
    accepted = entry.get("accepted")
    alive = entry.get("alive", True)

    if accepted is None:
        key = f"{name}|baseline-pending|{','.join(str(p) for p in sorted(observed))}"
        if key not in raised:
            out.append(_finding("baseline-pending", "low", ip,
                                f"{name} ({ip}) has no accepted baseline yet; it currently exposes "
                                f"{', '.join(str(p) for p in sorted(observed)) or 'no ports'}. Accept it in the console.",
                                {"observed": sorted(observed)}, key))
        return out

    accepted = set(accepted)
    if not alive:
        key = f"{name}|host-down|{int(time.time() // 300)}"
        if key not in raised:
            out.append(_finding("host-down", "medium", ip,
                                f"{name} ({ip}) stopped answering probes.", {}, key))
        return out

    leaking = sorted(observed - accepted)
    if leaking:
        risky = [p for p in leaking if p in RISKY]
        sev = "high" if risky else "medium"
        key = f"{name}|leaking-port|{','.join(str(p) for p in leaking)}"
        if key not in raised:
            out.append(_finding("leaking-port", sev, ip,
                                f"{name} ({ip}) exposes {', '.join(str(p) for p in leaking)} "
                                f"which is not in its accepted baseline"
                                f"{' (includes a risky service)' if risky else ''}.",
                                {"leaking": leaking, "baseline": sorted(accepted), "observed": sorted(observed)}, key))
    closed = sorted(accepted - observed)
    if closed:
        key = f"{name}|port-closed|{','.join(str(p) for p in closed)}"
        if key not in raised:
            out.append(_finding("port-closed", "low", ip,
                                f"{name} ({ip}) no longer exposes {', '.join(str(p) for p in closed)} "
                                f"(was in its baseline).",
                                {"closed": closed, "baseline": sorted(accepted), "observed": sorted(observed)}, key))
    return out


def run_once(targets, accept_seen, raised):
    data = baseline.load()
    apply_acceptances(data, accept_seen)
    n = 0
    for name, ip in targets:
        ports = probe.open_ports(ip)
        if ports is None:
            continue
        alive = probe.ping(ip) or bool(ports)
        entry = baseline.observe(data, name, ip, ports)
        entry["alive"] = alive
        for f in check_host(name, ip, entry, raised):
            findings.append(FINDINGS_FILE, f)
            raised.add(f["key"])
            n += 1
            log(f"finding [{f['severity']}] {f['category']} {name}: {f['summary']}")
    baseline.save(data)
    return n


def main():
    targets = parse_targets()
    log(f"starting; interval={INTERVAL}s; watching {', '.join(n for n, _ in targets) or '(no targets set)'}")
    accept_seen, raised = load_state()
    if not raised:
        raised = findings.recent_keys(FINDINGS_FILE)
    while True:
        try:
            run_once(targets, accept_seen, raised)
            save_state(accept_seen, raised)
        except Exception as e:  # noqa: BLE001
            log(f"cycle error ({e.__class__.__name__}: {e}); retrying")
        time.sleep(INTERVAL)


if __name__ == "__main__":
    main()
