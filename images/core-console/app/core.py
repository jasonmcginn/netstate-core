"""What core-console reads. All read-only; nothing here changes anything.

    /core/manifest.yaml         Core's manifest (what should exist)
    core-dockerproxy            what is actually running (read-only, filtered)
    /core/logs/core-fw/fw.log   the firewall's log
    /core/deploy-history.jsonl  every Build, Up and Down
"""
import ipaddress
import json
import os
import re
import time
import urllib.request

import yaml

MANIFEST = os.environ.get("CORE_MANIFEST", "/core/manifest.yaml")
PROXY = os.environ.get("CORE_DOCKER_PROXY", "http://core-dockerproxy:8000")
POLICY_URL = os.environ.get("CORE_POLICY", "http://agt-white-policy:8000")
AUDIT_URL = os.environ.get("CORE_AUDIT_WRITE", "http://agt-white-audit:8000")
# The orchestrator the console talks to. Deploy-Core injects this from
# orchestrator_container in the manifest, so swapping engines is a manifest change,
# not a console change. The console speaks only the Orchestrator contract to it.
ORCHESTRATOR_URL = os.environ.get("CORE_ORCHESTRATOR", "")
CHAT = os.environ.get("CORE_CHAT", "/data/chat.jsonl")
LOGS = os.environ.get("CORE_LOGS", "/core/logs")
HISTORY = os.environ.get("CORE_HISTORY", "/core/deploy-history.jsonl")
FINDINGS = os.environ.get("CORE_FINDINGS", "/core/findings")
INCIDENTS = os.environ.get("CORE_INCIDENTS", "/core/incidents/incidents.jsonl")
AUDIT = os.environ.get("CORE_AUDIT", "/core/audit/audit.jsonl")
BASELINE = os.environ.get("CORE_BASELINE", "/core/baseline/baseline.json")
PROPOSALS = os.environ.get("CORE_PROPOSALS", "/core/proposals/proposals.jsonl")
BRIEFS = os.environ.get("CORE_BRIEFS", "/core/briefs/briefs.jsonl")

TEAM_ORDER = ["white", "blue", "yellow", "red", "purple"]


# ---------------------------------------------------------------- manifest
_cache = {"mtime": None, "data": None}


def manifest():
    """The manifest, re-read whenever the file changes."""
    try:
        mtime = os.path.getmtime(MANIFEST)
    except OSError:
        return None
    if _cache["mtime"] != mtime:
        with open(MANIFEST, encoding="utf-8") as f:
            _cache["data"] = yaml.safe_load(f)
        _cache["mtime"] = mtime
    return _cache["data"]


def segments(m):
    out = []
    for name, d in sorted((m or {}).get("networks", {}).items()):
        out.append({
            "name": name,
            "subnet": d.get("subnet", "Docker's"),
            "role": d.get("role", ""),
            "internet": bool(d.get("internet")),
        })
    return out


def _address(m, net, host):
    d = m.get("networks", {}).get(net, {})
    if not d.get("subnet") or not host:
        return ""
    return str(ipaddress.ip_network(d["subnet"]).network_address + int(host))


def planned(m):
    """Every container in the manifest, with its addresses."""
    out = []
    for c in (m or {}).get("containers", []):
        nets = c.get("networks") or {}
        addrs = [{"net": n, "ip": _address(m, n, h)} for n, h in sorted(nets.items())]
        out.append({
            "name": c["name"],
            "kind": c.get("kind", ""),
            "team": c.get("team", ""),
            "enabled": c.get("enabled") is True,
            "profile": c.get("profile", ""),
            "memory": c.get("memory", ""),
            "image": c.get("image", ""),
            "addresses": addrs,
        })
    return out


def address_book(m):
    """IP -> container name, for naming the ends of firewall log lines."""
    book = {}
    for c in planned(m):
        for a in c["addresses"]:
            if a["ip"]:
                book[a["ip"]] = c["name"]
    return book


def group_of(c):
    if c["kind"] == "managed":
        return "Managed network"
    if c["kind"] == "agent":
        return "Agents"
    if c["kind"] == "mcp":
        return "MCP servers"
    return "Core"


# ---------------------------------------------------------------- live state
def live():
    """What core-dockerproxy says is there. Returns (by_name, error)."""
    try:
        with urllib.request.urlopen(PROXY + "/containers", timeout=3) as r:
            data = json.loads(r.read())
        return {c["name"]: c for c in data.get("containers", [])}, None
    except Exception as e:
        return {}, f"core-dockerproxy not reachable ({e.__class__.__name__})"


def status_rows(m):
    """Manifest joined with live state. Each row gets a state and a level."""
    running, error = live()
    rows = []
    for c in planned(m):
        lv = running.get(c["name"])
        if not c["enabled"]:
            state, level, detail = "not deployed", "off", "enabled: false"
        elif error:
            state, level, detail = "unknown", "warn", error
        elif not lv:
            state, level, detail = "missing", "bad", "enabled but not created: run Deploy-Core.ps1 -Action Up"
        elif lv["state"] == "running":
            h = lv.get("health")
            state = "running" + (f" ({h})" if h else "")
            level = "bad" if h == "unhealthy" else ("warn" if h == "starting" else "ok")
            detail = lv["status"]
        else:
            state, level, detail = lv["state"] or "stopped", "bad", lv["status"]
        rows.append({**c, "state": state, "level": level, "detail": detail, "group": group_of(c)})
    known = {c["name"] for c in rows}
    extras = [v for k, v in sorted(running.items()) if k not in known]
    return rows, extras, error


def summary(rows, error):
    enabled = [r for r in rows if r["enabled"]]
    ok = [r for r in enabled if r["level"] == "ok"]
    bad = [r for r in enabled if r["level"] == "bad"]
    return {
        "enabled": len(enabled),
        "ok": len(ok),
        "bad": len(bad),
        "planned": len(rows),
        "error": error,
        "level": "warn" if error else ("bad" if bad else "ok"),
    }


# ---------------------------------------------------------------- firewall
LINE = re.compile(r"^(?P<time>\w{3}\s+\d+\s+[\d:]+)\s+\S+\s+(?P<tag>CORE-[A-Z-]+)\s*(?P<rest>.*)$")
FIELD = re.compile(r"\b(IN|OUT|SRC|DST|PROTO|SPT|DPT|TYPE)=(\S*)")


def tail(path, max_bytes=65536):
    try:
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.seek(max(0, size - max_bytes))
            data = f.read().decode("utf-8", "replace")
    except OSError:
        return None
    lines = data.splitlines()
    if size > max_bytes and lines:
        lines = lines[1:]  # first line is probably cut
    return lines


def firewall(m, limit=40):
    fw_name = (m or {}).get("rules", {}).get("firewall_container", "core-fw")
    path = os.path.join(LOGS, fw_name, "fw.log")
    lines = tail(path)
    book = address_book(m)
    rules = []
    for r in (m or {}).get("firewall", {}).get("allow", []) or []:
        rules.append({
            "from": r.get("from", ""), "to": r.get("to", ""),
            "protocol": r.get("protocol", ""),
            "ports": ", ".join(str(p) for p in r.get("ports", []) or []),
            "why": r.get("why", ""),
        })
    events, counts = [], {"allow": 0, "drop": 0}
    for raw in lines or []:
        mm = LINE.match(raw)
        if not mm:
            continue
        f = dict(FIELD.findall(mm.group("rest")))
        tag = mm.group("tag")
        kind = "allow" if tag == "CORE-ALLOW" else "drop"
        counts[kind] += 1
        proto = f.get("PROTO", "").lower()
        port = f.get("DPT", "") if proto in ("tcp", "udp") else ("ping" if f.get("TYPE") == "8" else "")
        events.append({
            "time": mm.group("time"),
            "kind": kind,
            "tag": tag,
            "src": f.get("SRC", ""), "src_name": book.get(f.get("SRC", ""), ""),
            "dst": f.get("DST", ""), "dst_name": book.get(f.get("DST", ""), ""),
            "proto": proto, "port": port,
            "path": f"{f.get('IN', '')}>{f.get('OUT', '') or 'fw'}",
        })
    try:
        age = int(time.time() - os.path.getmtime(path))
    except OSError:
        age = None
    return {
        "fw": fw_name,
        "path": path,
        "found": lines is not None,
        "rules": rules,
        "events": list(reversed(events[-limit:])),
        "counts": counts,
        "scanned": len(lines or []),
        "age": age,
    }


# ---------------------------------------------------------------- history
def history(limit=10):
    lines = tail(HISTORY, 32768)
    out = []
    for raw in reversed(lines or []):
        try:
            h = json.loads(raw)
        except ValueError:
            continue
        out.append({
            "time": str(h.get("time", ""))[:19].replace("T", " "),
            "action": h.get("action", ""),
            "result": h.get("result", ""),
            "detail": h.get("detail", ""),
            "user": h.get("user", ""),
            "level": {"success": "ok", "partial": "warn"}.get(h.get("result"), "bad"),
        })
        if len(out) >= limit:
            break
    return out, lines is not None


# ---------------------------------------------------------------- findings
def _chain_ok(records):
    """Verify the hash chain of a list of findings (oldest first). Recomputes each
    hash the way the agent did: sha256(prev + "\n" + body-without-hash)."""
    import hashlib
    prev = "0" * 64
    for r in records:
        body = json.dumps({k: r[k] for k in r if k != "hash"}, sort_keys=True)
        want = hashlib.sha256((prev + "\n" + body).encode()).hexdigest()
        if r.get("prev") != prev or r.get("hash") != want:
            return False
        prev = r["hash"]
    return True


def findings(limit=40):
    """Recent findings across all agents, newest first, with the chain checked per file."""
    out = []
    broken = []
    try:
        files = sorted(f for f in os.listdir(FINDINGS) if f.endswith(".jsonl"))
    except OSError:
        files = []
    for name in files:
        path = os.path.join(FINDINGS, name)
        lines = tail(path, 131072)
        records = []
        for raw in lines or []:
            raw = raw.strip()
            if not raw:
                continue
            try:
                records.append(json.loads(raw))
            except ValueError:
                continue
        if records and not _chain_ok(records):
            broken.append(name)
        out.extend(records)
    out.sort(key=lambda r: r.get("time", ""), reverse=True)
    counts = {"high": 0, "medium": 0, "low": 0}
    for r in out:
        counts[r.get("severity", "low")] = counts.get(r.get("severity", "low"), 0) + 1
    return {
        "events": out[:limit],
        "counts": counts,
        "total": len(out),
        "found": bool(files),
        "broken": broken,
    }


def incidents(limit=40):
    """Triage's rated, correlated incidents, newest first, with the chain checked."""
    lines = tail(INCIDENTS, 131072)
    records = []
    for raw in lines or []:
        raw = raw.strip()
        if not raw:
            continue
        try:
            records.append(json.loads(raw))
        except ValueError:
            continue
    broken = bool(records) and not _chain_ok(records)
    counts = {"high": 0, "medium": 0, "low": 0}
    for r in records:
        counts[r.get("severity", "low")] = counts.get(r.get("severity", "low"), 0) + 1
    highest = "low"
    for s in ("high", "medium", "low"):
        if counts.get(s):
            highest = s
            break
    records.reverse()
    return {
        "events": records[:limit],
        "counts": counts,
        "total": len(records),
        "found": lines is not None,
        "broken": broken,
        "highest": highest if records else None,
    }


def audit(limit=50):
    """The audit log, newest first, with the chain checked."""
    lines = tail(AUDIT, 262144)
    records = []
    for raw in lines or []:
        raw = raw.strip()
        if not raw:
            continue
        try:
            records.append(json.loads(raw))
        except ValueError:
            continue
    broken = bool(records) and not _chain_ok(records)
    total = len(records)
    records.reverse()
    return {"entries": records[:limit], "total": total, "found": lines is not None, "broken": broken}


def _call_server(base, function, args, timeout=4):
    """POST one function call to a Core function server. Returns its result, or None."""
    import urllib.request
    try:
        req = urllib.request.Request(
            base + "/call",
            data=json.dumps({"function": function, "args": args}).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = json.loads(r.read())
        return body.get("result") if body.get("ok") else None
    except Exception:  # noqa: BLE001 - the panel still renders if a server is down
        return None


def _decisions_by_ref():
    """From the audit log, the latest decision per proposal: ref -> {decision, actor, time}."""
    out = {}
    for r in _audit_records():
        action = r.get("action", "")
        if not action.startswith("proposal.") or action == "proposal.raised":
            continue
        ref = r.get("ref", "")
        if not ref:
            continue
        out[ref] = {"decision": action.split(".", 1)[1], "actor": r.get("actor", ""), "time": r.get("time", "")}
    return out


def _audit_records():
    lines = tail(AUDIT, 524288)
    out = []
    for raw in lines or []:
        raw = raw.strip()
        if not raw:
            continue
        try:
            out.append(json.loads(raw))
        except ValueError:
            continue
    return out


def policy_check(ref):
    """Ask the Policy Checker whether a proposal may be approved."""
    res = _call_server(POLICY_URL, "Test-PolicyCompliance", {"ref": ref})
    if res is None:
        return {"pass": False, "rule": "unreachable", "reason": "Policy Checker not reachable.", "known": False}
    res["known"] = True
    return res


def record_decision(ref, decision, actor, summary, severity=""):
    """Record a decision by calling the Audit Logger (the single writer). Returns True on success."""
    return record_decision_generic(actor, f"proposal.{decision}", ref, summary, severity)


def record_decision_generic(actor, action, ref, summary, severity=""):
    """Record any decision/action through the Audit Logger (the single writer)."""
    res = _call_server(AUDIT_URL, "Write-AuditEntry", {
        "actor": actor, "action": action, "ref": ref, "summary": summary, "severity": severity,
    })
    return bool(res and res.get("recorded"))


def baseline():
    """What Red sees each managed host exposing, and whether a baseline is accepted.
    For an accepted host, shows any drift (leaking / closed ports) from the baseline."""
    try:
        with open(BASELINE, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        data = None
    # The latest acceptance the manager made in the console, per host (from the audit log).
    # Red applies it on its next check, so for up to one Red interval the baseline file
    # still shows the old state; until then the host is "processing" and can't be accepted again.
    asked = {}
    for r in _audit_records():
        if r.get("action") == "baseline.accepted" and r.get("ref"):
            asked[r["ref"]] = r.get("time", "") or ""
    hosts = []
    pending = 0
    drifting = 0
    processing = 0
    for name in sorted(data or {}):
        e = data[name]
        observed = sorted(e.get("observed", []) or [])
        accepted = e.get("accepted")
        row = {"name": name, "ip": e.get("ip", ""), "observed": observed,
               "accepted": None if accepted is None else sorted(accepted),
               "accepted_by": e.get("accepted_by", ""), "updated": e.get("updated", ""),
               "leaking": [], "closed": [], "status": "pending", "waiting": 0}
        asked_t, done_t = asked.get(name, ""), e.get("accepted_time", "") or ""
        if asked_t and asked_t > done_t:   # same ISO-8601 UTC format, so text order is time order
            row["status"] = "processing"
            row["waiting"] = _age_seconds(asked_t)
            processing += 1
            hosts.append(row)
            continue
        if accepted is None:
            pending += 1
        else:
            acc = set(accepted)
            row["leaking"] = sorted(set(observed) - acc)
            row["closed"] = sorted(acc - set(observed))
            if row["leaking"] or row["closed"]:
                row["status"] = "drift"
                drifting += 1
            else:
                row["status"] = "ok"
        hosts.append(row)
    return {"hosts": hosts, "found": data is not None, "pending": pending, "drifting": drifting,
            "processing": processing}


def _age_seconds(iso):
    """Seconds since an ISO-8601 UTC time like 2026-12-04T03:46:42Z (0 if unreadable)."""
    import calendar
    try:
        return max(0, int(time.time() - calendar.timegm(time.strptime(iso, "%Y-%m-%dT%H:%M:%SZ"))))
    except (TypeError, ValueError):
        return 0


# ---------------------------------------------------------------- orchestrator seam
def orch_health():
    """Ask the orchestrator (whichever engine) whether it's up and has a model.
    Speaks only the Orchestrator contract, so any engine behind it looks the same."""
    if not ORCHESTRATOR_URL:
        return {"up": False, "engine": "", "model": None, "ready": False, "configured": False}
    import urllib.request
    try:
        with urllib.request.urlopen(ORCHESTRATOR_URL + "/health", timeout=4) as r:
            b = json.loads(r.read())
        return {"up": bool(b.get("ok")), "engine": b.get("engine", ""), "model": b.get("model"),
                "ready": bool(b.get("ready")), "configured": True,
                "models": [m for m in (b.get("models") or []) if isinstance(m, dict) and m.get("name")],
                "gateway": b.get("gateway") if b.get("gateway") in ("up", "down") else ""}
    except Exception:  # noqa: BLE001
        return {"up": False, "engine": "", "model": None, "ready": False, "configured": True}


def orch_chat(message, session="console", context="", model=""):
    """One chat turn through the orchestrator. Returns (reply_text, engine). "context" is
    facts the console attaches for the engine (optional in the contract; an engine that
    does not know the field ignores it)."""
    if not ORCHESTRATOR_URL:
        return ("No orchestrator is configured. Set orchestrator_container in the manifest.", "")
    import urllib.request
    try:
        req = urllib.request.Request(
            ORCHESTRATOR_URL + "/chat",
            data=json.dumps({"message": message, "session": session, "context": context, "model": model}).encode(),
            headers={"Content-Type": "application/json"}, method="POST",
        )
        with urllib.request.urlopen(req, timeout=150) as r:
            b = json.loads(r.read())
        if b.get("ok"):
            used = b.get("model", "")
            label = b.get("engine", "") + (f" · {used}" if used else "") + (" (hosted)" if b.get("hosted") else "")
            return (b.get("reply", ""), label)
        return (f"The orchestrator returned an error: {b.get('error', 'unknown')}", b.get("engine", ""))
    except Exception as e:  # noqa: BLE001
        return (f"The orchestrator could not be reached ({e.__class__.__name__}).", "")


def chat_append(role, text, engine=""):
    """Append one chat line to the transcript in /data (per-console, not a Core record)."""
    try:
        os.makedirs(os.path.dirname(CHAT), exist_ok=True)
        with open(CHAT, "a", encoding="utf-8") as f:
            f.write(json.dumps({"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                                "role": role, "text": text, "engine": engine}) + "\n")
    except OSError:
        pass


def chat_recent(limit=30):
    """The recent chat transcript, oldest first, with the orchestrator's health."""
    msgs = []
    for raw in tail(CHAT, 131072) or []:
        raw = raw.strip()
        if not raw:
            continue
        try:
            msgs.append(json.loads(raw))
        except ValueError:
            continue
    return {"messages": msgs[-limit:], "health": orch_health()}


def chat_topics(prop, bl, limit=6):
    """What the chat window's "Ask about" menu offers: the latest actions waiting on a
    person (proposals to decide, approved fixes to run, baselines to accept, drift),
    newest first, each as a ready-made question, plus two general ones. Choosing one
    sends that question to the orchestrator like any typed message."""
    waiting = []
    for p in (prop or {}).get("entries", []):
        summary = str(p.get("summary", "")).strip() or "a proposal"
        sev = str(p.get("severity", "")).strip()
        level = {"high": "bad", "medium": "warn"}.get(sev, "off")
        if p.get("status") == "proposed":
            waiting.append({"label": summary, "note": "decide", "level": level,
                            "message": f'Tell me about the proposal waiting for my decision: "{summary}"'
                                       f'{" (severity " + sev + ")" if sev else ""}. What happened, what would the fix '
                                       "change, how is it undone, and is there any reason not to approve it?"})
        elif p.get("status") == "approved":
            waiting.append({"label": summary, "note": "run by hand", "level": "ok",
                            "message": f'The proposal "{summary}" is approved but not yet run. What exactly do I '
                                       "run by hand, in what order, and how do I undo it?"})
    for h in (bl or {}).get("hosts", []):
        name = h.get("name", "")
        if h.get("status") == "pending":
            waiting.append({"label": f"{name}: no baseline accepted", "note": "accept", "level": "off",
                            "message": f"{name} has no accepted baseline yet. What is it exposing right now, and "
                                       "is that reasonable to accept as normal?"})
        elif h.get("status") == "drift":
            waiting.append({"label": f"{name}: drifted from its baseline", "note": "drift", "level": "warn",
                            "message": f"{name} has drifted from its accepted baseline. What changed, how serious "
                                       "is it, and what should I do about it?"})
    groups = []
    if waiting:
        groups.append({"name": "Waiting on you", "entries": waiting[:limit]})
    groups.append({"name": "General", "entries": [
        {"label": "What needs my attention right now?", "note": "", "level": "off",
         "message": "What needs my attention right now? List anything waiting on a decision first."},
        {"label": "Summarise Core's current state", "note": "", "level": "off",
         "message": "Give me a short summary of Core's current state: incidents, proposals and baseline."},
    ]})
    return {"groups": groups, "pending": len(waiting)}


def get_proposal(ref):
    """One proposal by its hash, or None."""
    for raw in tail(PROPOSALS, 262144) or []:
        raw = raw.strip()
        if not raw:
            continue
        try:
            rec = json.loads(raw)
        except ValueError:
            continue
        if rec.get("hash") == ref:
            return rec
    return None


def briefs_by_ref():
    """The Decision Briefer's briefs, latest kept per proposal: proposal_ref -> brief."""
    out = {}
    for raw in tail(BRIEFS, 262144) or []:
        raw = raw.strip()
        if not raw:
            continue
        try:
            b = json.loads(raw)
        except ValueError:
            continue
        ref = b.get("proposal_ref", "")
        if ref:
            out[ref] = b
    return out


def proposals(limit=20):
    """Yellow's remediation proposals, newest first, each with its decision status and
    (while still open) its Policy Checker verdict."""
    lines = tail(PROPOSALS, 262144)
    records = []
    for raw in lines or []:
        raw = raw.strip()
        if not raw:
            continue
        try:
            records.append(json.loads(raw))
        except ValueError:
            continue
    broken = bool(records) and not _chain_ok(records)
    total = len(records)
    records.reverse()
    shown = records[:limit]
    decisions = _decisions_by_ref()
    briefs = briefs_by_ref()
    counts = {"proposed": 0, "approved": 0, "rejected": 0, "done": 0}
    for p in shown:
        ref = p.get("hash", "")
        d = decisions.get(ref)
        p["status"] = d["decision"] if d else "proposed"
        p["decided_by"] = d["actor"] if d else ""
        p["decided_time"] = d["time"] if d else ""
        p["ref"] = ref
        p["brief"] = briefs.get(ref)
        # Only the open ones need a policy verdict (and an HTTP call).
        p["policy"] = policy_check(ref) if p["status"] == "proposed" else None
        counts[p["status"]] = counts.get(p["status"], 0) + 1
    return {"entries": shown, "total": total, "found": lines is not None, "broken": broken, "counts": counts}


# ---------------------------------------------------------------- panels to come
FUTURE = [
    ("Approvals", "agt-white-policy", "Approve or reject a proposal; checked by the Policy Checker, then recorded. (Proposals are shown now; the buttons come with White's Policy Checker.)"),
    ("Egress", "agt-white-egress", "Anything leaving for outside AI: what, when, and why. Mode off."),
    ("Backup health", "agt-white-backup", "Last backup, 3-2-1 status, restore tests."),
]


# ---------------------------------------------------------------- one container's page
AGENTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "agents.yaml")
_agents = {"mtime": None, "data": None}

# Which manifest rule names a container, in words.
RULE_ROLES = {
    "firewall_container": "the firewall every segment routes through",
    "console_container": "the management console",
    "docker_proxy_container": "the read-only container status proxy",
    "gpu_container": "the only container allowed the GPU",
    "prober_container": "the prober whose address the Monitor treats as known",
    "monitor_container": "the Monitor",
    "health_container": "the Health Checker (gets its checks from its firewall rules)",
    "orchestrator_container": "the engine the console talks to",
}


def agent_catalogue():
    """The hand-written descriptions in agents.yaml, keyed by container name."""
    try:
        mtime = os.path.getmtime(AGENTS)
        if _agents["mtime"] != mtime or _agents["data"] is None:
            with open(AGENTS, encoding="utf-8") as f:
                _agents.update(mtime=mtime, data=(yaml.safe_load(f) or {}).get("agents") or {})
    except Exception:  # noqa: BLE001
        return {}
    return _agents["data"]


def known_names(m):
    return {c["name"] for c in (m or {}).get("containers", [])}


def agent_detail(m, name, history_limit=80):
    """Everything the console knows about one container: what it is (agents.yaml), how it
    is set up (the manifest), whether it is running (the status proxy), and what it has
    done (the audit log and its own findings). Read-only. None if it isn't in the manifest."""
    raw = next((c for c in (m or {}).get("containers", []) if c.get("name") == name), None)
    if raw is None:
        return None
    rows, _extras, _error = status_rows(m)
    row = next((r for r in rows if r["name"] == name), None) or {}
    info = agent_catalogue().get(name) or {}
    rules = (m or {}).get("rules", {}) or {}

    mounts = []
    for spec in raw.get("mounts") or []:
        parts = str(spec).split(":")
        mounts.append({"source": parts[0], "target": parts[1] if len(parts) > 1 else "",
                       "mode": "read-only" if parts[-1] == "ro" and len(parts) > 2 else "read and write"})
    fw_rules = []
    for r in (m or {}).get("firewall", {}).get("allow", []) or []:
        if name in (r.get("from"), r.get("to")):
            fw_rules.append({"from": r.get("from", ""), "to": r.get("to", ""), "protocol": r.get("protocol", ""),
                             "ports": ", ".join(str(p) for p in r.get("ports", []) or []), "why": r.get("why", "")})
    roles = [text for key, text in RULE_ROLES.items() if rules.get(key) == name]
    extra = []
    if rules.get("orchestrator_container") == name and rules.get("orchestrator_model"):
        extra.append({"name": "Model", "value": str(rules["orchestrator_model"]),
                      "note": "rules.orchestrator_model: change it in the manifest, no rebuild"})
    env_file = raw.get("env_file")
    settings = {
        "enabled": raw.get("enabled") is True, "profile": raw.get("profile", ""), "kind": raw.get("kind", ""),
        "team": raw.get("team", ""), "image": raw.get("image", ""), "build": raw.get("build", ""),
        "memory": raw.get("memory", ""), "gpu": raw.get("gpu") is True,
        "cap_add": [str(c) for c in raw.get("cap_add") or []],
        "publish": [str(p) for p in raw.get("publish") or []],
        "health": raw.get("health", ""), "has_env_file": bool(env_file),
        "addresses": row.get("addresses", []), "mounts": mounts, "firewall": fw_rules,
        "roles": roles, "extra": extra,
    }

    # History: the audit log is the one chronological record, and each entry names its actor.
    entries = [e for e in _audit_records() if e.get("actor") == name]
    by_action = {}
    for e in entries:
        by_action[e.get("action", "?")] = by_action.get(e.get("action", "?"), 0) + 1
    entries.reverse()
    actions = sorted(by_action.items(), key=lambda kv: (-kv[1], kv[0]))
    return {
        "name": name, "info": info, "title": info.get("title") or name,
        "state": row.get("state", "unknown"), "level": row.get("level", "off"), "detail": row.get("detail", ""),
        "settings": settings,
        "history": {"entries": entries[:history_limit], "total": len(entries), "actions": actions,
                    "last": entries[0].get("time", "") if entries else ""},
    }


def _tally(items, key):
    out = {}
    for it in items:
        k = str(it.get(key, "") or "?")
        out[k] = out.get(k, 0) + 1
    return sorted(out.items(), key=lambda kv: (-kv[1], kv[0]))


def agent_live(m, name):
    """What one container is seeing right now, specific to its job. Built only from the
    records and logs the console already reads, so it is read-only and always current.
    The "view" says which layout the page uses."""
    rules = (m or {}).get("rules", {}) or {}
    raw = next((c for c in (m or {}).get("containers", []) if c.get("name") == name), None)
    if raw is None:
        return None
    mine = [e for e in findings(limit=400)["events"] if e.get("agent") == name]
    out = {"view": "none", "name": name, "findings": mine[:25], "finding_counts": _tally(mine, "category")}

    if name == rules.get("prober_container"):
        out.update(view="baseline", bl=baseline())
    elif name == rules.get("monitor_container"):
        out.update(view="findings", what="detections", empty="Nothing detected yet. The Monitor raises a finding when it sees a scan, a sweep or repeated drops in the firewall log.")
    elif name == rules.get("health_container"):
        # Its checks are its firewall rules; the latest finding per service says whether
        # that service is currently down.
        last = {}
        for e in reversed(mine):                      # oldest first, so the newest wins
            ev = e.get("evidence") or {}
            last[(e.get("host", ""), str(ev.get("port", "") or e.get("service", "")))] = e
        checks = []
        for r in (m or {}).get("firewall", {}).get("allow", []) or []:
            if r.get("from") != name:
                continue
            for port in (r.get("ports") or [r.get("protocol", "")]):
                e = last.get((r.get("to", ""), str(port)))
                down = bool(e) and e.get("category") == "service-down"
                checks.append({"host": r.get("to", ""), "what": f"{r.get('protocol', '')} {port}".strip() if r.get("ports") else str(port),
                               "state": "down" if down else ("recovered" if e else "no failure recorded"),
                               "level": "bad" if down else "ok", "since": e.get("time", "") if e else "",
                               "summary": e.get("summary", "") if e else ""})
        out.update(view="health", checks=checks)
    elif name == "agt-blue-triage":
        out.update(view="incidents", inc=incidents())
    elif name == "agt-yellow-remediation":
        out.update(view="proposals", prop=proposals())
    elif name == "agt-white-policy":
        prop = proposals()
        out.update(view="policy", open=[p for p in prop["entries"] if p.get("status") == "proposed"], counts=prop["counts"])
    elif name == "agt-white-briefer":
        prop = proposals()
        out.update(view="briefs", briefed=[p for p in prop["entries"] if p.get("brief")], total=len(prop["entries"]))
    elif name == "agt-white-audit":
        recs = _audit_records()
        out.update(view="audit", total=len(recs), chain_ok=(not recs) or _chain_ok(recs),
                   by_actor=_tally(recs, "actor")[:12], by_action=_tally(recs, "action")[:12],
                   first=recs[0].get("time", "") if recs else "", last=recs[-1].get("time", "") if recs else "")
    elif name == rules.get("firewall_container"):
        out.update(view="firewall", fw=firewall(m))
    elif name == rules.get("orchestrator_container"):
        out.update(view="orchestrator", chat=chat_recent(limit=6))
    elif raw.get("kind") == "managed":
        bl = baseline()
        host = next((h for h in bl["hosts"] if h["name"] == name), None)
        about = [e for e in findings(limit=400)["events"] if e.get("host") == name or name in str(e.get("summary", ""))][:15]
        out.update(view="host", host=host, about=about)
    return out


# ---------------------------------------------------------------- open items
ROADMAP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "roadmap.yaml")
_roadmap = {"mtime": None, "data": None}


def roadmap():
    """Core's open items, grouped by area and split by status, from roadmap.yaml
    (shipped in the image). Read-only, like everything else here."""
    try:
        mtime = os.path.getmtime(ROADMAP)
        if _roadmap["mtime"] == mtime and _roadmap["data"]:
            return _roadmap["data"]
        with open(ROADMAP, encoding="utf-8") as f:
            raw = yaml.safe_load(f) or {}
    except Exception as e:
        return {"error": f"The open items list could not be read ({type(e).__name__}).", "groups": []}
    groups = []
    tot = {"done": 0, "open": 0, "planned": 0}
    for g in raw.get("groups") or []:
        by = {"done": [], "open": [], "planned": []}
        for it in g.get("items") or []:
            status = str(it.get("status", "open")).lower()
            by[status if status in by else "open"].append(str(it.get("text", "")))
        n = sum(len(v) for v in by.values())
        if not n:
            continue
        for k in tot:
            tot[k] += len(by[k])
        groups.append({
            "name": str(g.get("name", "")),
            "done": len(by["done"]), "open": len(by["open"]), "planned": len(by["planned"]),
            "total": n, "pct": round(100 * len(by["done"]) / n),
            "items_done": by["done"], "items_open": by["open"], "items_planned": by["planned"],
        })
    data = {"error": "", "groups": groups, "total": sum(tot.values()), **tot}
    _roadmap.update(mtime=mtime, data=data)
    return data


def future_panels(rows):
    by = {r["name"]: r for r in rows}
    out = []
    for title, source, text in FUTURE:
        r = by.get(source)
        state = "not in manifest" if not r else ("waiting for its panel" if r["enabled"] else "not deployed")
        out.append({"title": title, "source": source, "text": text, "state": state})
    return out
