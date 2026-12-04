"""Read-only tools the engine can call to see Core's live state. Each reads a store the
console also reads (findings, incidents, proposals, baseline), mounted read-only, and
returns a compact summary. These let the model answer from real data instead of guessing.

Every tool here is read-only: it reads files and returns facts. None of them act on a
host, change a store, or reach the network. That is the hard line, Core's orchestrator
routes and briefs, it never acts, so the only tools it is ever given are read-only.
"""
import json
import os

FINDINGS_DIR = os.environ.get("TOOLS_FINDINGS", "/core/findings")
INCIDENTS = os.environ.get("TOOLS_INCIDENTS", "/core/incidents/incidents.jsonl")
PROPOSALS = os.environ.get("TOOLS_PROPOSALS", "/core/proposals/proposals.jsonl")
BASELINE = os.environ.get("TOOLS_BASELINE", "/core/baseline/baseline.json")


def _read_jsonl(path, cap=400):
    out = []
    try:
        with open(path, "rb") as f:
            f.seek(max(0, os.path.getsize(path) - 262144))
            for line in f.read().decode("utf-8", "replace").splitlines()[-cap:]:
                line = line.strip()
                if not line:
                    continue
                try:
                    out.append(json.loads(line))
                except ValueError:
                    continue
    except OSError:
        return []
    return out


def _read_json(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def _all_findings():
    out = []
    try:
        names = [n for n in os.listdir(FINDINGS_DIR) if n.endswith(".jsonl")]
    except OSError:
        names = []
    for n in names:
        out.extend(_read_jsonl(os.path.join(FINDINGS_DIR, n)))
    out.sort(key=lambda r: r.get("time", ""))
    return out


def _sev_counts(records):
    c = {"high": 0, "medium": 0, "low": 0}
    for r in records:
        s = r.get("severity", "low")
        c[s] = c.get(s, 0) + 1
    return c


def core_status(_args=None):
    """High-level snapshot: how many findings/incidents/proposals, by severity, and baseline drift."""
    inc = _read_jsonl(INCIDENTS)
    fnd = _all_findings()
    prop = _read_jsonl(PROPOSALS)
    bl = _read_json(BASELINE) or {}
    drifting, pending = [], []
    for name, e in sorted(bl.items()):
        observed = set(e.get("observed", []) or [])
        accepted = e.get("accepted")
        if accepted is None:
            pending.append(name)
        else:
            acc = set(accepted)
            if (observed - acc) or (acc - observed):
                drifting.append(name)
    return {
        "incidents": {"total": len(inc), "by_severity": _sev_counts(inc)},
        "findings": {"total": len(fnd), "by_severity": _sev_counts(fnd)},
        "proposals": {"total": len(prop)},
        "baseline": {"hosts": len(bl), "drifting": drifting, "pending": pending},
    }


def list_incidents(args=None):
    """Recent rated incidents (newest first): severity, category, source/host, summary."""
    limit = int((args or {}).get("limit", 10))
    rows = _read_jsonl(INCIDENTS)[-limit:][::-1]
    return [{"time": r.get("time"), "severity": r.get("severity"), "category": r.get("category"),
             "host": r.get("host") or r.get("src"), "summary": r.get("summary")} for r in rows]


def list_findings(args=None):
    """Recent raw findings (newest first): the agent, category, severity, source, summary."""
    limit = int((args or {}).get("limit", 10))
    rows = _all_findings()[-limit:][::-1]
    return [{"time": r.get("time"), "agent": r.get("agent"), "severity": r.get("severity"),
             "category": r.get("category"), "host": r.get("host") or r.get("src"),
             "summary": r.get("summary")} for r in rows]


def list_proposals(args=None):
    """Remediation proposals (newest first): the fix, whether reversible, and the runbook."""
    limit = int((args or {}).get("limit", 10))
    rows = _read_jsonl(PROPOSALS)[-limit:][::-1]
    return [{"time": r.get("time"), "severity": r.get("severity"), "category": r.get("category"),
             "summary": r.get("summary"), "reversible": r.get("reversible"),
             "runbook": r.get("runbook")} for r in rows]


def baseline_status(_args=None):
    """Per host: what it exposes now, the accepted baseline, and any drift (leaking/closed ports)."""
    bl = _read_json(BASELINE) or {}
    out = []
    for name, e in sorted(bl.items()):
        observed = sorted(e.get("observed", []) or [])
        accepted = e.get("accepted")
        row = {"host": name, "ip": e.get("ip", ""), "observed": observed,
               "accepted": None if accepted is None else sorted(accepted)}
        if accepted is None:
            row["status"] = "no baseline yet"
        else:
            acc = set(accepted)
            leaking = sorted(set(observed) - acc)
            closed = sorted(acc - set(observed))
            row["leaking"] = leaking
            row["closed"] = closed
            row["status"] = "drift" if (leaking or closed) else "as expected"
        out.append(row)
    return out


# The OpenAI-style tool catalogue the model is offered, and the dispatch table.
REGISTRY = {
    "core_status": core_status,
    "list_incidents": list_incidents,
    "list_findings": list_findings,
    "list_proposals": list_proposals,
    "baseline_status": baseline_status,
}

_LIMIT = {"type": "object", "properties": {"limit": {"type": "integer", "description": "max rows (default 10)"}}, "required": []}
_NONE = {"type": "object", "properties": {}, "required": []}

SCHEMAS = [
    {"type": "function", "function": {"name": "core_status",
        "description": "A high-level snapshot of Core right now: counts of findings, incidents and proposals by severity, and which hosts are drifting from or missing a baseline. Call this first for 'what's happening' or 'what do you think' questions.",
        "parameters": _NONE}},
    {"type": "function", "function": {"name": "list_incidents",
        "description": "Recent rated incidents from Triage (severity, category, host, summary).", "parameters": _LIMIT}},
    {"type": "function", "function": {"name": "list_findings",
        "description": "Recent raw findings raised by the agents (Red's exposure, Blue's scans, the Health Checker's service-down, etc.).", "parameters": _LIMIT}},
    {"type": "function", "function": {"name": "list_proposals",
        "description": "Remediation proposals from Yellow (the fix, whether reversible, the runbook).", "parameters": _LIMIT}},
    {"type": "function", "function": {"name": "baseline_status",
        "description": "Per host: what it exposes now vs its accepted baseline, and any drift (leaking or closed ports).", "parameters": _NONE}},
]


def dispatch(name, args):
    """Run one tool by name with its args; return a JSON-serializable result or an error dict."""
    fn = REGISTRY.get(name)
    if not fn:
        return {"error": f"no such tool: {name}"}
    try:
        return fn(args or {})
    except Exception as e:  # noqa: BLE001
        return {"error": f"{e.__class__.__name__}: {e}"}
