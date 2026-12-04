"""agt-white-policy: the Policy Checker's function server.

    GET  /health                    -> {"ok": true}
    GET  /functions                 -> the catalogue
    POST /call  Test-PolicyCompliance {"ref": "<proposal hash>"}
                                      -> {pass, rule, reason, ...}

It reads the proposal from the proposals store (by its hash) and the policy from
config, and reports whether the proposal MAY be approved. It decides nothing itself
and never acts; the person approves, and only the console records that.
"""
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import yaml

PORT = int(os.environ.get("POLICY_PORT", "8000"))
PROPOSALS_FILE = os.environ.get("POLICY_PROPOSALS", "/proposals/proposals.jsonl")
POLICY_FILE = os.environ.get("POLICY_FILE", "/policy/policy.yaml")
SERVER_NAME = "agt-white-policy"

FUNCTIONS = {
    "Test-PolicyCompliance": {
        "description": "Whether a proposal may be approved: reversible, approved runbook, actionable.",
        "args": {"ref": {"type": "str", "required": True}},
    },
}


def load_policy():
    try:
        with open(POLICY_FILE, encoding="utf-8") as f:
            p = yaml.safe_load(f) or {}
    except (OSError, yaml.YAMLError):
        p = {}
    return {
        "require_reversible": bool(p.get("require_reversible", True)),
        "approved_runbooks": list(p.get("approved_runbooks", []) or []),
        "require_action": bool(p.get("require_action", True)),
    }


def find_proposal(ref):
    if not os.path.isfile(PROPOSALS_FILE):
        return None
    with open(PROPOSALS_FILE, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if rec.get("hash") == ref:
                return rec
    return None


def check(proposal, policy):
    """Return (pass, rule, reason). The first failing rule wins."""
    steps = proposal.get("steps", []) or []
    changing = [s for s in steps if s.get("changes")]
    if policy["require_action"] and not changing:
        return False, "require_action", "The proposal has no step that changes anything."
    if policy["require_reversible"] and not proposal.get("reversible", False):
        return False, "require_reversible", "A step changes something without a real undo."
    if policy["approved_runbooks"] and proposal.get("runbook") not in policy["approved_runbooks"]:
        return False, "approved_runbooks", f"Runbook '{proposal.get('runbook')}' is not approved by policy."
    return True, "", ""


def call(function, args):
    if function != "Test-PolicyCompliance":
        raise KeyError(function)
    ref = str((args or {}).get("ref") or "")
    if not ref:
        raise ValueError("missing argument 'ref'")
    extra = set(args or {}) - {"ref"}
    if extra:
        raise ValueError(f"unknown argument(s): {', '.join(sorted(extra))}")
    proposal = find_proposal(ref)
    if not proposal:
        return {"pass": False, "rule": "not_found", "reason": "No proposal with that reference.", "found": False}
    policy = load_policy()
    ok, rule, reason = check(proposal, policy)
    return {
        "pass": ok, "rule": rule, "reason": reason, "found": True,
        "reversible": bool(proposal.get("reversible", False)),
        "runbook": proposal.get("runbook", ""),
        "severity": proposal.get("severity", ""),
    }


class Handler(BaseHTTPRequestHandler):
    server_version = SERVER_NAME
    sys_version = ""

    def _send(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/health":
            return self._send(200, {"ok": True, "server": SERVER_NAME})
        if path == "/functions":
            return self._send(200, {"server": SERVER_NAME, "functions": FUNCTIONS})
        return self._send(404, {"error": "not found"})

    def do_POST(self):
        if self.path.split("?", 1)[0] != "/call":
            return self._send(404, {"error": "not found"})
        length = int(self.headers.get("Content-Length", 0) or 0)
        if length > 65536:
            return self._send(413, {"error": "request too large"})
        try:
            payload = json.loads(self.rfile.read(length) or b"{}")
            result = call(payload.get("function", ""), payload.get("args") or {})
        except KeyError as e:
            return self._send(404, {"ok": False, "error": f"no such function: {e.args[0]}"})
        except ValueError as e:
            return self._send(400, {"ok": False, "error": str(e)})
        except Exception as e:  # noqa: BLE001
            return self._send(500, {"ok": False, "error": f"{e.__class__.__name__}: {e}"})
        return self._send(200, {"ok": True, "server": SERVER_NAME, "result": result})

    def _refuse(self):
        self._send(405, {"error": "agt-white-policy serves GET /functions and POST /call only"})

    do_PUT = do_DELETE = do_PATCH = do_OPTIONS = _refuse

    def log_message(self, fmt, *args):
        pass


if __name__ == "__main__":
    print(f"[{SERVER_NAME}] reading {POLICY_FILE}; serving on :{PORT}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
