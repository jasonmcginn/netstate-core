"""agt-white-audit: the Audit Logger's function server.

    GET  /health                        -> {"ok": true}
    GET  /functions                     -> the catalogue
    POST /call  Write-AuditEntry        append one entry (the console's decisions,
                                         other agents' actions). The ONLY write path
                                         besides the mirror, and it is append-only.
    POST /call  Get-AuditTrail          recent entries, with the chain verified

A background thread mirrors new findings and incidents into the same log. One
writer (this agent), one chained file.
"""
import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import chain, mirror

PORT = int(os.environ.get("AUDIT_PORT", "8000"))
AUDIT_FILE = os.environ.get("AUDIT_FILE", "/audit/audit.jsonl")
INTERVAL = int(os.environ.get("AUDIT_INTERVAL", "5"))
SERVER_NAME = "agt-white-audit"
MAX = 65536

FUNCTIONS = {
    "Write-AuditEntry": {
        "description": "Append one entry to the audit log (append-only, hash-chained).",
        "args": {
            "actor": {"type": "str", "required": True},
            "action": {"type": "str", "required": True},
            "summary": {"type": "str", "required": False},
            "severity": {"type": "str", "required": False},
            "ref": {"type": "str", "required": False},
            "src": {"type": "str", "required": False},
        },
    },
    "Get-AuditTrail": {
        "description": "Recent audit entries, newest first, with the chain verified.",
        "args": {
            "limit": {"type": "int", "required": False},
            "actor": {"type": "str", "required": False},
            "action": {"type": "str", "required": False},
        },
    },
}


def _clean(spec, args):
    out = {}
    for name, rule in spec["args"].items():
        if name not in args or args[name] is None:
            if rule.get("required"):
                raise ValueError(f"missing argument '{name}'")
            continue
        v = args[name]
        if rule["type"] == "int":
            try:
                v = int(v)
            except (TypeError, ValueError):
                raise ValueError(f"'{name}' must be a whole number")
        else:
            v = str(v)
            if len(v) > 2000:
                raise ValueError(f"'{name}' is too long")
        out[name] = v
    extra = set(args) - set(spec["args"])
    if extra:
        raise ValueError(f"unknown argument(s): {', '.join(sorted(extra))}")
    return out


def call(function, args):
    spec = FUNCTIONS.get(function)
    if not spec:
        raise KeyError(function)
    a = _clean(spec, args or {})
    if function == "Write-AuditEntry":
        entry = {
            "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "actor": a["actor"], "action": a["action"],
            "severity": a.get("severity", ""), "ref": a.get("ref", ""),
            "src": a.get("src", ""), "summary": a.get("summary", ""),
            "source_time": "",
        }
        rec = chain.append(AUDIT_FILE, entry)
        return {"recorded": True, "hash": rec["hash"]}
    if function == "Get-AuditTrail":
        records = chain.read_all(AUDIT_FILE)
        ok = chain.verify(records)
        rows = records
        if a.get("actor"):
            rows = [r for r in rows if r.get("actor") == a["actor"]]
        if a.get("action"):
            rows = [r for r in rows if r.get("action") == a["action"]]
        limit = int(a.get("limit", 100))
        rows = list(reversed(rows))[:limit]
        return {"entries": rows, "count": len(records), "chain_ok": ok}
    raise KeyError(function)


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
        if length > MAX:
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
        self._send(405, {"error": "agt-white-audit serves GET /functions and POST /call only"})

    do_PUT = do_DELETE = do_PATCH = do_OPTIONS = _refuse

    def log_message(self, fmt, *args):
        pass


def log(msg):
    print(f"[{SERVER_NAME}] {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} {msg}", flush=True)


if __name__ == "__main__":
    log(f"audit log at {AUDIT_FILE}; serving on :{PORT}")
    threading.Thread(target=mirror.run, args=(INTERVAL, log), daemon=True).start()
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
