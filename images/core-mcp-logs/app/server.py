"""core-mcp-logs: the function server.

A tiny, fixed protocol so an agent (or Hermes, later) can discover and call the
log functions without any free-form input becoming a command:

    GET  /health              -> {"ok": true}
    GET  /functions           -> the function catalogue (names, params)
    POST /call                 {"function": "<name>", "args": {...}} -> {"ok", "result"}

Only the functions listed below exist; every other function name, path, or method
is refused. Read-only: nothing here writes to disk.
"""
import json
import os
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import logs

PORT = int(os.environ.get("MCP_PORT", "8000"))
SERVER_NAME = "core-mcp-logs"
MAX_LIMIT = 5000

# The catalogue. Each function names its args and their types, so the server can
# check them and an agent can read what's available.
FUNCTIONS = {
    "Read-LogSlice": {
        "description": "Raw log lines from one source, from a cursor. Read-only.",
        "args": {
            "source": {"type": "enum", "values": list(logs.SOURCES), "required": True},
            "cursor": {"type": "int", "required": False},
            "limit": {"type": "int", "required": False},
        },
    },
    "Get-NewEvents": {
        "description": "Parsed events since a cursor (fw parsed into fields). Read-only.",
        "args": {
            "source": {"type": "enum", "values": list(logs.SOURCES), "required": True},
            "cursor": {"type": "int", "required": False},
            "limit": {"type": "int", "required": False},
        },
    },
    "Get-FirewallDrops": {
        "description": "Recent CORE-DROP traffic grouped by source (counts, distinct ports/hosts). Read-only.",
        "args": {
            "scan": {"type": "int", "required": False},
        },
    },
    "Find-AuthFailures": {
        "description": "Recent failed SSH logins grouped by source IP. Read-only.",
        "args": {
            "scan": {"type": "int", "required": False},
        },
    },
}


def _check_args(spec, args):
    clean = {}
    for name, rule in spec["args"].items():
        if name not in args or args[name] is None:
            if rule.get("required"):
                raise ValueError(f"missing argument '{name}'")
            continue
        v = args[name]
        if rule["type"] == "enum":
            if v not in rule["values"]:
                raise ValueError(f"'{name}' must be one of {rule['values']}")
        elif rule["type"] == "int":
            try:
                v = int(v)
            except (TypeError, ValueError):
                raise ValueError(f"'{name}' must be a whole number")
            if v < 0:
                raise ValueError(f"'{name}' must not be negative")
        clean[name] = v
    extra = set(args) - set(spec["args"])
    if extra:
        raise ValueError(f"unknown argument(s): {', '.join(sorted(extra))}")
    return clean


def call(function, args):
    spec = FUNCTIONS.get(function)
    if not spec:
        raise KeyError(function)
    a = _check_args(spec, args or {})
    limit = min(int(a.get("limit", 1000)), MAX_LIMIT)
    if function == "Read-LogSlice":
        lines, cursor, size = logs.read_slice(a["source"], a.get("cursor", 0), limit=limit)
        return {"source": a["source"], "lines": lines, "cursor": cursor, "size": size}
    if function == "Get-NewEvents":
        events, cursor, size = logs.get_new_events(a["source"], a.get("cursor", 0), limit=limit)
        return {"source": a["source"], "events": events, "cursor": cursor, "size": size}
    if function == "Get-FirewallDrops":
        scan = min(int(a.get("scan", 2000)), MAX_LIMIT)
        return {"sources": logs.firewall_drops(scan=scan)}
    if function == "Find-AuthFailures":
        scan = min(int(a.get("scan", 2000)), MAX_LIMIT)
        return {"sources": logs.auth_failures(scan=scan)}
    raise KeyError(function)  # unreachable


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
        if length > 1_000_000:
            return self._send(413, {"error": "request too large"})
        try:
            payload = json.loads(self.rfile.read(length) or b"{}")
            function = payload.get("function", "")
            result = call(function, payload.get("args") or {})
        except KeyError as e:
            return self._send(404, {"ok": False, "error": f"no such function: {e.args[0]}"})
        except ValueError as e:
            return self._send(400, {"ok": False, "error": str(e)})
        except Exception as e:  # noqa: BLE001
            return self._send(500, {"ok": False, "error": f"{e.__class__.__name__}: {e}"})
        return self._send(200, {"ok": True, "server": SERVER_NAME, "time": int(time.time()),
                                "function": function, "result": result})

    # Reads and writes that aren't the two routes above are refused.
    def _refuse(self):
        self._send(405, {"error": "core-mcp-logs serves GET /functions and POST /call only"})

    do_PUT = do_DELETE = do_PATCH = do_OPTIONS = _refuse

    def log_message(self, fmt, *args):
        pass  # quiet; the agent's own log records what it asked for


if __name__ == "__main__":
    print(f"[{SERVER_NAME}] read-only on :{PORT}, logs at {logs.LOGS}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
