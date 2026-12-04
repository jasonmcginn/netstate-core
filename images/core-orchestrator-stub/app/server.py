"""core-orchestrator-stub: a placeholder that implements Core's Orchestrator contract
so the console's chat seam is real before a thinking engine (Hermes or another) is in.

THE CORE ORCHESTRATOR CONTRACT (what the console speaks; any engine implements this,
natively or behind a thin shim, so the console never needs to know which engine it is):

    GET  /health   -> {"ok": true, "engine": "<name>", "model": <str|null>, "ready": <bool>}
                      Whether the orchestrator is up and whether it has a model to think with.
    POST /chat      {"message": "<text>", "session": "<id>"}
                   -> {"ok": true, "engine": "<name>", "reply": "<text>", "ready": <bool>}
                      One turn: the manager says something, the orchestrator answers.

That is the whole surface the console depends on. Swapping engines means pointing
`orchestrator_container` in the manifest at a container that answers these two routes;
the console, the agents, the firewall and the loop do not change. Richer routes
(streaming, tool listing, tool calls to the agents' function servers) are added to the
contract later; they are additive and the console degrades without them.

This stub holds no model, so it cannot reason about Core. It answers the contract,
records nothing, and says plainly that it is a placeholder.
"""
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(os.environ.get("ORCHESTRATOR_PORT", "8000"))
ENGINE = os.environ.get("ORCHESTRATOR_ENGINE", "stub")
SERVER_NAME = "core-orchestrator-stub"

PLACEHOLDER = (
    "I'm the orchestrator placeholder. No thinking engine is connected yet, so I can't "
    "reason about Core or call the agents. The chat path works end to end, though: your "
    "message reached me and this reply came back the same way a real engine's will. "
    "Connect one (Hermes, or another) by pointing orchestrator_container at it; nothing "
    "else in Core has to change. You said: {msg}"
)


def chat(message, session):  # noqa: ARG001 - session kept for the contract; unused here
    msg = (message or "").strip()
    if not msg:
        return {"reply": "Say something and I'll echo it back over the contract.", "ready": False}
    return {"reply": PLACEHOLDER.format(msg=msg[:500]), "ready": False}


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
        if self.path.split("?", 1)[0] == "/health":
            return self._send(200, {"ok": True, "engine": ENGINE, "model": None, "ready": False})
        return self._send(404, {"ok": False, "error": "not found"})

    def do_POST(self):
        if self.path.split("?", 1)[0] != "/chat":
            return self._send(404, {"ok": False, "error": "not found"})
        length = int(self.headers.get("Content-Length", 0) or 0)
        if length > 65536:
            return self._send(413, {"ok": False, "error": "request too large"})
        try:
            payload = json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            return self._send(400, {"ok": False, "error": "bad json"})
        res = chat(payload.get("message", ""), payload.get("session", ""))
        return self._send(200, {"ok": True, "engine": ENGINE, **res})

    def log_message(self, fmt, *args):
        pass


if __name__ == "__main__":
    print(f"[{SERVER_NAME}] engine={ENGINE}; serving the Orchestrator contract on :{PORT}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
