"""core-orchestrator: Core's own orchestrator engine.

It implements the Orchestrator contract the console speaks, nothing more:
    GET  /health  -> {ok, engine, model, ready}
    GET  /health  also lists "models": every backend that can be used, local and hosted
    POST /chat     {message, session, context?, model?} -> {ok, engine, reply, ready, model}
                   (context is optional: facts the console attaches, such as its digest
                   of the firewall traffic, which this engine has no mount to read itself)

It calls the model runtime (core-models) for reasoning, with a Core-aware system
prompt (prompt.py). It routes and explains; it never acts on a host. v1 is
chat-with-context: no live state, no tool-calling yet (that is v2, where the model is
given the agents' functions as tools). Built in Core's style and referencing Hermes
Agent's MIT source only for the model-client and (later) tool-loop patterns.
"""
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import urllib.request

from . import llm, prompt, redact, tools

PORT = int(os.environ.get("ORCHESTRATOR_PORT", "8000"))
ENGINE = os.environ.get("ORCHESTRATOR_ENGINE", "core-orchestrator")
MAX_STEPS = int(os.environ.get("ORCHESTRATOR_MAX_STEPS", "4"))
SERVER_NAME = "core-orchestrator"
AUDIT_URL = os.environ.get("CORE_AUDIT_WRITE", "http://agt-white-audit:8000")


def _audit_hosted(backend, chars, redacted):
    """Record that something was sent to a model outside Core. Through the Audit Logger,
    like every other decision and action; a failure to record is logged, not hidden."""
    entry = {"function": "Write-AuditEntry", "args": {
        "actor": ENGINE, "action": "model.hosted-call", "ref": backend, "severity": "",
        "summary": f"{chars} characters sent to hosted model '{backend}'"
                   f"{' with addresses and host names redacted' if redacted else ' WITHOUT redaction'}."}}
    try:
        req = urllib.request.Request(AUDIT_URL + "/call", data=json.dumps(entry).encode(),
                                     headers={"Content-Type": "application/json"}, method="POST")
        urllib.request.urlopen(req, timeout=4).read()
        return True
    except Exception as e:  # noqa: BLE001
        log(f"could not record the hosted call in the audit log ({e.__class__.__name__})")
        return False


def log(msg):
    print(f"[{SERVER_NAME}] {msg}", flush=True)


def _run_tool_calls(tool_calls, messages, used):
    """Execute each tool call the model asked for and append its result to the messages."""
    for tc in tool_calls:
        fn = tc.get("function", {}) or {}
        name = fn.get("name", "")
        try:
            args = json.loads(fn.get("arguments") or "{}")
        except ValueError:
            args = {}
        result = tools.dispatch(name, args)
        used.append(name)
        messages.append({"role": "tool", "tool_call_id": tc.get("id", ""),
                         "name": name, "content": json.dumps(result)[:6000]})


def _facts(context):
    """Core's current state, gathered before the model is asked anything: the status
    snapshot from the engine's own read-only tool, plus whatever the console attached
    (its digest of the firewall traffic). A small model does not reliably choose to call
    a tool, so the facts are put in front of it rather than left for it to fetch."""
    parts = []
    if context:
        parts.append(str(context)[:5000])
    try:
        parts.append("Status snapshot (core_status): " + json.dumps(tools.dispatch("core_status", {}))[:2500])
    except Exception:  # noqa: BLE001 - a tool failing must not stop the answer
        pass
    return "\n\n".join(parts)


def _answer(messages, reply, facts, used, model=""):
    """Never hand back an empty reply. If the model said nothing, ask once more in plain
    words with no tools; if it still says nothing, give the facts themselves."""
    if (reply or "").strip():
        return {"reply": reply.strip(), "ready": True, "tools_used": used}
    again = [m for m in messages if m.get("role") in ("system", "user")]
    again.append({"role": "user", "content": "Answer the question now in a few plain sentences, using only the facts given above. Do not call a tool."})
    retry, err = llm.chat(again, model=model)
    if not err and retry.strip():
        return {"reply": retry.strip(), "ready": True, "tools_used": used}
    log("the model returned nothing twice; answering with the facts directly")
    if facts:
        return {"reply": "The model did not produce an answer, so here is what Core's records show right now:\n\n" + facts[:3500],
                "ready": True, "tools_used": used}
    return {"reply": "The model did not produce an answer, and I have no facts to show. Check the dashboard tabs for the current state.",
            "ready": True, "tools_used": used}


def handle_chat(message, session, context="", model=""):  # noqa: ARG001 - session reserved for per-session memory
    """Answer one turn. Core's current facts are gathered first and given to the model
    with the question; the model may also call read-only tools (tools.py) for more
    detail. Read-only throughout: the engine never acts on a host."""
    msg = (message or "").strip()
    backend, detail = llm.pick(model)
    ready = backend is not None
    if not msg:
        return {"reply": "Ask Core something and I'll answer.", "ready": ready}
    if not ready:
        return {"reply": f"I can't use that model: {detail}.", "ready": False}
    name = backend["name"]

    facts = _facts(context)
    asked = (f"Facts from Core's records right now (read-only, current):\n{facts}\n\nThe operator asks: {msg}\n\n"
             "Answer from these facts. Name the hosts, ports and counts that matter. If the facts do not cover it, say so.") if facts else msg
    # A hosted model is outside Core. Swap addresses and host names for placeholders on
    # the way out (unless this backend is set not to), record the call, and give it no
    # tools: it answers from the facts it was sent, and nothing more is fetched for it.
    back = {}
    if backend["hosted"]:
        if backend["redact"]:
            asked, back = redact.redact(asked)
            facts_out = redact.redact(facts)[0]
        else:
            facts_out = facts
        _audit_hosted(name, len(asked) + len(prompt.SYSTEM), backend["redact"])
        reply, err = llm.chat([{"role": "system", "content": prompt.SYSTEM}, {"role": "user", "content": asked}], model=name)
        if err:
            return {"reply": f"The hosted model '{name}' could not answer: {err}.", "ready": True, "model": name, "hosted": True}
        res = _answer([{"role": "system", "content": prompt.SYSTEM}, {"role": "user", "content": asked}], reply, facts_out, [], model=name)
        res["reply"] = redact.restore(res["reply"], back)
        res.update(model=name, hosted=True, redacted=backend["redact"])
        return res

    messages = [{"role": "system", "content": prompt.SYSTEM},
                {"role": "user", "content": asked}]
    used = []
    for _ in range(MAX_STEPS):
        m, err = llm.chat_raw(messages, tools=tools.SCHEMAS, model=name)
        if err:
            # the runtime may not accept tools; fall back to a plain answer once
            reply, err2 = llm.chat(messages, model=name)
            if err2:
                return {"reply": f"I couldn't get an answer from the model: {err2}.", "ready": True, "model": name}
            return {**_answer(messages, reply, facts, used, model=name), "model": name}
        calls = m.get("tool_calls") or []
        if not calls:
            return {**_answer(messages, m.get("content", ""), facts, used, model=name), "model": name}
        messages.append(m)                       # the assistant turn that requested the tools
        _run_tool_calls(calls, messages, used)
    # out of tool steps: ask for a final answer from what was gathered, no more tools
    messages.append({"role": "user", "content": "Answer now, from the data you have."})
    reply, err = llm.chat(messages, model=name)
    if err:
        return {**_answer(messages, "", facts, used, model=name), "model": name}
    return {**_answer(messages, reply, facts, used, model=name), "model": name}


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
            ready, _ = llm.available()
            found, _err = llm.models()
            return self._send(200, {"ok": True, "engine": ENGINE, "model": llm.MODEL, "ready": ready,
                                    "models": found, "gateway": llm.gateway_state()})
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
        res = handle_chat(payload.get("message", ""), payload.get("session", ""), payload.get("context", ""),
                          str(payload.get("model", ""))[:120])
        return self._send(200, {"ok": True, "engine": ENGINE, **res})

    def log_message(self, fmt, *args):
        pass


if __name__ == "__main__":
    log(f"engine={ENGINE}, model={llm.MODEL}, runtime={llm.MODELS_URL}; serving the Orchestrator contract on :{PORT}")
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
