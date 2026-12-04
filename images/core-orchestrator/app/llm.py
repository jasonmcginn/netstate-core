"""The model client: which models Core can use, and how to ask one.

Everything is reached over the OpenAI-compatible chat API (/v1/chat/completions), the
common standard. There are two kinds of backend:

  local    Every model pulled into the model runtime (CORE_MODELS: core-models, Ollama).
           Asked directly. Nothing leaves this machine. This is the default, and it
           keeps working whether or not a gateway exists.

  hosted   Models listed in MODEL_BACKENDS (from the manifest's models.hosted list),
           asked through the model gateway (CORE_GATEWAY: LiteLLM, in the Egress
           Gatekeeper container). The gateway holds the provider keys; the engine holds
           only the gateway's key. Hosted models are only offered while the gateway
           answers and lists them.

The default model is ORCHESTRATOR_MODEL. A question can name another backend.
"""
import json
import os
import urllib.error
import urllib.request

MODELS_URL = os.environ.get("CORE_MODELS", "http://core-models:11434").rstrip("/")
GATEWAY_URL = os.environ.get("CORE_GATEWAY", "").rstrip("/")
GATEWAY_KEY = os.environ.get("CORE_GATEWAY_KEY", "") or os.environ.get("LITELLM_MASTER_KEY", "")
MODEL = os.environ.get("ORCHESTRATOR_MODEL", "qwen2.5:1.5b")
TIMEOUT = int(os.environ.get("ORCHESTRATOR_TIMEOUT", "120"))
# name -> {"hosted": bool, "redact": bool}; set by Deploy-Core from the manifest's models list.
try:
    BACKENDS = json.loads(os.environ.get("MODEL_BACKENDS", "") or "{}")
    if not isinstance(BACKENDS, dict):
        BACKENDS = {}
except ValueError:
    BACKENDS = {}


def _get(url, headers=None, timeout=5):
    req = urllib.request.Request(url, headers=headers or {})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())


def _auth():
    return {"Authorization": f"Bearer {GATEWAY_KEY}"} if GATEWAY_URL and GATEWAY_KEY else {}


def _hosted_names():
    return [n for n, meta in BACKENDS.items() if isinstance(meta, dict) and meta.get("hosted")]


def models():
    """(list, error): every model the engine can use right now, as
    {name, hosted, redact, default}. Local models never leave the machine. The error is
    only about the local runtime; a gateway that is down just means no hosted models."""
    out, err = [], None
    try:
        body = _get(MODELS_URL + "/api/tags")
        names = [m.get("name", "") for m in (body.get("models") or []) if m.get("name")]
    except (urllib.error.URLError, OSError, ValueError) as e:
        names, err = [], f"model runtime not reachable ({e.__class__.__name__})"
    for n in names:
        out.append({"name": n, "hosted": False, "redact": False,
                    "default": n == MODEL or n.split(":", 1)[0] == MODEL.split(":", 1)[0] and not any(x == MODEL for x in names)})
    if GATEWAY_URL and _hosted_names():
        try:
            body = _get(GATEWAY_URL + "/v1/models", _auth())
            served = {m.get("id", "") for m in (body.get("data") or [])}
        except (urllib.error.URLError, OSError, ValueError):
            served = set()
        for n in _hosted_names():
            if n in served and not any(m["name"] == n for m in out):
                out.append({"name": n, "hosted": True, "redact": bool(BACKENDS[n].get("redact", True)), "default": n == MODEL})
    if out and err:
        err = None
    return out, err


def gateway_state():
    """'off' (not configured), 'up' or 'down'."""
    if not GATEWAY_URL:
        return "off"
    try:
        _get(GATEWAY_URL + "/v1/models", _auth())
        return "up"
    except (urllib.error.URLError, OSError, ValueError):
        return "down"


def pick(name=""):
    """The backend to use for a question: the one named, if it exists, else the default."""
    found, err = models()
    if err:
        return None, err
    want = (name or "").strip()
    if want:
        hit = next((m for m in found if m["name"] == want), None)
        if not hit:
            return None, f"there is no model called '{want}' (have: {', '.join(m['name'] for m in found) or 'none'})"
        return hit, None
    hit = next((m for m in found if m["default"]), None)
    if not hit:
        return None, f"model '{MODEL}' is not available (have: {', '.join(m['name'] for m in found) or 'none'})"
    return hit, None


def available():
    """(ok, detail): whether the default model can be used."""
    hit, err = pick("")
    return (True, hit["name"]) if hit else (False, err)


def chat_raw(messages, tools=None, model=""):
    """Send OpenAI-style messages (optionally offering tools) to a model; return
    (assistant_message_dict, error_or_None). The message may carry tool_calls."""
    body_in = {"model": model or MODEL, "messages": messages, "stream": False}
    if tools:
        body_in["tools"] = tools
    hosted = bool(GATEWAY_URL) and (model or MODEL) in _hosted_names()
    base = GATEWAY_URL if hosted else MODELS_URL
    req = urllib.request.Request(
        base + "/v1/chat/completions",
        data=json.dumps(body_in).encode(), headers={"Content-Type": "application/json", **(_auth() if hosted else {})}, method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            body = json.loads(r.read())
    except urllib.error.HTTPError as e:
        detail = ""
        try:
            detail = json.loads(e.read()).get("error", {}).get("message", "")[:160]
        except Exception:  # noqa: BLE001
            pass
        return None, f"the model refused the request (HTTP {e.code}{': ' + detail if detail else ''})"
    except (urllib.error.URLError, OSError, ValueError) as e:
        return None, f"the model did not answer ({e.__class__.__name__})"
    try:
        return body["choices"][0]["message"], None
    except (KeyError, IndexError, TypeError):
        return None, "the model returned an unexpected response"


def chat(messages, model=""):
    """Plain-text convenience: return (reply_text, error_or_None), no tools."""
    m, err = chat_raw(messages, model=model)
    if err:
        return "", err
    return (m or {}).get("content", "") or "", None
