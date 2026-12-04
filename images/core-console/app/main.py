"""core-console: Core's management web shell (version 0.1).

Local only: published on 127.0.0.1. Reads Core's state and shows it; never acts
on systems itself. Panels for what comes next are labelled placeholders.
"""
import os
import re
import time
from pathlib import Path
from urllib.parse import parse_qs, quote

from fastapi import FastAPI, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from jinja2 import Environment, FileSystemLoader, select_autoescape
from markupsafe import Markup, escape

from . import auth, core, investigate, logs, net

VERSION = "0.1.0"
HERE = Path(__file__).parent
STATIC = {
    "console.css": "text/css; charset=utf-8",
    "console.js": "text/javascript; charset=utf-8",
}

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
env = Environment(loader=FileSystemLoader(str(HERE / "templates")), autoescape=select_autoescape(["html"]))


# Links used all over the templates, so any address, name, segment or port can be clicked.
def _nodelink(ip, name=""):
    """An address (with its container name when it has one) -> that node's page."""
    if not ip and not name:
        return ""
    target = name or ip
    text = escape(name) + (Markup(' <span class="muted small">') + escape(ip) + Markup("</span>") if ip else "") if name else escape(ip)
    return Markup('<a class="node-link" href="/node/%s">%s</a>') % (target, text)


def _portlink(proto, port, label=None):
    """A protocol and port -> the page listing every node that uses it."""
    proto, port = str(proto or "").lower(), str(port or "")
    shown = label if label is not None else f"{proto} {port}".strip()
    if proto not in ("tcp", "udp") or not port.isdigit():
        return escape(shown)
    return Markup('<a class="node-link" href="/port/%s/%s">%s</a>') % (proto, port, shown)


def _endlink(name):
    """One end of a firewall rule, which is either a segment or a container."""
    m = core.manifest() or {}
    if name in (m.get("networks") or {}):
        return Markup('<a class="node-link" href="/segment/%s">%s</a>') % (name, name)
    if name in core.known_names(m):
        return Markup('<a class="node-link" href="/node/%s">%s</a>') % (name, name)
    return escape(name)


env.globals.update(nodelink=_nodelink, portlink=_portlink, endlink=_endlink)


def log(msg):
    print(f"[core-console] {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} {msg}", flush=True)


def page(name, status=200, **ctx):
    ctx.setdefault("version", VERSION)
    ctx.setdefault("demo_password", auth.demo())
    ctx.setdefault("demo_user", auth.USER if auth.demo() else "")
    return HTMLResponse(env.get_template(name).render(**ctx), status_code=status)


def who(request):
    return auth.session_user(request.cookies.get(auth.COOKIE))


@app.middleware("http")
async def headers(request: Request, call_next):
    resp = await call_next(request)
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "frame-ancestors 'none'; form-action 'self'; base-uri 'none'"
    )
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Cache-Control"] = "no-store"
    return resp


# ---------------------------------------------------------------- no login needed
@app.get("/health")
def health():
    return JSONResponse({"ok": True, "version": VERSION, "login_configured": auth.configured()})


@app.get("/static/{name}")
def static(name: str):
    if name not in STATIC:
        return Response(status_code=404)
    return Response((HERE / "static" / name).read_bytes(), media_type=STATIC[name])


@app.get("/login")
def login_form(request: Request):
    if who(request):
        return RedirectResponse("/", status_code=303)
    return page("login.html", configured=auth.configured(), locked=auth.locked_for(), error="")


@app.post("/login")
async def login(request: Request):
    form = parse_qs((await request.body()).decode("utf-8", "replace"))
    user = (form.get("user") or [""])[0]
    password = (form.get("password") or [""])[0]
    if not auth.configured():
        return page("login.html", 503, configured=False, locked=0, error="")
    wait = auth.locked_for()
    if wait:
        log(f"login refused while locked: user={user!r}")
        return page("login.html", 429, configured=True, locked=wait, error="")
    if auth.check_password(user, password):
        auth.record_success()
        value, max_age = auth.make_session(user)
        log(f"login ok: user={user!r}")
        resp = RedirectResponse("/", status_code=303)
        resp.set_cookie(auth.COOKIE, value, max_age=max_age, httponly=True, samesite="strict", path="/")
        return resp
    auth.record_failure()
    log(f"login FAILED: user={user!r}")
    time.sleep(1)
    return page("login.html", 401, configured=True, locked=auth.locked_for(), error="That user name and password don't match.")


DECISIONS = {"approve": "approved", "reject": "rejected", "done": "done"}


def _back(form):
    """Where to return after a decision: the container page it was made from, if the form
    named one, otherwise the dashboard. Only a /agent/<name> path is honoured, never a URL."""
    nxt = (form.get("next") or [""])[0]
    return nxt if re.fullmatch(r"/agent/[A-Za-z0-9._-]{1,64}", nxt) else "/"


@app.post("/decide")
async def decide(request: Request):
    """Record your decision on a proposal, through the Audit Logger. The console never
    runs the fix; it records that you approved, rejected, or ran it by hand."""
    user = who(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    # CSRF protection is the session cookie (SameSite=Strict, HttpOnly): a cross-site
    # POST can't carry it, so who() would be empty above. No origin check (it rejected
    # the browser's own 'Origin: null' under the no-referrer policy).
    form = parse_qs((await request.body()).decode("utf-8", "replace"))
    ref = (form.get("ref") or [""])[0]
    action = (form.get("decision") or [""])[0]
    decision = DECISIONS.get(action)
    proposal = core.get_proposal(ref) if ref else None
    if not decision or not proposal:
        return RedirectResponse("/", status_code=303)
    # Approving requires the Policy Checker to pass, re-checked here (not trusting the page).
    if decision == "approved":
        verdict = core.policy_check(ref)
        if not verdict.get("pass"):
            log(f"approve BLOCKED by policy for {ref[:12]} ({verdict.get('rule')}): user={user!r}")
            return RedirectResponse("/", status_code=303)
    verb = {"approved": "Approved", "rejected": "Rejected", "done": "Marked run"}[decision]
    summary = f"{verb}: {proposal.get('summary', '')}"
    ok = core.record_decision(ref, decision, user, summary, proposal.get("severity", ""))
    log(f"decision {decision} on {ref[:12]} by {user!r}: {'recorded' if ok else 'FAILED to record'}")
    return RedirectResponse("/", status_code=303)


@app.post("/baseline-accept")
async def baseline_accept(request: Request):
    """Accept a host's current exposure as its baseline. Records the decision through
    the Audit Logger; Red then compares future probes against it."""
    user = who(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    # CSRF protection is the SameSite=Strict session cookie (see /decide). No origin check.
    form = parse_qs((await request.body()).decode("utf-8", "replace"))
    host = (form.get("host") or [""])[0]
    bl = core.baseline()
    row = next((h for h in bl["hosts"] if h["name"] == host), None)
    if not row:
        return RedirectResponse("/", status_code=303)
    ports = ", ".join(str(p) for p in row["observed"]) or "no ports"
    ok = core.record_decision_generic(user, "baseline.accepted", host,
                                      f"Baseline for {host} accepted: {ports}")
    log(f"baseline accept for {host} by {user!r}: {'recorded' if ok else 'FAILED'}")
    return RedirectResponse(_back(form), status_code=303)


@app.post("/chat")
async def chat(request: Request):
    """Send one message to the orchestrator and record both sides in the transcript.
    The console speaks only the Orchestrator contract; it doesn't know or care which
    engine answers."""
    user = who(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    form = parse_qs((await request.body()).decode("utf-8", "replace"))
    message = (form.get("message") or [""])[0].strip()
    model = (form.get("model") or [""])[0].strip()[:120]
    if message:
        core.chat_append("you", message)
        reply, engine = core.orch_chat(message, session=user, context=investigate.digest(core.manifest()), model=model)
        core.chat_append("orchestrator", reply, engine=engine)
        log(f"chat turn by {user!r} -> engine={engine or 'none'}")
    return RedirectResponse("/#chat", status_code=303)


@app.post("/logout")
def logout(request: Request):
    log(f"logout: user={who(request)!r}")
    resp = RedirectResponse("/login", status_code=303)
    resp.delete_cookie(auth.COOKIE, path="/")
    return resp


# ---------------------------------------------------------------- login needed
def guarded(request):
    """None if signed in; otherwise the response to send instead."""
    if who(request):
        return None
    if request.headers.get("X-Panel") == "1":
        return Response(status_code=401)
    return RedirectResponse("/login", status_code=303)


def status_ctx():
    m = core.manifest()
    rows, extras, error = core.status_rows(m)
    groups = []
    for g in ["Core", "MCP servers", "Agents", "Managed network"]:
        members = [r for r in rows if r["group"] == g]
        if g == "Agents":
            members.sort(key=lambda r: (core.TEAM_ORDER.index(r["team"]) if r["team"] in core.TEAM_ORDER else 9, r["name"]))
        if members:
            groups.append({"name": g, "rows": members})
    return {
        "manifest_found": m is not None,
        "groups": groups,
        "extras": extras,
        "summary": core.summary(rows, error),
        "segments": core.segments(m),
        "rows": rows,
        "project": (m or {}).get("project", {}).get("name", "netstate-core"),
    }


@app.get("/")
def dashboard(request: Request):
    if (r := guarded(request)):
        return r
    m = core.manifest()
    st = status_ctx()
    prop, bl = core.proposals(), core.baseline()
    return page(
        "dashboard.html",
        user=who(request),
        names=core.known_names(m),
        st=st,
        fw=core.firewall(m),
        hist=core.history(),
        fnd=core.findings(),
        inc=core.incidents(),
        aud=core.audit(),
        prop=prop,
        bl=bl,
        chat=core.chat_recent(),
        topics=core.chat_topics(prop, bl),
        future=core.future_panels(st["rows"]),
        rm=core.roadmap(),
        now=time.strftime("%H:%M:%S"),
    )


@app.get("/agent/{name}")
def agent_page(name: str, request: Request):
    """One container's page: what it is, what it has done, and how it is set up."""
    if (r := guarded(request)):
        return r
    m = core.manifest()
    ag = core.agent_detail(m, name)
    if ag is None:
        return page("agent.html", 404, user=who(request), ag=None, cname=name,
                    project=(m or {}).get("project", {}).get("name", "netstate-core"), now=time.strftime("%H:%M:%S"))
    return page("agent.html", user=who(request), ag=ag, cname=name, lv=core.agent_live(m, name), back=f"/agent/{name}",
                project=(m or {}).get("project", {}).get("name", "netstate-core"), now=time.strftime("%H:%M:%S"))


def _project():
    return (core.manifest() or {}).get("project", {}).get("name", "netstate-core")


def _log_filter(store, node, peer, port, proto, kind, direction, rev=""):
    """Turn the filters in a log address into what logs.py matches on, the labels the
    page shows for them, and the cleaned values to carry onto the next link."""
    m = core.manifest()
    flt, chips, qs = {}, [], {}
    ok = re.compile(r"[A-Za-z0-9._:-]{1,64}")
    if node and ok.fullmatch(node):
        nd, _by_name, _by_ip = net.resolve(m, node)
        if nd:
            flt.update(ips=set(nd["ips"]), name=nd["name"]); qs["node"] = node
            chips.append(("node", nd["name"] or node))
            if store == "firewall" and direction in ("in", "out"):
                flt["dir"] = direction; qs["dir"] = direction
                chips.append(("direction", "sent by it" if direction == "out" else "arriving at it"))
            if store == "firewall" and peer and ok.fullmatch(peer):
                pd, _a, _b = net.resolve(m, peer)
                if pd:
                    flt["peer_ips"] = set(pd["ips"]); qs["peer"] = peer
                    chips.append(("with", pd["name"] or peer))
    if store == "firewall":
        if port and re.fullmatch(r"[0-9]{1,5}|ping", port):
            flt["port"] = port; qs["port"] = port; chips.append(("port", port))
        if proto.lower() in ("tcp", "udp", "icmp"):
            flt["proto"] = proto.lower(); qs["proto"] = proto.lower(); chips.append(("protocol", proto.lower()))
        if rev in ("none", "any", "valid"):
            rows = investigate.training_all()
            flt.update(review=rev, status_fn=lambda r: investigate.status_of(r, rows)); qs["rev"] = rev
            chips.append(("review", {"none": "not yet looked at", "any": "looked at", "valid": "marked valid"}[rev]))
    elif kind and re.fullmatch(r"[A-Za-z0-9._ -]{1,64}", kind):
        flt["kind"] = kind; qs["kind"] = kind; chips.append((logs.STORES[store]["kind"], kind))
    return flt, chips, qs


@app.get("/log/{store}")
def log_page(store: str, request: Request, page_no: int = Query(1, alias="page"), q: str = "", sev: str = "",
             node: str = "", peer: str = "", port: str = "", proto: str = "", kind: str = "", dir: str = "", rev: str = ""):
    """A whole log: every entry (paged, searchable), a report, and its raw files. The
    extra filters are what a clicked tag sets: one node, one peer, one port, one kind."""
    if (r := guarded(request)):
        return r
    if store not in logs.STORES:
        return Response(status_code=404)
    q, sev = q.strip()[:200], sev.strip()[:20]
    flt, chips, qs = _log_filter(store, node, peer, port, proto, kind, dir, rev)
    extra = "".join(f"&{k}={quote(v)}" for k, v in qs.items())
    ls = logs.listing(store, page_no, q, sev, flt)
    if store == "firewall":
        investigate.tag_rows(ls["rows"])
    return page("log.html", user=who(request), project=_project(), now=time.strftime("%H:%M:%S"),
                store=store, meta=logs.STORES[store], stores=logs.STORES,
                ls=ls, rep=logs.report(store), rev=qs.get("rev", ""),
                chips=chips, extra=extra, hidden=qs,
                names=core.known_names(core.manifest()))


@app.get("/log/{store}/raw")
def log_raw(store: str, request: Request, file: str = ""):
    """Download one of a log's files exactly as the agent wrote it."""
    if (r := guarded(request)):
        return r
    path = logs.raw_path(store, file) if store in logs.STORES else None
    if not path:
        return Response(status_code=404)
    log(f"raw log downloaded: {store}/{file} by {who(request)!r}")
    return Response(Path(path).read_bytes(), media_type="application/octet-stream",
                    headers={"Content-Disposition": f'attachment; filename="{store}-{file}"'})


@app.get("/log/{store}/csv")
def log_csv(store: str, request: Request, q: str = "", sev: str = "",
            node: str = "", peer: str = "", port: str = "", proto: str = "", kind: str = "", dir: str = "", rev: str = ""):
    """The log (with the same search and filters as the page) as a spreadsheet file."""
    if (r := guarded(request)):
        return r
    if store not in logs.STORES:
        return Response(status_code=404)
    log(f"csv export: {store} by {who(request)!r}")
    flt, _chips, _qs = _log_filter(store, node, peer, port, proto, kind, dir, rev)
    return Response(logs.to_csv(store, q.strip()[:200], sev.strip()[:20], flt), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="core-{store}.csv"'})


@app.get("/record/{store}/{ref}")
def record_page(store: str, ref: str, request: Request):
    """One record: its details, what it is linked to, its place in the chain, and its raw form."""
    if (r := guarded(request)):
        return r
    rc = logs.record(store, ref) if re.fullmatch(r"[0-9a-f]{16,64}", ref) else None
    return page("record.html", 200 if rc else 404, user=who(request), project=_project(),
                now=time.strftime("%H:%M:%S"), rc=rc, store=store, stores=logs.STORES,
                names=core.known_names(core.manifest()))


def _net_page(template, request, status=200, **ctx):
    return page(template, status, user=who(request), project=_project(), now=time.strftime("%H:%M:%S"),
                names=core.known_names(core.manifest()), **ctx)


@app.get("/node/{key}")
def node_page(key: str, request: Request):
    """One network node, by container name or address: what it is connected to and its traffic."""
    if (r := guarded(request)):
        return r
    nd = net.node(core.manifest(), key) if re.fullmatch(r"[A-Za-z0-9._:-]{1,64}", key) else None
    if nd:
        investigate.tag_rows(nd["lines"])
    return _net_page("node.html", request, 200 if nd else 404, nd=nd, key=key)


@app.get("/port/{proto}/{number}")
def port_page(proto: str, number: str, request: Request):
    """One port: every node that uses it."""
    if (r := guarded(request)):
        return r
    ok = proto.lower() in ("tcp", "udp") and number.isdigit() and 0 < int(number) < 65536
    pt = net.port(core.manifest(), proto, number) if ok else None
    if pt:
        investigate.tag_rows(pt["lines"])
    return _net_page("port.html", request, 200 if ok else 404, pt=pt)


@app.get("/segment/{name}")
def segment_page(name: str, request: Request):
    if (r := guarded(request)):
        return r
    sg = net.segment(core.manifest(), name)
    return _net_page("segment.html", request, 200 if sg else 404, sg=sg, key=name)


@app.get("/fwline/{n}")
def fwline_page(n: int, request: Request):
    """One line of the firewall log, explained."""
    if (r := guarded(request)):
        return r
    fl = net.fwline(core.manifest(), n)
    if fl:
        investigate.tag_rows([fl["rec"]])
    return _net_page("fwline.html", request, 200 if fl else 404, fl=fl, n=n)


REVIEW_MSG = {"ok": "Recorded. It is in the audit log and saved as a training example.",
              "noaudit": "Saved as a training example, but the Audit Logger did not answer, so it is not in the audit log.",
              "gone": "That line is no longer in the firewall log.", "bad": "Choose approve, deny, or mark as valid.",
              "fail": "The review could not be saved."}


@app.get("/investigate/{n}")
def investigate_page(n: int, request: Request, msg: str = ""):
    """The full report on the traffic one firewall line belongs to, with a recommended
    action to review."""
    if (r := guarded(request)):
        return r
    rep = investigate.investigate(core.manifest(), n)
    return _net_page("investigate.html", request, 200 if rep else 404, rp=rep, n=n, msg=REVIEW_MSG.get(msg, ""), msg_ok=msg in ("ok",))


@app.post("/investigate/review")
async def investigate_review(request: Request):
    """Record a review of a recommendation: approve it, deny it, or mark the traffic as
    valid. Always takes a note. Goes through the Audit Logger and into the training file."""
    user = who(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    form = parse_qs((await request.body()).decode("utf-8", "replace"))
    one = lambda k: (form.get(k) or [""])[0]
    try:
        n = int(one("line"))
    except ValueError:
        return RedirectResponse("/log/firewall", status_code=303)
    ok, text = investigate.review(core.manifest(), n, user, one("decision"), one("note"), one("preferred"), one("scope"))
    code = "ok" if ok and text == "Recorded." else ("noaudit" if ok else ("gone" if "no longer" in text else ("bad" if "Choose" in text else "fail")))
    log(f"review {one('decision')!r} on firewall line {n} by {user!r}: {text}")
    return RedirectResponse(f"/investigate/{n}?msg={code}#review", status_code=303)


@app.post("/investigate/ask")
async def investigate_ask(request: Request):
    """Hand the report's facts to the orchestrator and show its answer in Talk to Core."""
    user = who(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    form = parse_qs((await request.body()).decode("utf-8", "replace"))
    try:
        rep = investigate.investigate(core.manifest(), int((form.get("line") or [""])[0]))
    except ValueError:
        rep = None
    if rep:
        message = investigate.question_for(rep)
        core.chat_append("you", message)
        reply, engine = core.orch_chat(message, session=user, context=investigate.digest(core.manifest()))
        core.chat_append("orchestrator", reply, engine=engine)
        log(f"report sent to the orchestrator by {user!r} -> engine={engine or 'none'}")
    return RedirectResponse("/#talk", status_code=303)


@app.get("/training")
def training_page(request: Request):
    """Every review so far: the examples Core's recommendations learn from."""
    if (r := guarded(request)):
        return r
    return _net_page("training.html", request, tr=investigate.training_summary(), scopes=investigate.SCOPES)


@app.get("/training/raw")
def training_raw(request: Request):
    if (r := guarded(request)):
        return r
    try:
        data = Path(investigate.TRAINING).read_bytes()
    except OSError:
        data = b""
    return Response(data, media_type="application/octet-stream", headers={"Content-Disposition": 'attachment; filename="core-training.jsonl"'})


@app.get("/panel/agent/{name}")
def agent_live_panel(name: str, request: Request):
    """The live part of a container's page, refreshed like the dashboard panels."""
    if (r := guarded(request)):
        return r
    live = core.agent_live(core.manifest(), name)
    if live is None:
        return Response(status_code=404)
    return page("_agent_live.html", lv=live, back=f"/agent/{name}")


@app.get("/panel/{name}")
def panel(name: str, request: Request):
    if (r := guarded(request)):
        return r
    m = core.manifest()
    if name == "status":
        return page("_status.html", st=status_ctx())  # names link to /agent/<name>
    if name == "firewall":
        return page("_firewall.html", fw=core.firewall(m))
    if name == "history":
        return page("_history.html", hist=core.history())
    if name == "findings":
        return page("_findings.html", fnd=core.findings(), names=core.known_names(m))
    if name == "incidents":
        return page("_incidents.html", inc=core.incidents())
    if name == "audit":
        return page("_audit.html", aud=core.audit(), names=core.known_names(m))
    if name == "baseline":
        return page("_baseline.html", bl=core.baseline())
    if name == "proposals":
        return page("_proposals.html", prop=core.proposals())
    if name == "tabs":
        return page("_tabs.html", prop=core.proposals(), bl=core.baseline())
    if name == "summary":
        st = status_ctx()
        return page("_summary.html", st=st, fw=core.firewall(m), hist=core.history(),
                    fnd=core.findings(), inc=core.incidents())
    return Response(status_code=404)
