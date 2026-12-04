"""Investigate a piece of traffic: one firewall line, followed back to why it happened.

From a single log line this builds a report a person can act on:

  1. the traffic itself, and how often it has happened;
  2. what allowed or dropped it (the rule, or that no rule names it);
  3. who sent it: what that node is, what it normally does, what else it has tried;
  4. where it was going, and whether anything listens there;
  5. what the agents already know about either end;
  6. an assessment with its reasons, and a recommended action with the exact steps
     and their undo.

Nothing here acts. The recommendation is for a person to review: approve it or deny it,
always with room to say why. Every review is recorded through the Audit Logger and kept
as a training example; the next investigation of the same traffic reads those examples
first, so a recommendation you denied is not offered again as the first choice.

Rules decide the assessment (scripts before AI). The local model is not needed for any
of it; "Ask Core" on the report hands the model the facts if you want its commentary.
"""
import hashlib
import json
import os
import time

from . import core, logs, net

TRAINING = os.environ.get("CORE_TRAINING", "/data/training.jsonl")

# What a blocked outbound port usually means, in plain words.
OUTBOUND = {
    "53": "a DNS lookup (it is trying to turn a name into an address)",
    "80": "plain web traffic (often an update check or a download)",
    "443": "encrypted web traffic (often an update check, telemetry or an API call)",
    "123": "a clock sync (NTP)",
    "25": "outgoing mail", "587": "outgoing mail", "22": "an outgoing SSH connection",
}
RISKY = {"23": "Telnet", "3389": "Remote Desktop", "3306": "MySQL", "5432": "PostgreSQL", "445": "Windows file sharing",
         "5900": "VNC", "6379": "Redis", "27017": "MongoDB", "4444": "a common remote-shell port", "21": "FTP"}


def flow_key(rec):
    """The traffic a line belongs to: same source, destination, protocol, port and outcome."""
    raw = "|".join([rec["src"], rec["dst"], rec["proto"], rec["port"], rec["kind"]])
    return hashlib.sha256(raw.encode()).hexdigest()[:24]


# ---------------------------------------------------------------- training examples
def training_all():
    out = []
    try:
        with open(TRAINING, encoding="utf-8", errors="replace") as f:
            for line in f:
                try:
                    r = json.loads(line)
                except ValueError:
                    continue
                if isinstance(r, dict):
                    out.append(r)
    except OSError:
        pass
    return out


def training_add(entry):
    try:
        os.makedirs(os.path.dirname(TRAINING), exist_ok=True)
        with open(TRAINING, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
            f.flush()
            os.fsync(f.fileno())
        return True
    except OSError:
        return False


# A review can cover just the exact traffic, everything between the two nodes, or
# everything the source sends (with the same outcome). "Valid" marks traffic a person
# has looked at and knows to be fine, such as Red's own test probing.
SCOPES = {"flow": "this exact traffic", "pair": "everything between these two nodes", "source": "everything this source sends"}


def _covers(entry, rec):
    t = entry.get("traffic") or {}
    if t.get("kind") != rec["kind"] or t.get("src") != rec["src"]:
        return False
    scope = entry.get("scope", "flow")
    if scope == "source":
        return True
    if t.get("dst") != rec["dst"]:
        return False
    return scope == "pair" or (t.get("proto") == rec["proto"] and t.get("port") == rec["port"])


def reviews_for(rec, rows=None):
    """Every review that covers a firewall line, oldest first."""
    return [t for t in (training_all() if rows is None else rows) if _covers(t, rec)]


def status_of(rec, rows):
    """The latest review covering a line, as the small tag a log row shows, or None."""
    hit = None
    for t in rows:
        if _covers(t, rec):
            hit = t
    if not hit:
        return None
    d = hit.get("decision")
    return {"decision": d, "label": {"valid": "valid", "approved": "reviewed", "denied": "reviewed"}.get(d, "reviewed"),
            "level": "ok" if d == "valid" else "off", "by": hit.get("user", ""), "time": hit.get("time", ""),
            "title": f"{'Marked valid' if d == 'valid' else 'Reviewed (' + str(d) + ')'} by {hit.get('user', '?')} on {hit.get('time', '')}"
                     f"{': ' + hit['note'] if hit.get('note') else ''}"}


def tag_rows(rows_):
    """Add each firewall row's review status (row["review"]) in one pass."""
    all_ = training_all()
    for r in rows_:
        r["review"] = status_of(r, all_) if all_ else None
    return rows_


def training_summary():
    rows = training_all()
    by_case, counts = {}, {"approved": 0, "denied": 0, "valid": 0}
    for r in rows:
        counts[r.get("decision", "")] = counts.get(r.get("decision", ""), 0) + 1
        c = by_case.setdefault(r.get("case_title", r.get("case", "?")), {"approved": 0, "denied": 0, "valid": 0})
        c[r.get("decision", "denied")] = c.get(r.get("decision", "denied"), 0) + 1
    notes = sum(1 for r in rows if (r.get("note") or "").strip())
    return {"rows": list(reversed(rows)), "total": len(rows), "counts": counts, "notes": notes,
            "by_case": sorted(by_case.items(), key=lambda kv: -(kv[1]["approved"] + kv[1]["denied"]))}


# ---------------------------------------------------------------- the investigation
def _describe(m, nd, by_ip):
    """What a node is, in words, for the report."""
    name = nd["name"]
    info = core.agent_catalogue().get(name) or {}
    if nd["kind"] == "unknown":
        seg = nd["segments"][0] if nd["segments"] else ""
        where = f"an address on {seg} that no container in the manifest owns" if seg else "an address outside every Core segment"
        return {"title": nd["ips"][0], "what": where, "does": [], "known": False, "outside": not seg}
    return {"title": info.get("title") or name, "what": info.get("role") or f"a {nd['kind']} container", "does": info.get("does") or [],
            "known": True, "outside": False}


def _action(key, title, why, steps, effect, changes):
    return {"id": key, "title": title, "why": why, "steps": steps, "effect": effect, "changes": changes}


def _keep_dropping(why):
    return _action("keep-dropping", "Keep dropping it (no change)", why,
                   [{"describe": "Nothing to run. The firewall is default-deny and already drops this traffic, and logs each attempt.",
                     "run": "", "undo": ""}],
                   "Nothing changes. The traffic stays blocked and each attempt keeps appearing in the firewall log.", False)


def _no_action(why):
    return _action("no-action", "No action needed", why,
                   [{"describe": "Nothing to run. This traffic is covered by a rule and is behaving as the rule intends.", "run": "", "undo": ""}],
                   "Nothing changes.", False)


def _allow_rule(rec, src_name, dst_name, src_seg):
    frm = src_name or src_seg or rec["src"]
    to = dst_name or rec["dst"]
    ports = f", ports: [{rec['port']}]" if rec["port"] and rec["port"] != "ping" else ""
    line = f"    - {{ from: {frm}, to: {to}, protocol: {rec['proto']}{ports}, why: '<say why this is needed>' }}"
    return _action("allow-rule", "Allow it: add a firewall rule",
                   "Use this only if this traffic is supposed to work. It opens a path that is closed today.",
                   [{"describe": "Add this line under firewall: allow: in core-manifest.yaml (and write the reason in 'why')", "run": line,
                     "undo": "Delete the line again."},
                    {"describe": "Regenerate the rules and load them", "run": "Deploy-Core.ps1 -Action Up",
                     "undo": "Deploy-Core.ps1 -Action Up (after deleting the line)"},
                    {"describe": "Confirm it does only what you meant", "run": "Test-CoreNetwork.ps1", "undo": ""}],
                   f"{frm} will be able to reach {to} on {rec['proto']} {rec['port']}. Everything else stays dropped.", True)


def _contain(rec):
    s = rec["src"]
    return _action("contain-source", "Contain the source: block it explicitly at the firewall",
                   "Its traffic is already dropped; this makes the block explicit, logs it under its own tag, and flags the host for review.",
                   [{"describe": "Add an explicit, logged block for the source at the firewall",
                     "run": f"On core-fw: iptables -I FORWARD 1 -s {s} -j NFLOG --nflog-prefix CORE-BLOCK --nflog-group 1; iptables -I FORWARD 2 -s {s} -j DROP",
                     "undo": f"On core-fw: iptables -D FORWARD -s {s} -j DROP; iptables -D FORWARD -s {s} -j NFLOG --nflog-prefix CORE-BLOCK --nflog-group 1"},
                    {"describe": f"Review the host at {s}: find out what is generating this traffic and whether it should be",
                     "run": "On that host: ss -tunp   (which process owns the connections)   and check its recent logins and scheduled jobs",
                     "undo": "(review only; nothing to undo)"}],
                   f"Everything from {s} is blocked and logged as CORE-BLOCK until you remove the block. To make it permanent, record it in the manifest.", True)


def _inspect_host(rec, name):
    host = name or rec["src"]
    return _action("inspect-host", f"Find out what on {host} is sending it",
                   "The firewall is doing its job; the open question is why this host is trying at all.",
                   [{"describe": "See which process owns the outgoing connections",
                     "run": f"docker exec {host} ss -tunp" if name else "On that host: ss -tunp", "undo": "(read-only; nothing to undo)"},
                    {"describe": "Check what was installed or scheduled recently on it",
                     "run": f"docker exec {host} sh -c 'ls -lt /etc/cron* 2>/dev/null | head; ps aux --sort=start_time | tail -15'" if name else "On that host: list scheduled jobs and recent processes",
                     "undo": "(read-only; nothing to undo)"}],
                   "Nothing changes. You learn which program is responsible, which decides whether to remove it, reconfigure it, or leave it.", False)


def investigate(m, line_no):
    """The full report for one firewall line. None if the line is not in the log."""
    recs, _ = logs.load("firewall")
    rec = next((r for r in recs if r["line"] == line_no), None)
    if rec is None:
        return None
    by_name, by_ip = net.index(m)
    rules_ = (m or {}).get("rules", {}) or {}
    src, _a, _b = net.resolve(m, rec["src"])
    dst, _a, _b = net.resolve(m, rec["dst"])
    src_d, dst_d = _describe(m, src, by_ip), _describe(m, dst, by_ip)
    src_seg, dst_seg = net.segment_of(m, rec["src"]), net.segment_of(m, rec["dst"])
    seg_role = lambda s: ((m or {}).get("networks", {}).get(s, {}) or {}).get("role", "") if s else ""
    rule = net.rule_for(m, by_name, rec)
    key = flow_key(rec)

    # --- how this source behaves, from the whole firewall log
    same = [r for r in recs if flow_key(r) == key]
    from_src = [r for r in recs if r["src"] == rec["src"]]
    to_dst = [r for r in from_src if r["dst"] == rec["dst"]]
    ports_tried = sorted({r["port"] for r in to_dst if r["port"] and r["port"] != "ping"}, key=lambda p: int(p) if p.isdigit() else 0)
    dropped_ports = sorted({r["port"] for r in to_dst if r["kind"] == "drop" and r["port"] and r["port"] != "ping"}, key=lambda p: int(p) if p.isdigit() else 0)
    dsts_tried = sorted({r["dst"] for r in from_src})
    src_allow = sum(1 for r in from_src if r["kind"] == "allow")
    src_drop = len(from_src) - src_allow
    usual = {}
    for r in from_src:
        if r["kind"] == "allow":
            k = (r["dst"], r["proto"], r["port"])
            usual[k] = usual.get(k, 0) + 1
    usual_rows = [{"dst": k[0], "dst_name": by_ip.get(k[0], ""), "proto": k[1], "port": k[2], "n": n}
                  for k, n in sorted(usual.items(), key=lambda kv: -kv[1])[:6]]

    # --- the destination: does anything listen there?
    bl = {h["name"]: h for h in core.baseline()["hosts"]}
    dst_bl = bl.get(dst["name"]) if dst["name"] else None
    listening = None
    if dst_bl is not None and rec["proto"] == "tcp" and rec["port"].isdigit():
        listening = int(rec["port"]) in [int(p) for p in dst_bl["observed"]]

    # --- what the agents already know about either end
    ips = {rec["src"], rec["dst"]}
    names = {n for n in (src["name"], dst["name"]) if n}
    def about(e):
        return e.get("src") in ips or e.get("host") in names
    fnd = [e for e in core.findings(limit=400)["events"] if about(e)][:12]
    inc = [e for e in core.incidents(limit=400)["events"] if about(e)][:8]
    collected = []
    def add(agent, what, n, link):
        collected.append({"agent": agent, "what": what, "n": n, "link": link})
    add(rules_.get("firewall_container", "core-fw"), "firewall log lines for this exact traffic", len(same), f"/log/firewall?node={rec['src']}&peer={rec['dst']}&dir=out&proto={rec['proto']}&port={rec['port'] or 'ping'}&sev={rec['kind']}")
    by_agent = {}
    for e in fnd:
        by_agent[e.get("agent", "?")] = by_agent.get(e.get("agent", "?"), 0) + 1
    for agent, n in sorted(by_agent.items()):
        add(agent, "findings about the source or the destination", n, f"/log/findings?node={src['name'] or rec['src']}")
    if inc:
        add("agt-blue-triage", "rated incidents about the source or the destination", len(inc), f"/log/incidents?node={src['name'] or rec['src']}")
    if dst_bl is not None:
        add(rules_.get("prober_container", "agt-red-emulator"), "the destination's open ports and accepted baseline", 1, f"/node/{dst['name']}#ports")
    prior = reviews_for(rec)
    if prior:
        add("you", "earlier reviews of this same traffic", len(prior), "/training")

    # --- the assessment: rules, each with its reasons
    reasons, case, title, level, confidence = [], "", "", "low", "medium"
    is_prober = src["name"] and src["name"] == rules_.get("prober_container")
    is_health = src["name"] and src["name"] == rules_.get("health_container")
    primary, alternatives = None, []
    port_note = RISKY.get(rec["port"])

    if rec["kind"] == "allow":
        case, title, level, confidence = "allowed-by-rule", "Allowed, as a rule intends", "low", "high"
        if rule:
            reasons.append(f"Allow rule {rule['n']} covers it: {rule['from']} to {rule['to']}, {rule['protocol']} {', '.join(rule['ports']) or ''} ({rule['why'] or 'no reason written'}).")
        else:
            reasons.append("No current rule covers it, so the rules have probably changed since this line was logged.")
            confidence = "low"
        if is_health:
            reasons.append("The sender is the Health Checker, and this is one of the service checks its rules allow.")
        reasons.append(f"This exact traffic has been allowed {len(same)} time{'s' if len(same) != 1 else ''}.")
        if inc:
            reasons.append(f"Triage has {len(inc)} incident{'s' if len(inc) != 1 else ''} involving one of these nodes: worth reading before trusting the path.")
            level, confidence = "medium", "medium"
        primary = _no_action("It is covered by an allow rule and nothing the agents have raised says the rule is being misused." if not inc else
                             "The rule allows it. Read the linked incidents; if they show misuse, tighten the rule in the manifest.")
    elif is_prober:
        case, title, level, confidence = "red-probe", "Expected: this is Red probing, and the firewall dropping it", "low", "high"
        reasons.append("The sender is the Baseline Watcher (Red), whose job is to probe the managed hosts constantly.")
        reasons.append("Red has no rule into anything, so the firewall drops what it sends there. That is the design working.")
        reasons.append("The Monitor treats Red's address as a known prober, so this raises no finding.")
        primary = _keep_dropping("This is Core testing itself. Allowing it would open a path that nothing needs.")
    elif dst_d["outside"] and not src_d["outside"]:
        case, title, level, confidence = "blocked-egress", "A node inside Core tried to reach outside, and was stopped", "medium", "high"
        reasons.append(f"The destination {rec['dst']} is not on any Core segment: this is an attempt to leave Core.")
        reasons.append(f"{rec['proto']} {rec['port']} outbound is usually {OUTBOUND.get(rec['port'], 'a connection to an outside service')}.")
        reasons.append("Core is offline by design: no segment has a route out, and the firewall logs every attempt. This is that proof at work.")
        reasons.append(f"It has tried this {len(same)} time{'s' if len(same) != 1 else ''}; from this node, {len([d for d in dsts_tried if not net.segment_of(m, d)])} outside address{'es' if len([d for d in dsts_tried if not net.segment_of(m, d)]) != 1 else ''} in all.")
        if src["kind"] != "managed":
            level = "high"
            reasons.append("The sender is one of Core's own containers, which should never call out. Treat this as a fault to find.")
        primary = _keep_dropping("Core is meant to be offline. The block is correct; the useful question is which program is trying.")
        alternatives = [_inspect_host(rec, src["name"])]
    elif seg_role(dst_seg) == "management" and seg_role(src_seg) != "management":
        case, title, level, confidence = "reach-management", "Something outside the management segment tried to reach Core itself", "high", "high"
        reasons.append(f"The destination {dst_d['title']} is on {dst_seg}, Core's management segment. Nothing on the managed network has a reason to go there.")
        reasons.append(f"The sender is {src_d['title']} on {src_seg or 'no Core segment'}.")
        reasons.append(f"It has tried {len(dropped_ports) or 1} port{'s' if len(dropped_ports) != 1 else ''} on this destination, {src_drop} dropped connection{'s' if src_drop != 1 else ''} in all.")
        primary = _contain(rec)
        alternatives = [_keep_dropping("The firewall already drops it. Choose this if you know why it happened and it will stop."), _inspect_host(rec, src["name"])]
    elif len(dropped_ports) >= 5:
        case, title, level, confidence = "port-scan", "A port scan: one source working through many ports", "high" if not src_d["known"] else "medium", "high"
        reasons.append(f"From {src_d['title']}, {len(dropped_ports)} different ports were dropped on {dst_d['title']}: {', '.join(dropped_ports[:14])}{'...' if len(dropped_ports) > 14 else ''}.")
        reasons.append("Trying many ports in turn is what a scanner does when it is mapping what a host exposes.")
        if port_note:
            reasons.append(f"This line is port {rec['port']} ({port_note}), a service scanners look for.")
        if fnd:
            reasons.append(f"The agents have raised {len(fnd)} finding{'s' if len(fnd) != 1 else ''} about these nodes, linked below.")
        primary = _contain(rec)
        alternatives = [_keep_dropping("Every attempt is already dropped. Choose this if the scan is known and harmless (a test you ran)."), _inspect_host(rec, src["name"])]
    elif listening is True and len(same) >= 3:
        case, title, level, confidence = "blocked-but-listening", "Repeated attempts to reach a service that is running, with no rule for it", "medium", "low"
        reasons.append(f"{dst_d['title']} has {rec['proto']} {rec['port']} open (Red sees it), so something is there to answer.")
        reasons.append(f"{src_d['title']} has tried it {len(same)} times and been dropped every time: no allow rule names this path.")
        reasons.append("This is either a legitimate connection that was never given a rule, or something that should not be trying. Only you know which.")
        primary = _keep_dropping("Default-deny is the safe answer until someone says this path is needed.")
        alternatives = [_allow_rule(rec, src["name"], dst["name"], src_seg), _inspect_host(rec, src["name"])]
    else:
        case, title, level, confidence = "stray-drop", "A dropped connection with no rule, and no sign of a pattern", "low", "medium"
        reasons.append(f"No allow rule covers {src_d['title']} to {dst_d['title']} on {rec['proto']} {rec['port']}, so the firewall dropped it.")
        if listening is False:
            reasons.append(f"Red does not see {rec['proto']} {rec['port']} open on {dst_d['title']}, so nothing would have answered anyway.")
        elif listening is True:
            reasons.append(f"{dst_d['title']} does have {rec['proto']} {rec['port']} open, but this path has only been tried {len(same)} time{'s' if len(same) != 1 else ''}.")
        reasons.append(f"From this source: {len(ports_tried)} port{'s' if len(ports_tried) != 1 else ''} tried on this destination, {src_drop} drop{'s' if src_drop != 1 else ''} in total. Not enough to call a scan.")
        if port_note:
            reasons.append(f"Port {rec['port']} is {port_note}, so it is worth a second look if it repeats.")
            level = "medium"
        primary = _keep_dropping("One-off dropped traffic needs no change. The log will show it if it becomes a pattern.")
        alternatives = [_allow_rule(rec, src["name"], dst["name"], src_seg), _inspect_host(rec, src["name"])]

    # --- learn from earlier reviews of this same traffic
    learned = []
    denied_ids = [t.get("recommended") for t in prior if t.get("decision") == "denied"]
    approved_ids = [t.get("recommended") for t in prior if t.get("decision") == "approved"]
    preferred = next((t.get("preferred") for t in reversed(prior) if t.get("decision") == "denied" and t.get("preferred")), "")
    if primary["id"] in denied_ids and primary["id"] not in approved_ids:
        choice = next((a for a in alternatives if a["id"] == preferred), None) or (alternatives[0] if alternatives else None)
        if choice:
            learned.append(f"You denied \"{primary['title']}\" for this traffic before, so it is no longer the first choice.")
            alternatives = [primary] + [a for a in alternatives if a is not choice]
            primary = choice
            confidence = "medium"
    if primary["id"] in approved_ids:
        learned.append(f"You approved \"{primary['title']}\" for this traffic before; this recommendation is consistent with that.")
        confidence = "high"
    valid = next((t for t in reversed(prior) if t.get("decision") == "valid"), None)
    if valid:
        learned.insert(0, f"{valid.get('user', 'Someone')} marked this as valid traffic on {valid.get('time', '')} "
                          f"({SCOPES.get(valid.get('scope', 'flow'), 'this exact traffic')}).")
        # A person has said this traffic is fine, so do not recommend changing anything for it.
        level, confidence = "low", "high"
        if primary["changes"]:
            calm = next((a for a in alternatives if not a["changes"] and a["id"] in ("keep-dropping", "no-action")), None) or \
                (_no_action("You marked this traffic as valid.") if rec["kind"] == "allow" else _keep_dropping("You marked this traffic as valid, so nothing needs to change."))
            alternatives = [primary] + [a for a in alternatives if a is not calm]
            primary = calm
    last_note = next((t.get("note") for t in reversed(prior) if (t.get("note") or "").strip()), "")
    if last_note:
        learned.append(f"Your last note on it: \"{last_note}\"")

    return {
        "line": line_no, "rec": rec, "flow": key, "rule": rule,
        "src": {**src, **src_d, "segment": src_seg, "allow": src_allow, "drop": src_drop, "dsts": len(dsts_tried), "usual": usual_rows},
        "dst": {**dst, **dst_d, "segment": dst_seg, "baseline": dst_bl, "listening": listening},
        "seen": {"n": len(same), "first": same[0]["time"] if same else "", "last": same[-1]["time"] if same else "",
                 "ports_tried": ports_tried, "dropped_ports": dropped_ports},
        "findings": fnd, "incidents": inc, "collected": collected,
        "case": case, "title": title, "level": level, "confidence": confidence, "reasons": reasons,
        "primary": primary, "alternatives": alternatives, "learned": learned,
        "prior": list(reversed(prior)), "valid": valid, "scopes": SCOPES,
        "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }


def question_for(rep):
    """The facts of a report as one message for the orchestrator, so the local model
    comments on what was actually found rather than guessing."""
    r = rep["rec"]
    lines = [f"Explain this firewall traffic to me in plain terms and say whether you agree with the recommendation.",
             f"Traffic: {rep['src']['title']} ({r['src']}) to {rep['dst']['title']} ({r['dst']}) on {r['proto']} {r['port']}, {r['kind']}ped." if r["kind"] == "drop" else
             f"Traffic: {rep['src']['title']} ({r['src']}) to {rep['dst']['title']} ({r['dst']}) on {r['proto']} {r['port']}, allowed.",
             f"Seen {rep['seen']['n']} times. Assessment: {rep['title']}.",
             "Reasons: " + " ".join(rep["reasons"]),
             f"Recommended: {rep['primary']['title']}."]
    notes = [t.get("note") for t in rep["prior"] if (t.get("note") or "").strip()]
    if notes:
        lines.append("What the operator said about this traffic before: " + " | ".join(notes[:3]))
    return " ".join(lines)[:1900]


def review(m, line_no, user, decision, note, preferred="", scope="flow"):
    """Record a person's review of a recommendation: through the Audit Logger (so it is in
    the tamper-evident record) and as a training example. Returns (ok, message)."""
    rep = investigate(m, line_no)
    if rep is None:
        return False, "That line is no longer in the firewall log."
    if decision not in ("approved", "denied", "valid"):
        return False, "Choose approve, deny, or mark as valid."
    scope = scope if scope in SCOPES else "flow"
    note = " ".join((note or "").split())[:600]
    valid = {a["id"] for a in rep["alternatives"]}
    preferred = preferred if preferred in valid else ""
    r = rep["rec"]
    what = f"{r['src']} -> {r['dst']} {r['proto']} {r['port']} ({r['kind']})"
    if decision == "valid":
        summary = f"Marked valid ({SCOPES[scope]}): {what}." + (f" Note: {note}" if note else "")
    else:
        summary = f"Review {decision}: \"{rep['primary']['title']}\" for {what}." + (f" Note: {note}" if note else "")
    audited = core.record_decision_generic(user, f"review.{decision}", rep["flow"], summary[:480], rep["level"])
    entry = {
        "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "user": user, "flow": rep["flow"], "line": line_no,
        "traffic": {"src": r["src"], "src_name": rep["src"]["name"], "dst": r["dst"], "dst_name": rep["dst"]["name"],
                    "proto": r["proto"], "port": r["port"], "kind": r["kind"]},
        "case": rep["case"], "case_title": rep["title"], "level": rep["level"], "confidence": rep["confidence"],
        "facts": {"seen": rep["seen"]["n"], "ports_tried": len(rep["seen"]["ports_tried"]), "dropped_ports": len(rep["seen"]["dropped_ports"]),
                  "src_known": rep["src"]["known"], "src_kind": rep["src"]["kind"], "dst_kind": rep["dst"]["kind"],
                  "dst_outside": rep["dst"]["outside"], "listening": rep["dst"]["listening"], "rule": bool(rep["rule"]),
                  "findings": len(rep["findings"]), "incidents": len(rep["incidents"])},
        "reasons": rep["reasons"], "recommended": rep["primary"]["id"], "recommended_title": rep["primary"]["title"],
        "decision": decision, "scope": scope, "preferred": preferred, "note": note, "audited": audited,
    }
    saved = training_add(entry)
    if not saved:
        return False, "The review could not be saved to the training file."
    return True, "Recorded." if audited else "Saved as a training example, but the Audit Logger did not answer, so it is not in the audit log."


# ---------------------------------------------------------------- a digest for the model
def digest(m, limit=10):
    """The firewall traffic in a few lines, for the orchestrator: what was dropped that
    nobody has looked at yet (with Core's assessment of each), what a person marked
    valid, and what the rules allow. The engine cannot read the firewall log itself, so
    the console hands it this with every question."""
    recs, _ = logs.load("firewall")
    if not recs:
        return "Firewall traffic digest: the firewall has logged nothing yet."
    by_name, by_ip = net.index(m)
    reviews = training_all()
    name = lambda ip: by_ip.get(ip) or ip
    groups = {}
    for r in recs:
        g = groups.setdefault((r["src"], r["dst"], r["kind"]), {"n": 0, "ports": set(), "line": r["line"], "last": "", "status": None})
        g["n"] += 1
        g["last"] = r["time"]
        g["line"] = r["line"]
        if r["port"]:
            g["ports"].add(f"{r['proto']} {r['port']}")
        g["status"] = status_of(r, reviews) or g["status"]
    allow = sum(g["n"] for k, g in groups.items() if k[2] == "allow")
    drop = sum(g["n"] for k, g in groups.items() if k[2] == "drop")
    out = [f"Firewall traffic digest: {len(recs)} lines logged, {allow} allowed and {drop} dropped."]
    order = sorted(groups.items(), key=lambda kv: -kv[1]["n"])
    todo = [(k, g) for k, g in order if k[2] == "drop" and not g["status"]]
    valid = [(k, g) for k, g in order if g["status"] and g["status"]["decision"] == "valid"]
    seen = [(k, g) for k, g in order if g["status"] and g["status"]["decision"] != "valid"]
    allowed = [(k, g) for k, g in order if k[2] == "allow" and not g["status"]]
    ports = lambda g: ", ".join(sorted(g["ports"])[:8]) + ("..." if len(g["ports"]) > 8 else "")
    if todo:
        out.append(f"Dropped traffic the operator has NOT yet looked at ({len(todo)} source-destination pairs). This is the unexpected traffic:")
        for (src, dst, _k), g in todo[:limit]:
            rep = investigate(m, g["line"])
            out.append(f"- {name(src)} ({src}) -> {name(dst)} ({dst}): {g['n']} dropped on {ports(g) or 'no port'}. "
                       f"Assessment: {rep['title'] if rep else 'unknown'} ({rep['level'] if rep else '?'} concern). "
                       f"Recommended: {rep['primary']['title'] if rep else 'review it'}.")
    else:
        out.append("Dropped traffic the operator has not yet looked at: none.")
    if valid:
        out.append("Marked valid by the operator (intentional): " + "; ".join(
            f"{name(s)} -> {name(d)} ({g['n']} {k})" for (s, d, k), g in valid[:6]) + ".")
    if seen:
        out.append("Reviewed by the operator: " + "; ".join(f"{name(s)} -> {name(d)} ({g['n']} {k})" for (s, d, k), g in seen[:6]) + ".")
    if allowed:
        out.append("Allowed by firewall rules (intentional): " + "; ".join(
            f"{name(s)} -> {name(d)} on {ports(g)} ({g['n']})" for (s, d, _k), g in allowed[:6]) + ".")
    return "\n".join(out)[:4500]
