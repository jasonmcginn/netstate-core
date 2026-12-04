"""The network, for digging: one node, one port, one segment, one firewall line.

Everything here is worked out from three things the console already reads: the manifest
(who should exist, where, and which rules allow what), the firewall log (who actually
talked to whom), and Red's baseline (which ports each host has open). Read-only.
"""
import ipaddress

from . import core, logs


def _nets(m):
    out = {}
    for name, d in (m or {}).get("networks", {}).items():
        try:
            out[name] = ipaddress.ip_network(d["subnet"]) if d.get("subnet") else None
        except ValueError:
            out[name] = None
    return out


def index(m):
    """name -> {name, ips, segments, kind, team}; and ip -> name."""
    by_name, by_ip = {}, {}
    for c in core.planned(m):
        ips = [a["ip"] for a in c["addresses"] if a["ip"]]
        by_name[c["name"]] = {"name": c["name"], "ips": ips, "segments": [a["net"] for a in c["addresses"]],
                              "kind": c["kind"], "team": c["team"], "enabled": c["enabled"]}
        for ip in ips:
            by_ip[ip] = c["name"]
    return by_name, by_ip


def segment_of(m, ip):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return ""
    for name, net in _nets(m).items():
        if net and addr in net:
            return name
    return ""


def _covers(m, by_name, who, ip):
    """Does a rule end (a container name or a segment name) cover this address?"""
    if who in by_name:
        return ip in by_name[who]["ips"]
    return segment_of(m, ip) == who


def rules(m):
    out = []
    for i, r in enumerate((m or {}).get("firewall", {}).get("allow", []) or [], 1):
        out.append({"n": i, "from": r.get("from", ""), "to": r.get("to", ""), "protocol": str(r.get("protocol", "")).lower(),
                    "ports": [str(p) for p in r.get("ports", []) or []], "why": r.get("why", "")})
    return out


def rule_for(m, by_name, rec):
    """The allow rule that covers a firewall line, or None (which is why it was dropped)."""
    port = "" if rec["port"] == "ping" else rec["port"]
    for r in rules(m):
        if r["protocol"] != rec["proto"]:
            continue
        if r["ports"] and port not in r["ports"]:
            continue
        if _covers(m, by_name, r["from"], rec["src"]) and _covers(m, by_name, r["to"], rec["dst"]):
            return r
    return None


def _fw():
    recs, _ = logs.load("firewall")
    return recs


def _count(d, key, kind):
    row = d.setdefault(key, {"allow": 0, "drop": 0, "last": ""})
    row[kind] += 1
    return row


def resolve(m, key):
    """A node from what was clicked: a container name or an address."""
    by_name, by_ip = index(m)
    if key in by_name:
        return by_name[key], by_name, by_ip
    try:
        ipaddress.ip_address(key)
    except ValueError:
        return None, by_name, by_ip
    if key in by_ip:
        return by_name[by_ip[key]], by_name, by_ip
    return {"name": "", "ips": [key], "segments": [s for s in [segment_of(m, key)] if s], "kind": "unknown", "team": "", "enabled": False}, by_name, by_ip


def node(m, key, recent=60):
    """One node: who it talked to and who talked to it, on which ports, what the rules
    say about it, what it has open, and the records about it."""
    nd, by_name, by_ip = resolve(m, key)
    if nd is None:
        return None
    ips = set(nd["ips"])
    peers, out_ports, in_ports, lines = {}, {}, {}, []
    totals = {"out_allow": 0, "out_drop": 0, "in_allow": 0, "in_drop": 0}
    for r in _fw():
        outgoing, incoming = r["src"] in ips, r["dst"] in ips
        if not (outgoing or incoming):
            continue
        lines.append(r)
        label = f"{r['proto']} {r['port']}".strip()
        if outgoing:
            totals["out_" + r["kind"]] += 1
            p = peers.setdefault((r["dst"], "to"), {"ip": r["dst"], "name": by_ip.get(r["dst"], ""), "dir": "to", "allow": 0, "drop": 0, "ports": {}, "last": ""})
            p[r["kind"]] += 1; p["ports"][label] = (r["proto"], r["port"]); p["last"] = r["time"]
            _count(out_ports, (r["proto"], r["port"]), r["kind"])["last"] = r["time"]
        if incoming:
            totals["in_" + r["kind"]] += 1
            p = peers.setdefault((r["src"], "from"), {"ip": r["src"], "name": by_ip.get(r["src"], ""), "dir": "from", "allow": 0, "drop": 0, "ports": {}, "last": ""})
            p[r["kind"]] += 1; p["ports"][label] = (r["proto"], r["port"]); p["last"] = r["time"]
            _count(in_ports, (r["proto"], r["port"]), r["kind"])["last"] = r["time"]

    def ports(d):
        return [{"proto": k[0], "port": k[1], **v} for k, v in sorted(d.items(), key=lambda kv: -(kv[1]["allow"] + kv[1]["drop"]))]

    peer_rows = sorted(peers.values(), key=lambda p: -(p["allow"] + p["drop"]))
    for p in peer_rows:
        p["ports"] = [{"label": k, "proto": v[0], "port": v[1]} for k, v in sorted(p["ports"].items())][:12]

    my_rules = [r for r in rules(m) if any(_covers(m, by_name, r["from"], ip) or _covers(m, by_name, r["to"], ip) for ip in ips)]
    bl = next((h for h in core.baseline()["hosts"] if h["name"] == nd["name"]), None) if nd["name"] else None
    about = [e for e in core.findings(limit=400)["events"] if e.get("src") in ips or (nd["name"] and e.get("host") == nd["name"])][:20]
    inc = [e for e in core.incidents(limit=400)["events"] if e.get("src") in ips or (nd["name"] and e.get("host") == nd["name"])][:20]
    return {"key": key, "node": nd, "title": nd["name"] or key, "totals": totals, "peers": peer_rows,
            "out_ports": ports(out_ports), "in_ports": ports(in_ports), "rules": my_rules, "baseline": bl,
            "findings": about, "incidents": inc, "lines": list(reversed(lines[-recent:])), "line_total": len(lines)}


def port(m, proto, number, recent=60):
    """One port: every node that received traffic on it or sent traffic to it, the rules
    that allow it, and the hosts Red has seen it open on."""
    by_name, by_ip = index(m)
    proto, number = proto.lower(), str(number)
    dsts, srcs, lines = {}, {}, []
    for r in _fw():
        if r["proto"] != proto or r["port"] != number:
            continue
        lines.append(r)
        _count(dsts, r["dst"], r["kind"])["last"] = r["time"]
        _count(srcs, r["src"], r["kind"])["last"] = r["time"]

    def nodes(d):
        return [{"ip": ip, "name": by_ip.get(ip, ""), **v} for ip, v in sorted(d.items(), key=lambda kv: -(kv[1]["allow"] + kv[1]["drop"]))]

    open_on = []
    for h in core.baseline()["hosts"]:
        seen = number in [str(p) for p in h["observed"]]
        accepted = h["accepted"] is not None and number in [str(p) for p in h["accepted"]]
        if proto == "tcp" and (seen or accepted):
            open_on.append({"name": h["name"], "ip": h["ip"], "open": seen, "accepted": accepted,
                            "state": "open, accepted" if seen and accepted else ("open, NOT in the baseline" if seen else "in the baseline, now closed"),
                            "level": "ok" if seen and accepted else ("bad" if seen else "warn")})
    allowed = [r for r in rules(m) if r["protocol"] == proto and (not r["ports"] or number in r["ports"])]
    return {"proto": proto, "port": number, "dsts": nodes(dsts), "srcs": nodes(srcs), "open_on": open_on, "rules": allowed,
            "lines": list(reversed(lines[-recent:])), "line_total": len(lines),
            "allow": sum(v["allow"] for v in dsts.values()), "drop": sum(v["drop"] for v in dsts.values())}


def segment(m, name):
    d = (m or {}).get("networks", {}).get(name)
    if d is None:
        return None
    by_name, _ = index(m)
    members = sorted((n for n in by_name.values() if name in n["segments"]), key=lambda n: n["name"])
    net = _nets(m).get(name)
    rows = []
    for n in members:
        ip = next((i for i in n["ips"] if net and ipaddress.ip_address(i) in net), "")
        rows.append({**n, "ip": ip})
    seg_rules = [r for r in rules(m) if name in (r["from"], r["to"]) or any(r["from"] == n["name"] or r["to"] == n["name"] for n in members)]
    crossing = {"allow": 0, "drop": 0}
    for r in _fw():
        if segment_of(m, r["src"]) == name or segment_of(m, r["dst"]) == name:
            crossing[r["kind"]] += 1
    return {"name": name, "subnet": d.get("subnet", "assigned by Docker"), "role": d.get("role", ""), "mode": d.get("mode", ""),
            "internet": bool(d.get("internet")), "members": rows, "rules": seg_rules, "crossing": crossing}


def fwline(m, n, around=12):
    """One firewall log line: what it says, the rule that allowed it (or that none did),
    and the lines around it between the same two nodes."""
    recs = _fw()
    rec = next((r for r in recs if r["line"] == n), None)
    if rec is None:
        return None
    by_name, _ = index(m)
    rule = rule_for(m, by_name, rec)
    pair = [r for r in recs if {r["src"], r["dst"]} == {rec["src"], rec["dst"]}]
    at = next((i for i, r in enumerate(pair) if r["line"] == n), 0)
    fields = dict(core.FIELD.findall(rec["raw"]))
    return {"rec": rec, "rule": rule, "fields": fields,
            "src_segment": segment_of(m, rec["src"]), "dst_segment": segment_of(m, rec["dst"]),
            "context": pair[max(0, at - around): at + around + 1], "pair_total": len(pair)}
