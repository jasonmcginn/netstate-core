"""Reading and parsing Core's logs. Read-only; nothing here writes.

Sources (all under CORE_LOGS, mounted read-only):
    fw    core-fw/fw.log      the firewall's NFLOG lines (ulogd LOGEMU)
    auth  net-server/auth.log sshd on the demo server
    web   net-server/web.log  the demo web server

A "cursor" is just a byte offset into a file, returned to the caller so the next
call starts where this one stopped. It is opaque to the caller.
"""
import os
import re

LOGS = os.environ.get("CORE_LOGS", "/logs")

SOURCES = {
    "fw": os.path.join("core-fw", "fw.log"),
    "auth": os.path.join("net-server", "auth.log"),
    "web": os.path.join("net-server", "web.log"),
}

# ulogd LOGEMU: "<mon> <day> <time> <host> CORE-ALLOW IN=mgmt OUT=lan SRC=.. DST=.. PROTO=TCP SPT=.. DPT=.. ..."
_FW_LINE = re.compile(r"^(?P<time>\w{3}\s+\d+\s+[\d:]+)\s+\S+\s+(?P<tag>CORE-[A-Z-]+)\s*(?P<rest>.*)$")
_FW_FIELD = re.compile(r"\b(IN|OUT|SRC|DST|PROTO|SPT|DPT|TYPE)=(\S*)")


def _path(source):
    rel = SOURCES.get(source)
    if not rel:
        return None
    return os.path.join(LOGS, rel)


def read_slice(source, cursor=0, limit=500):
    """Raw lines from `source` starting at byte `cursor`. Returns (lines, next_cursor, size)."""
    path = _path(source)
    if not path or not os.path.isfile(path):
        return [], int(cursor or 0), 0
    size = os.path.getsize(path)
    start = int(cursor or 0)
    if start > size:        # file shrank (rotated); start over
        start = 0
    with open(path, "rb") as f:
        f.seek(start)
        data = f.read()
    text = data.decode("utf-8", "replace")
    # Keep only whole lines; a trailing partial line waits for next call.
    nl = text.rfind("\n")
    if nl == -1:
        return [], start, size
    whole = text[: nl + 1]
    next_cursor = start + len(whole.encode("utf-8"))
    lines = whole.splitlines()
    if limit and len(lines) > limit:
        # Keep the newest `limit`, but keep the cursor honest by not skipping data:
        # we still advance to next_cursor; the caller asked for a cap on returned rows.
        lines = lines[-int(limit):]
    return lines, next_cursor, size


def parse_fw(line):
    """One firewall line -> a flat event, or None if it isn't a CORE- line."""
    m = _FW_LINE.match(line)
    if not m:
        return None
    f = dict(_FW_FIELD.findall(m.group("rest")))
    proto = f.get("PROTO", "").lower()
    tag = m.group("tag")
    return {
        "time": m.group("time"),
        "tag": tag,
        "action": "allow" if tag == "CORE-ALLOW" else "drop",
        "src": f.get("SRC", ""),
        "dst": f.get("DST", ""),
        "proto": proto,
        "dport": f.get("DPT", "") if proto in ("tcp", "udp") else "",
        "icmp_type": f.get("TYPE", "") if proto == "icmp" else "",
        "in": f.get("IN", ""),
        "out": f.get("OUT", ""),
    }


def get_new_events(source, cursor=0, limit=1000):
    """Parsed events since `cursor`. Only `fw` is parsed into fields for now;
    other sources return raw lines as {"time": "", "raw": line}."""
    lines, next_cursor, size = read_slice(source, cursor, limit=limit)
    events = []
    for ln in lines:
        if source == "fw":
            ev = parse_fw(ln)
            if ev:
                events.append(ev)
        else:
            events.append({"raw": ln})
    return events, next_cursor, size


def _tail_lines(source, scan):
    """The last `scan` whole lines of a source (for the grouped summaries below)."""
    path = _path(source)
    if not path or not os.path.isfile(path):
        return []
    size = os.path.getsize(path)
    with open(path, "rb") as f:
        f.seek(max(0, size - 262144))   # 256 KB is plenty for a few thousand lines
        data = f.read().decode("utf-8", "replace")
    lines = data.splitlines()
    if size > 262144 and lines:
        lines = lines[1:]
    return lines[-int(scan):] if scan else lines


def firewall_drops(scan=2000):
    """Recent CORE-DROP traffic, grouped by source. One row per source with the
    counts behind it, so a caller can see who is being noisy and how."""
    groups = {}
    for ln in _tail_lines("fw", scan):
        ev = parse_fw(ln)
        if not ev or ev["action"] != "drop" or not ev["src"]:
            continue
        g = groups.setdefault(ev["src"], {"src": ev["src"], "dropped": 0, "ports": set(), "hosts": set(), "icmp": 0})
        g["dropped"] += 1
        if ev["dport"]:
            g["ports"].add(ev["dport"])
        if ev["dst"]:
            g["hosts"].add(ev["dst"])
        if ev["proto"] == "icmp":
            g["icmp"] += 1
    rows = []
    for g in groups.values():
        rows.append({
            "src": g["src"], "dropped": g["dropped"],
            "distinct_ports": len(g["ports"]), "distinct_hosts": len(g["hosts"]),
            "icmp": g["icmp"],
        })
    rows.sort(key=lambda r: r["dropped"], reverse=True)
    return rows


# sshd failure lines: "Failed password for [invalid user] NAME from IP port ..",
# "Invalid user NAME from IP", "Connection closed by authenticating user ... [preauth]"
_AUTH_FAIL = re.compile(r"(?:Failed password|Invalid user|authentication failure|Connection closed by (?:authenticating|invalid) user).*?from\s+(?P<ip>\d+\.\d+\.\d+\.\d+)")
_AUTH_USER = re.compile(r"(?:Failed password for(?: invalid user)?|Invalid user)\s+(?P<user>\S+)")


def auth_failures(scan=2000):
    """Recent failed SSH logins, grouped by source IP. Empty until something tries
    to log in (the demo server is key-only), which is exactly what we want to catch."""
    groups = {}
    for ln in _tail_lines("auth", scan):
        m = _AUTH_FAIL.search(ln)
        if not m:
            continue
        ip = m.group("ip")
        g = groups.setdefault(ip, {"src": ip, "failures": 0, "users": set()})
        g["failures"] += 1
        um = _AUTH_USER.search(ln)
        if um:
            g["users"].add(um.group("user"))
    rows = [{"src": g["src"], "failures": g["failures"], "users": sorted(g["users"])[:10]}
            for g in groups.values()]
    rows.sort(key=lambda r: r["failures"], reverse=True)
    return rows
