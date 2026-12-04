"""Core's logs, in full: every record, one record in detail, a report, and the raw files.

The dashboard panels show the latest few lines of each log. This module reads a log from
its first record to its last, so a person can page through all of it, open one record
with everything it links to, get a summary report, or download the file exactly as the
agent wrote it. Read-only, like the rest of the console.
"""
import csv
import hashlib
import io
import json
import os

from . import core

# name -> how the console presents that log. "who" is the field that names the writer.
STORES = {
    "findings": {"label": "Findings", "one": "finding", "who": "agent", "kind": "category",
                 "about": "What the agents raised from the logs and their probes, before rating."},
    "incidents": {"label": "Incidents", "one": "incident", "who": "agent", "kind": "category",
                  "about": "Findings that Triage correlated, rated and routed."},
    "proposals": {"label": "Proposals", "one": "proposal", "who": "agent", "kind": "runbook",
                  "about": "Fixes Yellow proposed, each with its undo. A decision on one is an audit entry."},
    "briefs": {"label": "Briefs", "one": "brief", "who": "agent", "kind": "category",
               "about": "The Decision Briefer's one brief per proposal."},
    "audit": {"label": "Audit log", "one": "audit entry", "who": "actor", "kind": "action",
              "about": "The single hash-chained record of everything raised and everything a person decided."},
    "firewall": {"label": "Firewall log", "one": "line", "who": "src", "kind": "kind",
                 "about": "Every connection core-fw allowed or dropped."},
}
PER_PAGE = 100


def _files(store):
    """The files behind a log, as (name, path)."""
    if store == "findings":
        try:
            return [(n, os.path.join(core.FINDINGS, n)) for n in sorted(os.listdir(core.FINDINGS)) if n.endswith(".jsonl")]
        except OSError:
            return []
    if store == "firewall":
        fw = (core.manifest() or {}).get("rules", {}).get("firewall_container", "core-fw")
        return [("fw.log", os.path.join(core.LOGS, fw, "fw.log"))]
    path = {"incidents": core.INCIDENTS, "proposals": core.PROPOSALS, "briefs": core.BRIEFS, "audit": core.AUDIT}.get(store)
    return [(os.path.basename(path), path)] if path else []


def files(store):
    out = []
    for name, path in _files(store):
        try:
            st = os.stat(path)
            out.append({"name": name, "bytes": st.st_size, "modified": core.time.strftime("%Y-%m-%dT%H:%M:%SZ", core.time.gmtime(st.st_mtime))})
        except OSError:
            continue
    return out


def raw_path(store, name):
    """The path of one of a log's files, or None. Only names this module listed are served."""
    for n, path in _files(store):
        if n == name and os.path.isfile(path):
            return path
    return None


def _read_jsonl(path):
    out = []
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                if isinstance(rec, dict):
                    out.append(rec)
    except OSError:
        pass
    return out


def _chain_break(records):
    """Index of the first record whose hash does not follow from the one before, or None."""
    prev = "0" * 64
    for i, r in enumerate(records):
        body = json.dumps({k: r[k] for k in r if k != "hash"}, sort_keys=True)
        want = hashlib.sha256((prev + "\n" + body).encode()).hexdigest()
        if r.get("prev") != prev or r.get("hash") != want:
            return i
        prev = r.get("hash", "")
    return None


def _firewall_records(path):
    out = []
    book = core.address_book(core.manifest())
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for n, raw in enumerate(f, 1):
                mm = core.LINE.match(raw.rstrip("\n"))
                if not mm:
                    continue
                fld = dict(core.FIELD.findall(mm.group("rest")))
                proto = fld.get("PROTO", "").lower()
                port = fld.get("DPT", "") if proto in ("tcp", "udp") else ("ping" if fld.get("TYPE") == "8" else "")
                kind = "allow" if mm.group("tag") == "CORE-ALLOW" else "drop"
                src, dst = fld.get("SRC", ""), fld.get("DST", "")
                out.append({"time": mm.group("time"), "kind": kind, "severity": "", "src": src, "dst": dst,
                            "src_name": book.get(src, ""), "dst_name": book.get(dst, ""), "proto": proto, "port": port,
                            "summary": f"{kind} {src}{' (' + book[src] + ')' if src in book else ''} -> "
                                       f"{dst}{' (' + book[dst] + ')' if dst in book else ''} {proto} {port}".strip(),
                            "line": n, "raw": raw.rstrip("\n"), "hash": ""})
    except OSError:
        pass
    return out


def load(store):
    """Every record in a log, oldest first, plus where (if anywhere) its chain breaks."""
    records, breaks = [], []
    for name, path in _files(store):
        if store == "firewall":
            recs = _firewall_records(path)
        else:
            recs = _read_jsonl(path)
            at = _chain_break(recs)
            if at is not None:
                breaks.append({"file": name, "at": at + 1, "of": len(recs)})
        for i, r in enumerate(recs):
            r["_file"], r["_n"] = name, i + 1
        records.extend(recs)
    if len(_files(store)) > 1:
        records.sort(key=lambda r: r.get("time", ""))
    return records, breaks


def _matches(store, r, q, sev, flt=None):
    """Does a record pass the search box, the severity (or allowed/dropped) choice, and
    the exact filters a clicked tag sets: this node, this peer, this port, this kind?"""
    if sev and (r.get("severity") or r.get("kind") or "") != sev:
        return False
    f = flt or {}
    if f.get("ips") or f.get("name"):
        ips, name = f.get("ips") or set(), f.get("name") or ""
        if store == "firewall":
            peers = f.get("peer_ips")
            sent = r.get("src") in ips and f.get("dir") != "in" and (not peers or r.get("dst") in peers)
            got = r.get("dst") in ips and f.get("dir") != "out" and (not peers or r.get("src") in peers)
            if not (sent or got):
                return False
        elif not (r.get("src") in ips or (name and name in (r.get("host"), r.get("agent"), r.get("actor")))):
            return False
    if f.get("port") and str(r.get("port", "")) != f["port"]:
        return False
    if f.get("proto") and str(r.get("proto", "")) != f["proto"]:
        return False
    if f.get("kind") and str(r.get(STORES[store]["kind"], "")) != f["kind"]:
        return False
    if f.get("review") and f.get("status_fn"):
        st = f["status_fn"](r)                      # None, or the latest review covering this line
        want = f["review"]
        if (want == "none" and st) or (want == "any" and not st) or (want == "valid" and not (st and st["decision"] == "valid")):
            return False
    if q:
        hay = " ".join(str(r.get(k, "")) for k in ("summary", "src", "dst", "agent", "actor", "action", "category", "host", "runbook", "ref", "raw", "headline")).lower()
        return all(part in hay for part in q.lower().split())
    return True


def listing(store, page=1, q="", sev="", flt=None):
    """One page of a log, newest first, filtered."""
    records, breaks = load(store)
    hits = [r for r in reversed(records) if _matches(store, r, q, sev, flt)]
    pages = max(1, (len(hits) + PER_PAGE - 1) // PER_PAGE)
    page = min(max(1, page), pages)
    return {"rows": hits[(page - 1) * PER_PAGE: page * PER_PAGE], "matched": len(hits), "total": len(records),
            "page": page, "pages": pages, "breaks": breaks, "q": q, "sev": sev}


def _tally(records, key, top=12):
    out = {}
    for r in records:
        k = str(r.get(key, "") or "(none)")
        out[k] = out.get(k, 0) + 1
    return sorted(out.items(), key=lambda kv: (-kv[1], kv[0]))[:top]


def report(store):
    """A summary of a whole log: how much, over what period, by severity, kind, writer,
    source and day, and whether its chain verifies."""
    meta = STORES[store]
    records, breaks = load(store)
    days = {}
    for r in records:
        day = str(r.get("time", ""))[:10] if store != "firewall" else " ".join(str(r.get("time", "")).split()[:2])
        days[day] = days.get(day, 0) + 1
    busiest = max(days.values()) if days else 0
    return {
        "total": len(records), "files": files(store), "breaks": breaks, "chained": store != "firewall",
        "first": records[0].get("time", "") if records else "", "last": records[-1].get("time", "") if records else "",
        "by_severity": _tally(records, "kind" if store == "firewall" else "severity"),
        "by_kind": [] if store == "firewall" else _tally(records, meta["kind"]),
        "by_who": _tally(records, meta["who"]),
        "by_source": _tally(records, "dst" if store == "firewall" else "src"),
        "by_port": _tally(records, "port") if store == "firewall" else [],
        "by_day": [{"day": d, "n": n, "pct": round(100 * n / busiest) if busiest else 0} for d, n in sorted(days.items())][-31:],
        "generated": core.time.strftime("%Y-%m-%dT%H:%M:%SZ", core.time.gmtime()),
    }


def to_csv(store, q="", sev="", flt=None):
    """The filtered log as CSV, oldest first. Cells that a spreadsheet would run as a
    formula are prefixed so they stay text."""
    records, _ = load(store)
    cols = ["time", "kind", "src", "src_name", "dst", "dst_name", "proto", "port", "raw"] if store == "firewall" else \
           ["time", "severity", STORES[store]["kind"], STORES[store]["who"], "src", "host", "summary", "ref", "hash"]
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(cols)
    for r in records:
        if not _matches(store, r, q, sev, flt):
            continue
        row = []
        for c in cols:
            v = "" if r.get(c) is None else str(r.get(c))
            row.append("'" + v if v[:1] in ("=", "+", "-", "@") else v)
        w.writerow(row)
    return buf.getvalue()


def _brief(store, r, relation):
    return {"store": store, "label": STORES[store]["label"], "one": STORES[store]["one"], "hash": r.get("hash", ""),
            "time": r.get("time", ""), "severity": r.get("severity", ""), "relation": relation,
            "summary": r.get("summary") or r.get("headline") or r.get("bottom_line") or r.get("action", "")}


def record(store, ref):
    """One record with everything around it: its fields, its place in the chain, the
    records it led to and came from, and itself exactly as written. None if not found."""
    if store not in STORES or store == "firewall":
        return None
    records, breaks = load(store)
    rec = next((r for r in records if r.get("hash") == ref), None)
    if rec is None:
        return None
    same_file = [r for r in records if r.get("_file") == rec["_file"]]
    brk = next((b for b in breaks if b["file"] == rec["_file"]), None)
    chain = {"file": rec["_file"], "n": rec["_n"], "of": len(same_file), "prev": rec.get("prev", ""), "hash": rec.get("hash", ""),
             "state": "verified" if not brk else ("broken before this record" if brk["at"] <= rec["_n"] else "verified up to this record"),
             "ok": not brk or brk["at"] > rec["_n"]}

    related = []
    key, h = rec.get("key", ""), rec.get("hash", "")
    all_ = {s: load(s)[0] for s in ("findings", "incidents", "proposals", "briefs", "audit")}
    if store == "findings":
        related += [_brief("incidents", r, "rated into") for r in all_["incidents"]
                    if key and (r.get("key") == key or (r.get("evidence") or {}).get("from_finding") == key)]
    if store == "incidents":
        fk = (rec.get("evidence") or {}).get("from_finding") or key
        related += [_brief("findings", r, "raised from") for r in all_["findings"] if fk and r.get("key") == fk]
        related += [_brief("proposals", r, "led to") for r in all_["proposals"] if r.get("incident_ref") == h]
    if store == "proposals":
        related += [_brief("incidents", r, "proposed for") for r in all_["incidents"] if r.get("hash") == rec.get("incident_ref")]
        related += [_brief("briefs", r, "briefed in") for r in all_["briefs"] if r.get("proposal_ref") == h]
    if store == "briefs":
        related += [_brief("proposals", r, "brief for") for r in all_["proposals"] if r.get("hash") == rec.get("proposal_ref")]
        related += [_brief("incidents", r, "about") for r in all_["incidents"] if r.get("hash") == rec.get("incident_ref")]
    if store == "audit":
        ref_ = rec.get("ref", "")
        for s in ("findings", "incidents", "proposals"):
            related += [_brief(s, r, "records") for r in all_[s] if ref_ and ref_ in (r.get("key"), r.get("hash")) and
                        (not rec.get("source_time") or r.get("time") == rec.get("source_time") or r.get("hash") == ref_)]
    else:
        related += [_brief("audit", r, "decision" if not str(r.get("action", "")).endswith(".raised") else "recorded as")
                    for r in all_["audit"] if r.get("ref") and (r.get("ref") == h or (
                        r.get("ref") == key and r.get("source_time", rec.get("time")) == rec.get("time")))]
    # Same source, nearby: useful context even where nothing links the records by key.
    src = rec.get("src", "")
    seen = {(x["store"], x["hash"]) for x in related} | {(store, h)}
    nearby = []
    if src:
        for s in ("findings", "incidents"):
            for r in reversed(all_[s]):
                if r.get("src") == src and (s, r.get("hash")) not in seen:
                    nearby.append(_brief(s, r, "same source"))
                if len(nearby) >= 8:
                    break

    skip = {"evidence", "steps", "lines", "hash", "prev", "_file", "_n"}
    fields = [(k, rec[k]) for k in rec if k not in skip and not isinstance(rec[k], (dict, list))]
    lists = [(k, rec[k]) for k in rec if k not in skip and isinstance(rec[k], list) and all(not isinstance(x, (dict, list)) for x in rec[k])]
    clean = {k: v for k, v in rec.items() if not k.startswith("_")}
    return {"store": store, "meta": STORES[store], "rec": rec, "fields": fields, "lists": lists,
            "evidence": rec.get("evidence") if isinstance(rec.get("evidence"), dict) else None,
            "steps": rec.get("steps") if isinstance(rec.get("steps"), list) else None,
            "lines": rec.get("lines") if isinstance(rec.get("lines"), list) else None,
            "chain": chain, "related": related, "nearby": nearby,
            "raw": json.dumps(clean, indent=2, sort_keys=False, ensure_ascii=False),
            "raw_line": json.dumps(clean, ensure_ascii=False)}
