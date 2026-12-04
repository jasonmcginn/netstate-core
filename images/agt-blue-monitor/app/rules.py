"""Detection rules for the Monitor. Scripts first: plain, explainable rules over
firewall events. A small model is added later for the judgment calls rules can't
make; these rules stay as the floor. Each rule reads events and returns findings,
never touching anything.

A finding is a dict:
    category   port-scan | host-sweep | repeated-drops
    severity   low | medium | high
    src        the source address the pattern came from
    summary    one plain sentence
    evidence   the counts behind it (so a person can check)
    key        a stable key for de-duplication (src + category + bucket)
"""
import os
import time

# Thresholds (tunable; the Triage agent will refine severity later).
PORT_SCAN_PORTS = 5        # distinct dest ports dropped from one src -> port scan
HOST_SWEEP_HOSTS = 5       # distinct dest hosts dropped from one src -> host sweep
REPEATED_DROPS = 20        # many drops to one dest/port from one src
WINDOW_SECONDS = 120       # events are bucketed into windows this long

# Addresses of Core's own authorized probers (Red, the baseline watcher). Their
# routine probing is expected, so it is not flagged as a scan. Set by Deploy-Core.
KNOWN_PROBERS = {p.strip() for p in os.environ.get("KNOWN_PROBERS", "").split(",") if p.strip()}


def _bucket(now):
    return int(now // WINDOW_SECONDS)


def detect(events, now=None):
    """Turn a batch of firewall events into findings. Only CORE-DROP traffic is
    suspicious; allowed traffic is normal. Core's own probers are expected and skipped."""
    now = now or time.time()
    bucket = _bucket(now)
    drops = [e for e in events if e.get("action") == "drop" and e.get("src") and e.get("src") not in KNOWN_PROBERS]
    by_src = {}
    for e in drops:
        by_src.setdefault(e["src"], []).append(e)

    findings = []
    for src, evs in sorted(by_src.items()):
        ports = {e["dport"] for e in evs if e.get("dport")}
        hosts = {e["dst"] for e in evs if e.get("dst")}
        pings = [e for e in evs if e.get("proto") == "icmp"]

        if len(ports) >= PORT_SCAN_PORTS:
            findings.append(_f("port-scan", _sev(len(ports), 5, 15), src,
                               f"{src} was dropped probing {len(ports)} different ports "
                               f"on {len(hosts)} host(s): looks like a port scan.",
                               {"dropped": len(evs), "distinct_ports": len(ports),
                                "distinct_hosts": len(hosts)}, src, "port-scan", bucket))
        if len(hosts) >= HOST_SWEEP_HOSTS:
            findings.append(_f("host-sweep", _sev(len(hosts), 5, 15), src,
                               f"{src} was dropped reaching {len(hosts)} different hosts: "
                               f"looks like a host sweep.",
                               {"dropped": len(evs), "distinct_hosts": len(hosts),
                                "icmp": len(pings)}, src, "host-sweep", bucket))
        if not ports and not hosts and len(evs) >= REPEATED_DROPS:
            findings.append(_f("repeated-drops", "low", src,
                               f"{src} had {len(evs)} connections dropped in a row.",
                               {"dropped": len(evs)}, src, "repeated-drops", bucket))
    return findings


def _sev(n, med, high):
    if n >= high:
        return "high"
    if n >= med:
        return "medium"
    return "low"


def _f(category, severity, src, summary, evidence, key_src, key_cat, bucket):
    return {
        "category": category,
        "severity": severity,
        "src": src,
        "summary": summary,
        "evidence": evidence,
        "key": f"{key_src}|{key_cat}|{bucket}",
    }
