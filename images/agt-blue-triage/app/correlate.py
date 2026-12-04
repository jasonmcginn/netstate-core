"""Correlation and rating rules for Triage. Scripts first: plain rules that turn a
batch of the Monitor's findings, plus supporting firewall and auth summaries, into
one rated incident per source. A small model is added later for the calls rules
can't make; these rules stay as the floor.

Severity ladder (low < medium < high):
    scanning            one kind of probe dropped by the firewall
    reconnaissance      more than one kind (a scan and a sweep) from one source
    intrusion-attempt   the same source also has failed SSH logins
"""
LEVELS = ["low", "medium", "high"]


def _max(a, b):
    return a if LEVELS.index(a) >= LEVELS.index(b) else b


def correlate(src, finding_cats, fw, auth):
    """Build one incident body for a source from:
        finding_cats  set of the Monitor's finding categories seen for this source
        fw            this source's row from Get-FirewallDrops (or None)
        auth          this source's row from Find-AuthFailures (or None)
    Returns a dict (category, severity, summary, evidence, route) or None if there
    is nothing worth raising.
    """
    cats = set(finding_cats)
    drops = int(fw["dropped"]) if fw else 0
    ports = int(fw["distinct_ports"]) if fw else 0
    hosts = int(fw["distinct_hosts"]) if fw else 0
    failures = int(auth["failures"]) if auth else 0

    if not cats and drops == 0 and failures == 0:
        return None

    severity = "low"
    recon = {"port-scan", "host-sweep"} & cats
    if recon:
        severity = "medium" if len(recon) >= 1 else severity
    multi = len({"port-scan", "host-sweep"} & cats) >= 2
    if multi:
        severity = _max(severity, "medium")
    # A lot of probing is worse than a little.
    if ports >= 50 or hosts >= 20:
        severity = _max(severity, "high")
    # Failed logins on top of recon: treat as an attempt to get in.
    if failures > 0:
        severity = _max(severity, "high")

    if failures > 0:
        category = "intrusion-attempt"
        summary = (f"{src} is scanning and has {failures} failed SSH login(s): "
                   f"looks like an attempt to get in.")
    elif multi:
        category = "reconnaissance"
        summary = (f"{src} ran more than one kind of probe "
                   f"({', '.join(sorted(recon))}): reconnaissance.")
    else:
        category = "scanning"
        kind = next(iter(recon), None)
        if kind == "port-scan":
            summary = f"{src} is scanning ports on the network."
        elif kind == "host-sweep":
            summary = f"{src} is sweeping the network for live hosts."
        else:
            summary = f"{src} is probing the network and being dropped."

    route = ["white", "yellow"] if severity == "high" else ["white"]
    evidence = {
        "finding_kinds": sorted(cats),
        "fw_dropped": drops, "distinct_ports": ports, "distinct_hosts": hosts,
        "auth_failures": failures,
    }
    return {"category": category, "severity": severity, "summary": summary,
            "evidence": evidence, "route": route}


def severity_rank(sev):
    return LEVELS.index(sev) if sev in LEVELS else -1
