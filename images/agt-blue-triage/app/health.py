"""Rating the Health Checker's findings. A service that should be up and is not
answering is a problem to fix, so Triage turns each `service-down` finding into one
rated `service-health` incident routed to White and Yellow. Simple on purpose: a
down service is high; the richer judgment (is it the only service, how long has it
been down) is a later refinement. `service-recovered` notes are left as findings;
they close nothing by themselves.
"""


def assess(finding):
    """Turn a Health Checker `service-down` finding into an incident body, or None."""
    if finding.get("category") != "service-down":
        return None
    ev = finding.get("evidence") or {}
    ip = finding.get("src", "")
    host = finding.get("host") or ev.get("host") or ip
    service = finding.get("service") or ev.get("service") or "a service"
    port = ev.get("port")
    where = f"{service} on {host} ({ip}" + (f":{port})" if port else ")")
    summary = (f"{where} is down. A service that should be up stopped answering "
               f"(the Health Checker confirmed it over several checks).")
    return {
        "category": "service-health", "severity": "high", "summary": summary,
        "route": ["white", "yellow"], "host": host, "service": service, "port": port,
        "evidence": {"host": host, "ip": ip, "service": service, "port": port,
                     "from_finding": finding.get("key", "")},
    }
