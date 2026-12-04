"""Blue's exposure assessment. Scripts first: plain rules that turn one of Red's
leaking-port findings into one rated incident, separating two things a manager wants
kept apart:

    danger   how bad it is if the exposed service is abused (impact)
    risk     how likely it is to be abused given the service's auth posture (chance)

Red says "this port is open and it is not in the baseline". Blue says "here is what
that port is, how much it would hurt, and how exposed it is", and rates the pair. A
small model is added later for the calls these rules cannot make; these rules stay as
the floor.

Severity ladder (low < medium < high) comes from combining danger and risk, impact
weighted: a dangerous service that is also reachable with a real chance of abuse is
high; a low-impact web port with a weak posture is still only medium.
"""
LEVELS = ["low", "medium", "high"]


def _rank(level):
    return LEVELS.index(level) if level in LEVELS else 0


# What each port is, how much damage its abuse does (danger), and one plain reason.
# Danger is about impact only; risk (chance of abuse) is judged separately below.
PORTS = {
    23:   ("Telnet", "high", "remote login in cleartext; credentials and the session are exposed"),
    445:  ("SMB", "high", "file shares and a common lateral-movement path"),
    3306: ("MySQL", "high", "a database reachable directly, so its data is reachable directly"),
    5432: ("PostgreSQL", "high", "a database reachable directly, so its data is reachable directly"),
    6379: ("Redis", "high", "often left unauthenticated; data access and sometimes code execution"),
    3389: ("RDP", "high", "full remote desktop control of the host"),
    5900: ("VNC", "high", "remote screen and control of the host"),
    4444: ("a backdoor/C2 port", "high", "commonly used by backdoors and command-and-control"),
    1433: ("MSSQL", "high", "a database reachable directly, so its data is reachable directly"),
    22:   ("SSH", "medium", "a remote shell; authenticated, but a login target once it is reachable"),
    21:   ("FTP", "medium", "file transfer, usually in cleartext"),
    25:   ("SMTP", "medium", "a mail service that can be abused to relay mail"),
    139:  ("NetBIOS", "medium", "legacy Windows networking, often paired with SMB"),
    8080: ("HTTP-alt", "medium", "an application or admin port; what it serves decides the impact"),
    3000: ("a dev/app port", "medium", "an application port; what it serves decides the impact"),
    80:   ("HTTP", "low", "a web service"),
    443:  ("HTTPS", "low", "a web service over TLS"),
    53:   ("DNS", "low", "name resolution"),
}
DEFAULT = ("an unexpected service", "medium", "an open port Core does not recognise; what it exposes is not known")

# Services an attacker can usually reach without first getting valid credentials, or
# that carry traffic in the clear: these are the most likely to be abused once seen.
WEAK_POSTURE = {23, 21, 6379, 4444, 5900, 25, 53}


def _port_info(port):
    name, danger, why = PORTS.get(port, DEFAULT)
    return {"port": port, "service": name, "danger": danger, "why": why}


def _risk_for(ports):
    """How likely the exposure is to be abused, from the services' auth posture.
    Weak or unauthenticated services seen on the network are the most likely; an
    authenticated service is a real but smaller chance; a plain web port is low."""
    if any(p in WEAK_POSTURE for p in ports):
        return "high", "a weak or unauthenticated service is reachable, so it is an easy target"
    risky_auth = {22, 445, 3306, 5432, 3389, 1433, 139}
    if any(p in risky_auth for p in ports):
        return "medium", "the service needs credentials, but it is now reachable and worth attacking"
    return "low", "the service is reachable but not an obvious target on its own"


def _combine(danger, risk):
    """Blend impact (danger) and chance (risk), weighted toward impact."""
    d, r = _rank(danger), _rank(risk)
    score = max(d, r)
    if d == 2 and r >= 1:      # dangerous and a real chance of abuse
        score = 2
    if r == 2 and d >= 1:      # very likely abused and more than trivial impact
        score = 2
    return LEVELS[score]


def assess(finding):
    """Turn one of Red's leaking-port findings into an incident body, or None if it
    is not an exposure finding. Returns (category, severity, summary, evidence, route,
    host, ports_text)."""
    if finding.get("category") != "leaking-port":
        return None
    ev = finding.get("evidence") or {}
    leaking = [int(p) for p in ev.get("leaking", []) if str(p).isdigit()]
    if not leaking:
        return None
    ip = finding.get("src", "")
    # Red carries the host name as the first field of its finding key (name|kind|ports).
    host = (finding.get("key", "").split("|", 1)[0]) or ip

    services = [_port_info(p) for p in sorted(leaking)]
    danger = max((s["danger"] for s in services), key=_rank)
    danger_reason = next(s["why"] for s in services if s["danger"] == danger)
    risk, risk_reason = _risk_for(leaking)
    severity = _combine(danger, risk)

    svc_text = ", ".join(f"{s['port']} ({s['service']})" for s in services)
    ports_text = ", ".join(str(s["port"]) for s in services)
    summary = (f"{host} ({ip}) exposes {svc_text} outside its accepted baseline. "
               f"Danger {danger}: {danger_reason}. Risk {risk}: {risk_reason}.")

    # Medium or worse goes to Yellow to propose closing it; low is logged for review.
    route = ["white", "yellow"] if _rank(severity) >= 1 else ["white"]
    evidence = {
        "leaking": sorted(leaking),
        "baseline": ev.get("baseline", []),
        "observed": ev.get("observed", []),
        "services": services,
        "danger": danger, "danger_reason": danger_reason,
        "risk": risk, "risk_reason": risk_reason,
        "from_finding": finding.get("key", ""),
    }
    return {
        "category": "exposure", "severity": severity, "summary": summary,
        "evidence": evidence, "route": route, "host": host, "ports": ports_text,
    }


def severity_rank(sev):
    return _rank(sev)
