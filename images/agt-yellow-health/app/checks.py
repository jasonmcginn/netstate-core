"""Parsing the check list the deploy script injects. HEALTH_CHECKS is the set of
probes the firewall allows this agent, built from its allow rules, so the agent can
only ever check what it is permitted to reach. Format, semicolon separated:

    name=ip:kind:detail

    name=net-server:10.50.20.10:tcp:22     a TCP service check on port 22
    name=net-client:10.50.10.11:ping        a liveness ping (not run in v1)

v1 runs the tcp checks (a service answering on a port). ping entries are parsed and
kept, but skipped for now; ICMP liveness is a later addition (it needs a raw socket).
"""
SERVICE_NAMES = {22: "SSH", 80: "HTTP", 443: "HTTPS", 21: "FTP", 25: "SMTP", 8080: "HTTP"}


def service_name(port):
    return SERVICE_NAMES.get(int(port), f"service on {port}")


def parse(spec):
    """HEALTH_CHECKS string -> list of {id, name, ip, kind, port, service}."""
    out = []
    for part in (spec or "").split(";"):
        part = part.strip()
        if not part or "=" not in part:
            continue
        name, rest = part.split("=", 1)
        bits = rest.split(":")
        if len(bits) < 2:
            continue
        ip, kind = bits[0].strip(), bits[1].strip()
        name = name.strip()
        if kind == "tcp" and len(bits) >= 3 and bits[2].strip().isdigit():
            port = int(bits[2].strip())
            out.append({"id": f"{name}|tcp|{port}", "name": name, "ip": ip,
                        "kind": "tcp", "port": port, "service": service_name(port)})
        elif kind == "ping":
            out.append({"id": f"{name}|ping", "name": name, "ip": ip,
                        "kind": "ping", "port": None, "service": "liveness"})
    return out
