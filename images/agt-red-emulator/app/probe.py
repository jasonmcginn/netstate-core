"""Light probing of a host: which of a small, fixed set of ports are open, and
whether it answers a ping. Uses nmap for the port check. Recon only; it never
sends anything but probes and never changes the target.

The port set is deliberately small (common service ports) so the probe stays
light and quick, and so the firewall log isn't flooded. It is enough to notice a
new listener appearing on a managed host (a "leaking" port) or a known one going
away.
"""
import os
import re
import subprocess

# A small, fixed set of common service ports. Enough to spot a leak without a full
# scan. Add to it in config later if a scenario needs more.
PORTS = os.environ.get(
    "RED_PORTS",
    "21,22,23,25,53,80,110,143,443,445,3306,3389,4444,5432,5900,6379,8000,8080,8443,9000",
)


def ping(ip, timeout=1):
    try:
        r = subprocess.run(["ping", "-c", "1", "-W", str(timeout), ip],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=timeout + 2)
        return r.returncode == 0
    except (subprocess.SubprocessError, OSError):
        return False


_OPEN = re.compile(r"^(\d+)/tcp\s+open", re.M)


def open_ports(ip, timeout=30):
    """The open TCP ports among PORTS, via a light nmap. Returns a sorted list of ints,
    or None if the scan could not run."""
    try:
        r = subprocess.run(
            ["nmap", "-Pn", "-n", "--open", "-sS", "--max-retries", "1",
             "--host-timeout", f"{timeout}s", "-p", PORTS, ip],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=timeout + 10,
        )
        out = r.stdout.decode("utf-8", "replace")
    except (subprocess.SubprocessError, OSError):
        # Fall back to a TCP connect scan if a SYN scan isn't permitted.
        try:
            r = subprocess.run(
                ["nmap", "-Pn", "-n", "--open", "-sT", "--max-retries", "1",
                 "--host-timeout", f"{timeout}s", "-p", PORTS, ip],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=timeout + 10,
            )
            out = r.stdout.decode("utf-8", "replace")
        except (subprocess.SubprocessError, OSError):
            return None
    return sorted(int(m) for m in _OPEN.findall(out))
