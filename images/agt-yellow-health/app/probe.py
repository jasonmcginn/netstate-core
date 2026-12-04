"""Checking a service by connecting to it. One job: open a TCP connection to a
host and port, time it, and say whether it answered. It connects and closes; it
sends nothing and changes nothing on the host. No raw sockets, so it needs no
capabilities.
"""
import socket
import time


def tcp_check(ip, port, timeout=3.0):
    """Try to open a TCP connection to ip:port. Returns (up, latency_ms):
    up is True if the connection was accepted, False if it was refused, timed out
    or the host was unreachable; latency_ms is the round trip to connect, or None."""
    start = time.perf_counter()
    try:
        with socket.create_connection((ip, int(port)), timeout=timeout):
            ms = int((time.perf_counter() - start) * 1000)
            return True, ms
    except (OSError, ValueError):
        return False, None
