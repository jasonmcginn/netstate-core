"""core-dockerproxy: a read-only, filtered view of Core's containers.

The only container that touches the Docker socket. It answers exactly two
questions and nothing else:
    GET /health       -> {"ok": true}
    GET /containers   -> Core's containers (core-*, agt-*, net-*): name, state,
                         status, health, image, started
Every other path or method is refused. It never forwards a request to Docker;
it makes its own fixed GET calls, so nothing a client sends can start, stop,
change or inspect anything else.
"""
import http.client
import json
import os
import re
import socket
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SOCKET = os.environ.get("DOCKER_SOCKET_PATH", "/var/run/docker.sock")
PORT = int(os.environ.get("PROXY_PORT", "8000"))
NAMES = re.compile(os.environ.get("PROXY_NAMES", r"^(core|agt|net)-"))


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path, timeout=5):
        super().__init__("localhost", timeout=timeout)
        self.path = path

    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        s.connect(self.path)
        self.sock = s


def docker_get(path):
    conn = UnixHTTPConnection(SOCKET)
    try:
        conn.request("GET", path)
        r = conn.getresponse()
        body = r.read()
        if r.status != 200:
            raise RuntimeError(f"Docker answered {r.status}")
        return json.loads(body)
    finally:
        conn.close()


def containers():
    out = []
    for c in docker_get("/containers/json?all=1"):
        names = [n.lstrip("/") for n in c.get("Names", [])]
        name = next((n for n in names if NAMES.search(n)), None)
        if not name:
            continue
        status = c.get("Status", "")
        health = ""
        m = re.search(r"\((healthy|unhealthy|health: starting)\)", status)
        if m:
            health = m.group(1).replace("health: ", "")
        out.append({
            "name": name,
            "state": c.get("State", ""),
            "status": status,
            "health": health,
            "image": c.get("Image", ""),
            "created": c.get("Created", 0),
        })
    out.sort(key=lambda x: x["name"])
    return out


class Handler(BaseHTTPRequestHandler):
    server_version = "core-dockerproxy"
    sys_version = ""

    def _send(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/health":
            return self._send(200, {"ok": True})
        if path == "/containers":
            try:
                return self._send(200, {"time": int(time.time()), "containers": containers()})
            except Exception as e:  # Docker unreachable: say so, never guess
                return self._send(502, {"error": f"Docker not reachable: {e}"})
        return self._send(404, {"error": "not found"})

    def _refuse(self):
        self._send(405, {"error": "read-only"})

    do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = _refuse

    def log_message(self, fmt, *args):
        sys.stdout.write("[core-dockerproxy] %s %s\n" % (self.address_string(), fmt % args))
        sys.stdout.flush()


if __name__ == "__main__":
    print(f"[core-dockerproxy] read-only on :{PORT}, socket {SOCKET}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
