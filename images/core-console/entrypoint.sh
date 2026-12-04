#!/bin/sh
# core-console start-up: remove the default route (the front leg is only for the
# published port; nothing leaves), then drop to user 10001 with no capabilities.
set -e
ip route del default 2>/dev/null || true
if ip route show default | grep -q .; then
    echo "[core-console] a default route is still present; refusing to start" >&2
    exit 1
fi
echo "[core-console] no default route; starting as user 10001 with no capabilities"
exec setpriv --reuid=10001 --regid=10001 --clear-groups --inh-caps=-all \
    python3 -m uvicorn app.main:app --host 0.0.0.0 --port 8080 --no-server-header
