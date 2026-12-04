#!/bin/sh
# net-server start-up: routes via core-fw, then SSH and web, both logging to /logs.
set -e
core-routes
mkdir -p /logs
ssh-keygen -A >/dev/null
/usr/sbin/sshd -E /logs/auth.log
echo "[net-server] ssh :22 up (keys only; log /logs/auth.log)"
echo "[net-server] web :80 up (log /logs/web.log)"
cd /srv/www
exec python3 -m http.server 80 >> /logs/web.log 2>&1
