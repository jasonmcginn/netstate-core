#!/bin/sh
# Add the route to the managed segments via core-fw (CORE_ROUTES) while we still have
# NET_ADMIN and root, drop the default route, then drop to the unprivileged health
# user to run the checker. The checks are plain TCP connects, which need no
# capabilities, so the watcher itself runs with none.
set -e
if [ -n "$CORE_ROUTES" ]; then
    OLDIFS=$IFS; IFS=';'
    for r in $CORE_ROUTES; do
        IFS=$OLDIFS
        [ -n "$r" ] || continue
        ip route replace $r 2>/dev/null && echo "[agt-yellow-health] route: $r"
    done
    IFS=$OLDIFS
fi
ip route del default 2>/dev/null || true
echo "[agt-yellow-health] starting health checker as user 10070 with no capabilities"
exec setpriv --reuid=10070 --regid=10070 --clear-groups --inh-caps=-all python3 -m app.health
