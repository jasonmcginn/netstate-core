#!/bin/sh
# Apply the route to the managed segments via core-fw (CORE_ROUTES), then drop the
# default route and run the watcher. nmap needs raw sockets, so we keep NET_RAW for
# the process by running it as root with only the caps the manifest grants; the
# container already has no default route out and the segment has no gateway.
set -e
if [ -n "$CORE_ROUTES" ]; then
    OLDIFS=$IFS; IFS=';'
    for r in $CORE_ROUTES; do
        IFS=$OLDIFS
        [ -n "$r" ] || continue
        ip route replace $r 2>/dev/null && echo "[agt-red-emulator] route: $r"
    done
    IFS=$OLDIFS
fi
ip route del default 2>/dev/null || true
echo "[agt-red-emulator] starting watcher"
exec python3 -m app.redwatch
