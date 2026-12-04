#!/bin/sh
# net-client start-up: routes via core-fw, then wait.
set -e
core-routes
echo "[net-client] ready"
exec sleep infinity
