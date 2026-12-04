#!/bin/sh
# core-routes: no way out, and every other segment only through core-fw.
# CORE_ROUTES is set by Deploy-Core.ps1, e.g. "10.50.20.0/24 via 10.50.10.1;10.50.0.0/24 via 10.50.10.1"
ip route del default 2>/dev/null || true
OLDIFS=$IFS; IFS=';'
for r in $CORE_ROUTES; do
  IFS=$OLDIFS
  [ -n "$r" ] || continue
  ip route replace $r && echo "[$(hostname)] route: $r"
done
IFS=$OLDIFS
