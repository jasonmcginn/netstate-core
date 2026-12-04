#!/bin/sh
# core-fw start-up: no way out, logging on, rules from the generated file.
set -e
ip route del default 2>/dev/null || true
echo "[core-fw] interfaces:"
ip -brief address
echo "[core-fw] ip_forward = $(cat /proc/sys/net/ipv4/ip_forward)"
mkdir -p /logs
ulogd -d -c /etc/ulogd.conf
load-rules
exec sleep infinity
