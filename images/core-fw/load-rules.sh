#!/bin/sh
# load-rules: apply the generated rule set. Run at start-up, and by
# Deploy-Core.ps1 after a change. If the file is missing, close everything.
RULES=/etc/core-fw/rules.v4
if [ -r "$RULES" ]; then
  iptables-restore < "$RULES" && echo "[core-fw] rules loaded: $(grep -c '^-A' "$RULES") from $RULES"
else
  iptables -P FORWARD DROP; iptables -P INPUT DROP
  echo "[core-fw] no rules file at $RULES: everything closed"
  exit 1
fi
