"""Redaction for hosted models: what leaves this machine does not name your network.

Before a question goes to a model outside Core, every address and every Core host name
in it is swapped for a neutral placeholder (addr-1, node-1, ...). The same placeholder
always stands for the same thing within one question, so the model can still reason
about "node-1 scanned node-2 on port 22". When the answer comes back, the placeholders
are swapped back, so you read real names. Ports, counts and severities are left alone:
they describe the problem, not your network.
"""
import re

_IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_HOST = re.compile(r"\b(?:agt|core|net)-[a-z0-9]+(?:-[a-z0-9]+)*\b")


def redact(text):
    """(redacted_text, mapping placeholder -> original)."""
    forward, back = {}, {}

    def swap(kind):
        def _sub(m):
            orig = m.group(0)
            if orig not in forward:
                tag = f"{kind}-{sum(1 for k in back if k.startswith(kind + '-')) + 1}"
                forward[orig], back[tag] = tag, orig
            return forward[orig]
        return _sub

    out = _HOST.sub(swap("node"), text or "")
    out = _IP.sub(swap("addr"), out)
    return out, back


def restore(text, back):
    """Put the real names back into a model's answer."""
    out = text or ""
    for tag in sorted(back, key=len, reverse=True):       # node-10 before node-1
        out = re.sub(rf"\b{re.escape(tag)}\b", lambda _m, v=back[tag]: v, out)
    return out
