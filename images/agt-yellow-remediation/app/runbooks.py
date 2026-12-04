"""Reading runbooks and filling one into a proposal. Runbooks are YAML files in
CORE_CONFIG_ROOT/runbooks (read-only), versioned in git. This is Get-Runbook for
now, local to the Proposer; it moves to a shared core-mcp-runbooks server when a
second agent needs runbooks.
"""
import os

import yaml

RUNBOOKS_DIR = os.environ.get("REMEDIATION_RUNBOOKS", "/runbooks")


def load_all():
    """Every runbook, by id."""
    out = {}
    try:
        names = sorted(f for f in os.listdir(RUNBOOKS_DIR) if f.endswith((".yaml", ".yml")))
    except OSError:
        names = []
    for name in names:
        try:
            with open(os.path.join(RUNBOOKS_DIR, name), encoding="utf-8") as f:
                rb = yaml.safe_load(f)
        except (OSError, yaml.YAMLError):
            continue
        if isinstance(rb, dict) and rb.get("id"):
            out[rb["id"]] = rb
    return out


def match(category):
    """The first runbook whose applies_to includes this incident category, or None."""
    for rb in load_all().values():
        if category in (rb.get("applies_to") or []):
            return rb
    return None


def fill(runbook, values):
    """Fill {placeholders} in a runbook's steps from `values`. Returns the filled
    steps as a list of {describe, run, undo, changes}."""
    def sub(text):
        out = str(text or "")
        for k, v in values.items():
            out = out.replace("{" + k + "}", str(v))
        return out

    steps = []
    for st in runbook.get("steps", []) or []:
        steps.append({
            "describe": sub(st.get("describe", "")),
            "run": sub(st.get("run", "")),
            "undo": sub(st.get("undo", "")),
            "changes": bool(st.get("changes", False)),
        })
    return steps
