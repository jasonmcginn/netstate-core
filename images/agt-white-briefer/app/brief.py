"""Building one decision brief from an incident, its proposal, and the policy verdict.
Scripts first: a plain template that restates the three inputs in order and draws a
bottom line strictly from them. A model is added later to write the prose; the rule
that it must add no fact not in its inputs stays, so the template is also the floor
the model is checked against.

New-DecisionBrief: inputs -> a short brief for the manager. It changes nothing and
invents nothing; every line comes from the incident, the proposal, or the policy
result it was given.
"""


def _fix_lines(proposal):
    """The changing steps of the proposal, described (what a person would actually do)."""
    out = []
    for st in proposal.get("steps", []) or []:
        if st.get("changes"):
            out.append(st.get("describe", "").strip())
    return out


def build(incident, proposal, policy):
    """Return a brief dict from the three inputs. `policy` is the Policy Checker's
    result (or a dict with pass=False and a reason if it could not be reached)."""
    severity = (proposal.get("severity") or incident.get("severity") or "").strip()
    category = (incident.get("category") or proposal.get("category") or "incident").strip()
    host = incident.get("host") or incident.get("src") or proposal.get("src") or "?"
    steps = proposal.get("steps", []) or []
    changing = [s for s in steps if s.get("changes")]
    reversible = bool(proposal.get("reversible"))
    pol_pass = bool(policy.get("pass"))
    pol_known = policy.get("known", True) and policy.get("rule") != "unreachable"

    headline = f"{severity.upper()} {category} on {host}".strip()

    lines = []
    lines.append({"label": "What happened",
                  "text": incident.get("summary", "").strip() or "(no incident summary)"})
    fix = _fix_lines(proposal)
    fix_text = proposal.get("runbook_title", "") or "a proposed fix"
    detail = f"{len(changing)} step(s) that change something, {'reversible' if reversible else 'NO UNDO'}, not yet run."
    if fix:
        detail += " " + " ".join(f"- {d}" for d in fix)
    lines.append({"label": "Proposed fix", "text": f"{fix_text}: {detail}"})

    if not pol_known:
        pol_text = "The Policy Checker could not be reached, so this has not been checked."
    elif pol_pass:
        pol_text = "Clear to approve (reversible, from an approved runbook, and it does something)."
    else:
        pol_text = f"Blocked by policy ({policy.get('rule', '?')}): {policy.get('reason', '').strip()}"
    lines.append({"label": "Policy", "text": pol_text})

    if not pol_known:
        bottom = "Cannot brief the decision until the Policy Checker answers."
    elif not pol_pass:
        bottom = f"Not approvable yet: {policy.get('reason', 'policy blocked it').strip()}"
    elif not reversible:
        bottom = ("A changing step has no undo. Approvable by policy, but review it carefully "
                  "before you approve, because it cannot be rolled back cleanly.")
    else:
        bottom = (f"Reversible and policy-clear. Approving records your decision through the Audit "
                  f"Logger; you then run the {len(changing)} step(s) by hand and mark it run.")

    return {
        "headline": headline, "severity": severity, "category": category, "host": host,
        "lines": lines, "bottom_line": bottom,
        "policy_pass": pol_pass, "policy_known": pol_known, "reversible": reversible,
    }
