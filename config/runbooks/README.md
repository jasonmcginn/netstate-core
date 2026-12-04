# runbooks

Fix procedures the Remediation Proposer (`agt-yellow-remediation`) fills in and
proposes. **Read-only config in git**; `core-mcp-runbooks` serves them with
`Get-Runbook`, matching an incident's category against a runbook's `applies_to`.

Schema (one YAML file per runbook):

| Field | Meaning |
|---|---|
| `id` | Stable id (also the filename) |
| `title` | Short name |
| `applies_to` | Incident categories this runbook covers |
| `summary` | One line |
| `steps` | Ordered list, each `{describe, changes, run, undo}` |
| `notes` | Context |

Every step that changes something (`changes: true`) carries its `undo`; review-only
steps are `changes: false`. Placeholders are filled from the incident: `{src}` and
`{severity}`/`{category}` on every incident, plus `{host}`, `{ip}` and `{ports}` on
exposure incidents (the host Red is watching and the ports it found open outside the
baseline) and `{host}`, `{ip}` and `{service}` on service-health incidents (the host
and the service the Health Checker found down). **Core never runs these:** an approved
fix is run by a person (Framework Spec 4.5).
