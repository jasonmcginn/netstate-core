---
title: Agent Roster
visibility: public
verified: false
status: draft
updated: 2026-10-26
---

# Agent Roster

Containers are named `agt-<team>-<role>` (see Framework Spec, section 2). Every agent is a script or rule wherever possible; a model only where judgment is needed. Agents propose; a person acts.

## Wave 1: the starting set (agreed 2026-10-25)
Test: Core's own demo network (`net-lan`, `net-dmz`) runs Scenario B end to end. Red probes (scans, pings, exposure checks); Blue detects, correlates and judges; Yellow proposes; White checks, logs and briefs; Jason decides.

| Container | Team | Agent | Mostly | Why now |
|---|---|---|---|---|
| agt-white-audit | White | Audit Logger | Script | Nothing runs unlogged |
| agt-white-policy | White | Policy Checker | Rule | Gates every proposal |
| agt-white-egress | White | Egress Gatekeeper | Script, mode off | "No internet" built in from day one |
| agt-white-briefer | White | Decision Briefer | Mid model | The manager's view; where a bigger model earns its cost |
| agt-white-backup | White | Backup Sentinel | Script | Mostly built: `Invoke-Backup.ps1` health check |
| agt-blue-monitor | Blue | Monitor | Small model, read-only | Continuous log review; reads untrusted text, so isolated |
| agt-blue-triage | Blue | Triage | Rule + small model | Ban + earlier scan correlation, severity, routing |
| agt-yellow-health | Yellow | Health Checker | Script | `net-server` services up, through `core-fw`; base for self-healing |
| agt-yellow-remediation | Yellow | Remediation Proposer | Rule + small model | Runbook script with values from the event, plus its reverse |
| agt-red-emulator | Red | Active Prober | Script | Runs scans, ping sweeps and exposure checks against the demo network from `net-lan` (10.50.10.13); generates real traffic for Blue to catch (recon only, never changes a target) |

Addresses: `core-mgmt` 10.50.0.0/24 by team block (White .50s, Blue .60s, Yellow .70s); Red on `net-lan` .13 (Framework Spec 1.1, 2.10).

Manager layer: `core-hermes`. Monitor, Triage and Remediation Proposer share one small model; the mid model loads only for briefs `[verify by benchmark]`.

## Wave 2: once wave 1 runs
| Agent | Team | Waiting for |
|---|---|---|
| Vulnerability Scanner | Blue | Feeds and severity matrix decided |
| Config Drift Detector | Blue | Demo hosts' config baseline locked |
| Network Watcher | Blue | Traffic data from `core-fw`; Monitor + Triage cover the demo hosts |
| Communicator | White | Alerts going to more than one role |
| Exposure Tester | Red | An outside edge to test; split out of the Attack Emulator |

## Wave 3: later
| Agent | Team | Waiting for |
|---|---|---|
| Asset Inventory | Blue | A network that changes |
| Access Watcher | Blue | Unique accounts / a directory to watch |
| Deploy Proposer | Yellow | CI release flow |
| Patch Proposer | Yellow | Vulnerability Scanner |
| Capacity Agent | Yellow | A bigger environment |
| Purple review | Purple | Red and Blue both running |

## Dropped for now
- **Coder** (from agent-workflow): code changes are the riskiest proposals and small local models are weakest at them.

## Lineage (agent-lab / agent-workflow, 2026-10-22)
Monitor and Triage kept separate as agent-lab designed (prompt-injection isolation). Troubleshooter became the Remediation Proposer. The Vulnerability agent became the Vulnerability Scanner. The Orchestrator is Hermes.
