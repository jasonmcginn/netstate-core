---
title: NetStateData Systems - Core
type: project
visibility: public
depth: homelab
verified: false
status: building (self-healing loop running through manifest v15; expanding purpose and pillars)
updated: 2026-10-30
---

# NetStateData Systems - Core

**Status:** building. The framework was defined first (Jason, 2026-10-25); the detect -> rate -> propose -> gate -> brief -> decide -> run-by-hand loop is now running end to end (manifest v15), with a local model manager on top. We are now walking the Technical Reference section by section, widening the vision and marking everything still to do as **[planned]**.

## What Core is
A self-contained, **offline, secure, and transparent self-healing network**: a locked-down set of Docker containers that watch a managed network, detect problems, rate them, propose reversible fixes, record every step tamper-evidently, and keep a person in the loop to decide and run each fix. A local AI manager sits on top as something you can talk to. Working name: **self-healing network starter kit**. Private project, based on agent-workflow but making its own decisions.

## Purpose and vision (Jason, 2026-10-30)
The self-healing network is not only something to watch - it is a controlled environment in which to **develop, modify, and validate the services and the rules (firewall, policy, runbooks) that will be deployed to a network**. Because every change here is observed, rated, gated, and recorded, a service or a rule can be proven out - securely and transparently - before it goes live.
- **[planned] Deploy out.** Push validated services and rules from Core to a target network.
- **[planned] Extensions.** Plug-in points to connect Core to real event and log sources, so it watches and heals a real network, not only its own demo one.
- **[planned] Inline security gateway.** Core can sit inline as a device's firewall and gateway: a real device attaches to a dedicated **device/gateway plane** whose gateway is `core-fw`, which filters, logs, and policy-controls its traffic to a managed uplink. **ESP32 devices provide the wireless front-end** (Wi-Fi access bridged into that segment). The existing **management plane stays offline**; the device plane is a separate, explicitly-controlled path with logged egress (a natural extension of the Egress Gatekeeper idea). Implies Core eventually runs on real hardware with real NICs, not only Docker Desktop.

## Suited to
Homelab / small-business network guardian; a transparent, AI-monitored **security gateway** for a device or small set of devices (ESP32 Wi-Fi front-end); air-gapped and regulated environments (OT/ICS, labs) where cloud security tooling cannot go; SOC / analyst training and exercises; change-safety and drift detection against a decided baseline; a reference implementation of safe agentic systems.

## Pillars (what the whole design serves)
1. **Secure and transparent by construction.** Least privilege, offline (management plane), tamper-evident; nothing hidden, every decision on the record.
2. **Agents propose; a person acts.** Nothing changes a managed host on its own; an approved fix is run by a person and recorded immutably.
3. **Self-contained.** Core depends on nothing outside itself; the management plane has no way out, and any device-plane uplink is explicit, policy-controlled, and logged.
4. **Scripts before AI.** script -> rule -> small local model -> mid local model -> external AI (last resort, gated).
5. **Swappable, not locked in.** The model, the orchestrator engine, and (over time) other parts are replaced through small, defined seams - no single vendor or engine is load-bearing.
6. **[planned] Agent training.** The audit log is, by design, a growing human-labelled record of security decisions - every approve / reject / accept-baseline is a *situation -> expert decision* pair. That record is the training signal, built in stages: (a) an evaluation harness that scores agents against seeded scenarios; (b) tuning the rule thresholds from operator feedback; (c) a local dataset to improve the model layer (typed, calibrated decisions trained on the operator's own calls); (d) a Red/Blue exercise curriculum. Captured now as a pillar; implemented later.

## Core principles (operating rules)
1. **Local first.** External AI only through one Egress Gatekeeper **[planned]**, logged and alerted.
2. **Scripts after AI.** Model output is checked against a schema and policy before anything runs.
3. **Everything connects through a simple function-server contract** (MCP-shaped: GET /functions, POST /call), ready to become MCP proper later.
4. **Backups are a health state,** loud when missing **[planned: Backup Sentinel]**.
5. **Agent autonomy** `[planned: discuss]`. Core stays at "agents propose, a person acts"; more autonomy, per action type, is a deliberate future decision.

## Convention
Every new idea is captured as a pillar or open item and marked **[planned]** until built; nothing is dropped, nothing is assumed done.

## Notes
- [Technical Reference](Technical%20Reference.md) (the living build reference; revised as we walk it)
- [Framework Spec](Framework%20Spec.md)
- [Decisions](Decisions.md)
- [Agent Roster](Agent%20Roster.md)
- [Open Items](Open%20Items.md)
