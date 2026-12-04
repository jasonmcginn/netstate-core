---
title: Open Items
visibility: public
updated: 2026-12-04
---

# Open Items

## Next design session: the person always has an action (from the clean VM test, 2026-12-04)

Start here next time. Jason ran Core on a fresh Windows VM from the public repo and found three places
where the console shows something and gives the person nothing to do about it. One principle covers all
three: **the person should always have an action available.**

- [ ] **Baseline: more than "Accept".** Next to "Accept baseline", let the person flag a port that looks
  wrong and send it into the loop as a finding (Blue rates it, Yellow proposes a fix), then accept the rest.
- [ ] **Incidents: a list you can act on.** Click Incidents for the list, click into one, and take actions
  from there (acknowledge, add a note, investigate, ask for a proposal). Today a medium incident is recorded
  and nothing can be done to it: Triage routes only high incidents to Yellow (`correlate.py`).
- [ ] **Run on approval.** A "run it for me" option on a proposal that is approved and passed the policy
  check (Decisions, 2026-12-04: the person still decides, nothing runs without approval). Needs: a runner
  container that is off by default and is the only part of Core allowed to act; exact commands in the
  runbooks (today's steps are written for a person); a console button; an audit entry for every run; new
  tests so "nothing acts without approval" stays proven.
- [ ] **A reset action.** `-Action Reset` that does the README's "start over with clean data" steps with a
  confirmation.
- [ ] **Live progress for the model image.** Stream Docker's build output so the model download shows a
  percentage. The build step now shows a progress bar across images, step numbers and timings only.
- [ ] **One home for the manifest version.** `Test-CoreNetwork.ps1` was pinned to version 9 while the
  manifest moved to 16. Read the expected version from one shared place.
- [ ] **`Init` checks Docker's memory** and offers to leave the model off when there is not enough
  (12.3 GB needed: 8.3 GB of containers plus the 4 GB reserve). No documented way to turn the model off yet.
- [ ] **Docs refresh.** `scripts/Deploy-Core.md` still describes manifest version 9.
- [ ] **Scan test on the site.** A 6-port, 11-host scan rates medium and gets no proposal. The page's
  alert test 2 needs a larger scan (20+ hosts or 50+ ports) and a line on medium versus high.

## Earlier items

- [x] New project, or the next stage? **New, private project** based on agent-workflow (Jason, 2026-10-25)
- [ ] Agent roster and autonomy levels: may allow agents to act (Core wins over agent-lab). Discuss once the framework is complete
- [ ] Who is "the manager" in the UI: Jason, the orchestrator, or both (agent prepares, Jason decides)? Jason said "yes, this is good" to both; confirm
- [ ] Manifest format for agents `[Decide]`
- [ ] Knowledge base store (vector + structured) `[Decide while designing]`
- [ ] UI considerations: approvals, team reports, egress log, backup health `[TBD]`
- [ ] **Model gateway first real run.** LiteLLM in `agt-white-egress` is built (manifest 16, `-Action Gateway`) and tested with stand-ins only. On a real machine: confirm cosign verifies the pinned version, the container starts under read-only / no-capabilities settings (adjust `tmpfs` if it needs another writable folder), and a hosted question round-trips redacted and audited
- [ ] Gateway budget, alerts and an egress log panel `[planned]`
- [x] Hardware confirmed by report (see Decisions). Minimum still found by benchmark
- [x] Ollama: runs in Core as the `core-models` container (Core is self-contained)
- [x] Build folder is `AITools\AgentOrchestrationManager`; delete the old misspelled empty folder
- [ ] Backups: second media and off-site `[TBD]`; backup script `[TBD]`
- [ ] **Cleanup later:** move Core storage off the Windows drive for container speed (WSL Linux file system on E:), by changing `CORE_DATA_ROOT`
- [x] Core's network: self-contained, own demo network and firewall, 10.50.0.0/16 (Jason, 2026-10-26)
- [x] First real run on Jason's machine: all checks passed (2026-10-26):: `Deploy-Core.ps1` (Init), `-Action Up`, `Test-CoreNetwork.ps1`
- [ ] Pin the base image `debian:trixie-slim` by digest `[verify]`
- [ ] GPU passthrough in Docker Desktop on this machine `[verify]`; `.wslconfig` memory value `[verify]`
- [x] Framework Spec section 4: Functions drafted (wave 1, from the scenario), 2026-10-26
- [x] Who runs an approved fix: a person, by hand (Functions 4.5, Jason 2026-10-26)
- [ ] `.env` backed up, or a password manager only `[Decide]`
- [x] core-console 0.1 built and verified on Jason's machine (45 checks pass, 2026-10-26)
- [x] Docker Desktop egress: routed segments leaked through Docker's .254 gateway; fixed by creating them with no host gateway (2026-10-26)
- [ ] Docker's built-in DNS answers outside names from Core containers: a possible leak channel `[verify]`
- [x] Recurring console ERR_EMPTY_RESPONSE after recreate: fixed by pinning the console's primary network to core-front (network priority) so the port publishes through the gateway-ful leg (2026-10-27). Watch whether it fully stops recurring
- [x] Console UX: every POST form (chat, approve/reject/mark-run, accept-baseline, login) now shows a working state (spinner + "Sending..."/"Working...") and blocks a second submit until the response; auto-refresh pauses while a submit is in flight (2026-10-27)
- [x] First agent loop built and tested: core-mcp-logs + agt-blue-monitor + console findings (2026-10-26)
- [ ] Add the model judgment to the Monitor and Triage (rules are the floor)
- [x] Triage built and tested: correlation, rating, routing, incidents (2026-10-26)
- [x] Audit Logger built and tested: single hash-chained audit log, mirrors findings and incidents (2026-10-26)
- [x] Remediation Proposer built and tested: runbook -> proposal with undo, unrun (2026-10-26)
- [x] Policy Checker + console Approvals built and tested: approve/reject/mark-run, decision recorded through the Audit Logger (2026-10-26)
- [x] Red the Baseline Watcher built and tested: probing, accepted baseline, drift (leaking/closed port) (2026-10-26)
- [x] Blue assesses Red's exposure findings into rated incidents (danger vs. risk); Yellow `close-exposed-port` runbook, policy-approved; proven end to end through the agent modules (2026-10-27)
- [x] Health Checker (agt-yellow-health) built: TCP service checks (SSH, web) with confirm/debounce, raises service-down / service-recovered; Triage rates to a service-health incident; Yellow `restart-service` runbook, policy-approved; manifest v9->v10 upgrade verified (2026-10-27)
- [ ] Health Checker ICMP liveness (ping net-client); needs a raw socket, deferred from v1
- [x] Decision Briefer (agt-white-briefer) built: one brief per proposal (incident + fix + policy verdict) shown in the console at decision time; template now, mid model later; manifest v10->v11 verified (2026-10-27)
- [x] Orchestrator made swappable: console speaks a fixed Orchestrator contract to orchestrator_container; core-orchestrator-stub + Talk-to-Core chat panel built; manifest v11->v12 verified (2026-10-27)
- [x] GPU passthrough verified (GTX 1060 6GB; qwen2.5:3b runs 100% GPU) and core-models (Ollama) stood up: pinned 0.40.11, GPU, 6g; Deploy-Core -Action PullModel fetches models past the no-egress rule; manifest v12->v13 (2026-10-27)
- [x] Built our own orchestrator engine (core-orchestrator): Orchestrator contract, calls core-models (OpenAI-compatible), Core-aware prompt, routes/briefs, never acts. orchestrator_container points at it; stub is a disabled fallback. Model = rules.orchestrator_model (env, swappable). v1 chat-with-context; manifest v13->v14 (2026-10-27)
- [x] Engine v2 (tool-calling) built: read-only tools (core_status, incidents/findings/proposals, baseline) + loop; the engine answers from live state; manifest v14->v15 (2026-10-27). Watch real tool-call reliability on qwen2.5:3b vs hermes3:3b
- [ ] Engine v2.1: tools that call the agents' function servers (firewall drops via core-mcp-logs, audit trail); and let the model draft (never run) a proposal for approval
- [ ] If qwen2.5:3b tool-calling is unreliable, PullModel hermes3:3b and set rules.orchestrator_model
- [ ] Decide the starter brain model (qwen2.5:3b vs hermes3:3b on GPU); try a 7-8B (CPU) for stronger tool-calling later. Swappable via env
- [ ] .wslconfig memory value still to confirm if the memory budget check trips once core-models (6g) is enabled
- [ ] Offensive Red in the `red` profile (opt-in exercises), separate from the always-on watcher
- [ ] Baseline capture: show-state -> prompt-with-choices -> decided snapshot (reuses the approvals mechanism); define once the model runs end to end
- [ ] Wrap the function servers as MCP when Hermes lands (contracts unchanged)
- [ ] Hermes chat panel: pin Hermes's image; check its API covers the chat `[verify]`
- [ ] First image builds: GitHub Actions in the private repo, or local push `[Decide]`

## Planned directions (vision, from walking the Technical Reference - 2026-10-30)
These widen what Core is for. All **[planned]**; captured now, built later.
- [ ] **Build-and-validate environment.** Use Core to develop, modify, and validate services and rules (firewall, policy, runbooks), proven out under the observe/rate/gate/audit loop before going live.
- [ ] **Deploy out.** Push validated services and rules from Core to a target network.
- [ ] **Extensions / plug-ins.** Hook Core into real event and log sources so it watches and heals a real network, not only its own demo one.
- [ ] **Inline security gateway.** Put a real device behind `core-fw` (its firewall and gateway) on a dedicated **device/gateway plane**, separate from the offline management plane, with explicit, logged, policy-controlled uplink (extends the Egress Gatekeeper idea).
- [ ] **ESP32 wireless front-end.** ESP32 devices provide Wi-Fi access bridged into the device plane.
- [ ] **Real-hardware deployment target.** Running inline on real hardware with real NICs (beyond Docker Desktop) - design and hardware plan.
- [ ] **Agent training (pillar).** Staged: (a) evaluation harness scoring agents against seeded scenarios; (b) tune rule thresholds from operator feedback; (c) a local dataset mined from the audit log to improve the model layer; (d) a Red/Blue exercise curriculum. The audit log (every approve/reject/accept-baseline) is the human-labelled dataset.
- [ ] **Typed, calibrated decisions for the model layer**: the judgment agents emit a typed decision with a confidence, and escalate to the human below a threshold.
