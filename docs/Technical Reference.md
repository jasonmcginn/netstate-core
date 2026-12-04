---
title: Technical Reference - NetStateData Systems - Core
visibility: public
verified: false
status: living document (built through manifest v15; updated as the project completes)
updated: 2026-10-27
---

# Core - Technical Reference

How NetStateData Systems - Core is built and why: the architecture, every container and
agent, the scripts and objects, how each one works and makes decisions, the significant
choices made along the way, and the security model. This is a living document; it will be
added to and rearranged as the project finishes. Where something is planned but not yet
built it is marked **[planned]**.

> **Encryption note (whole document).** Core runs on a single host, on private Docker
> segments with no internet, so today the traffic *inside* Core is plaintext HTTP (the
> agents' function servers on :8000, the model runtime on :11434, the console's internal
> calls). This is acceptable for the current single-host, offline stage and is called out
> here so it is not forgotten: **all in-network communication is to be upgraded to
> encrypted transport (TLS, likely mutual TLS between Core services) in a later pass.** It
> does not change any contract below, only the transport under it.

---

## 1. What Core is

Core is a self-contained, offline "self-healing network" starter kit: a locked-down set of
Docker containers that watch a small managed network, detect problems, rate them, propose
fixes with a way to undo them, record every step tamper-evidently, and let a person decide
and run the fix by hand. A local language model sits on top as a manager you can talk to.

Two rules shape everything:
- **Agents propose; a person acts.** Nothing in Core changes a managed host on its own.
- **Self-contained and offline.** Core depends on nothing outside itself and has no way
  out to the internet except one container that is currently disabled.

---

## 2. The decision journey (significant choices and why)

The order these were decided matters as much as the result, so here is the throughline.

1. **Define before building.** The network, containers, agents, and functions were fully
   specified (the Framework Spec) before any image was built. *Why: a self-healing system
   is mostly about boundaries; those are cheap to get right on paper and expensive to
   retrofit.*
2. **Scripts first, AI only where rules cannot decide.** Every agent began as plain rules;
   a model is added only for judgment rules cannot make. *Why: deterministic, auditable,
   and testable behavior as the floor.*
3. **Teams.** White (governance/logging), Blue (detection), Yellow (health and repair
   proposals), Red (scoped reconnaissance), Purple **[planned]**. *Why: least privilege
   falls out naturally when each agent has one team job.*
4. **Self-contained (hard pivot, 2026-10-26).** An early plan built Core on top of an
   existing lab network; Jason's intent was "from scratch." Core was rebuilt to use nothing
   from the lab: its own segments, its own firewall, its own demo hosts.
5. **Manifest-driven deployment.** One file (`core-manifest.yaml`) describes everything;
   `Deploy-Core.ps1` validates it against the spec's rules and *generates* the `.env`, the
   Compose file, and the firewall rules. *Why: the spec's rules become code, and nothing is
   hand-edited in two places.*
6. **In-place manifest upgrades.** A configured manifest is never rebuilt for a new version;
   Deploy-Core upgrades it in place, keeping every value, showing what it adds, and keeping
   a backup. *Why: the manifest holds the operator's real settings; a version bump must not
   cost them.*
7. **No accidental way out.** Jason's own test runs found two egress leaks on Docker Desktop
   (a routed segment's `.254` gateway, and the console's front leg). Fixed by creating the
   internal segments with **no host gateway** (`inhibit_ipv4`) and by the console dropping
   its default route at start-up. *Why: "offline" has to be enforced by the network, not
   trusted.*
8. **Our own console, not a vendor dashboard.** `core-console` is Core's home and grows a
   panel per feature; it reads state and passes decisions, and never acts on a host itself.
9. **The loop, built one agent at a time**, each proven before the next: Monitor ->
   findings; Triage -> rated incidents; Audit Logger -> one hash-chained record; Remediation
   Proposer -> a fix with an undo; Policy Checker + Approvals -> a gated, recorded decision;
   Red -> a baseline watcher; exposure and health assessment; the Decision Briefer.
10. **Red is a prober, not an attacker.** Red constantly, lightly probes the managed hosts,
    keeps an *accepted baseline* (a decided snapshot), and flags drift. An offensive Red is
    kept for a future opt-in profile.
11. **Run-by-hand.** An approved fix is still just a plan; a person runs it. No agent holds a
    function that changes a managed host. An automated runner is deferred to the autonomy
    discussion.
12. **The orchestrator is swappable by design.** Before adding a model, a thin **Orchestrator
    contract** was put between the console and whatever engine answers it, so the engine can
    be replaced by changing one manifest pointer. *Why: Jason did not want to be locked to
    any one engine.*
13. **Build our own engine, reference (don't run) Hermes Agent.** Hermes Agent is real,
    MIT-licensed, and offline-capable, but it is a full assistant (shell, code execution,
    browser, chat connectors) that would have to be fenced to fit Core's never-acts/offline
    rules. Decision: build a small Core-shaped engine, use Hermes's MIT source as a
    *reference* for the tool-calling loop and local-model client, and keep a Nous Hermes
    *model* as a swappable brain option.
14. **Model is an env knob; runtime speaks an open standard.** The brain is named in the
    manifest (`orchestrator_model`) and injected as an env var (swap without a rebuild); the
    engine talks to the model over the OpenAI-compatible API (so the runtime is swappable
    too).
15. **The engine gets read-only eyes, never hands.** v2 gives the engine tools that *read*
    Core's state so it can answer from real data; every tool is read-only, so "never acts"
    holds by construction.

The full dated log is in **Core - Decisions**.

---

## 3. Architecture

### 3.1 Segments and the address plan

Core's address block is **10.50.0.0/16**. Five segments:

| Segment | Range | Role | Internet | On it |
|---|---|---|---|---|
| `core-mgmt` | 10.50.0.0/24 | management | No (no host gateway) | all Core infra, MCP servers, White/Blue/Yellow agents, the model runtime, the console |
| `net-lan` | 10.50.10.0/24 | managed | No | `net-client` (.11), `agt-red-emulator` (.13) |
| `net-dmz` | 10.50.20.0/24 | managed | No | `net-server` (.10) |
| `core-egress` | Docker NAT | egress | **Yes** | `agt-white-egress` only **[planned, disabled]** |
| `core-front` | 10.50.250.0/24 | front | No (NAT, masquerade off) | `core-console` only; carries its port to 127.0.0.1 |

**`core-mgmt` host numbers:** .1 `core-fw`, .5 `core-console`, .10 `core-hermes` [planned],
.11 `core-orchestrator-stub` (fallback), .12 `core-orchestrator`, .15 `core-dockerproxy`,
.20 `core-models`, .30 `core-mcp-logs`, .31 `core-mcp-runbooks` [planned], .50
`agt-white-audit`, .51 `agt-white-policy`, .52 `agt-white-egress` [planned], .53
`agt-white-briefer`, .54 `agt-white-backup` [planned], .60 `agt-blue-monitor`, .61
`agt-blue-triage`, .70 `agt-yellow-health`, .71 `agt-yellow-remediation`. On the managed
segments: `core-fw` is .1, managed hosts .10-.49, Red .13 on `net-lan`.

**Why `core-front` exists:** a routed segment cannot publish a port, so the console's
127.0.0.1:8080 is carried on a small NAT bridge with masquerade off (it can bring the port
in but nothing on it can get out). The console is pinned to this leg as its primary network
(Docker network priority 100 vs 10) so its published port always routes through the leg that
has a gateway - the fix for a recurring empty-response flake on recreate.

**Why no host gateway on the internal segments:** on Docker Desktop a normal bridge's `.254`
gateway let containers reach the internet. Creating `core-mgmt`/`net-lan`/`net-dmz` with
`com.docker.network.bridge.inhibit_ipv4=true` removes the host-side address, so a default
route leads nowhere and there is physically no way out. Routing *through* `core-fw` is
unaffected.

### 3.2 The firewall: `core-fw`

One container on every internal segment at `.1` (interfaces named `mgmt`, `lan`, `dmz`), so
every packet between segments crosses it. **Default deny, everything logged.** Rules are
generated from the manifest into `compose/fw-rules.v4` and loaded at every start, so a
restart restores them by itself. Allowed connections are logged `CORE-ALLOW`; everything
else, in every direction, is logged `CORE-DROP` and dropped. Logging is via NFLOG to
`ulogd2`, written to `CORE_DATA_ROOT/logs/core-fw/fw.log`.

Starting allow rules (everything else is dropped):

| From | To | Allowed | Why |
|---|---|---|---|
| `net-lan` | `net-server` | tcp 22, 80 | users reach services |
| `agt-yellow-health` | `net-server` | tcp 22, 80; icmp | health checks |
| `agt-yellow-health` | `net-client` | icmp | liveness |

The firewall's drop log is also Core's **offline proof**: if any container ever tried to
reach outside, the attempt would appear as `CORE-DROP`.

### 3.3 The loop (data flow)

```
 Red (probe + baseline)        Blue Monitor (read fw.log)
          \                         /
           v                       v
         findings store  <---------
                |
                v
         Blue Triage  -- rate: scans -> incident; exposure -> danger vs risk;
                |         service-down -> service-health             (incidents store)
                v
         Yellow Remediation -- fill a runbook -> proposal with an undo, UNRUN  (proposals store)
                |
                v
         White Policy Checker -- gate: reversible, approved runbook, actionable
                |
                v
         White Decision Briefer -- one plain-language brief per proposal      (briefs store)
                |
                v
         core-console -- shows incidents/proposals/briefs; you Approve/Reject/Mark-run
                |         (every decision recorded through the Audit Logger)
                v
         a person runs the approved fix BY HAND on the host

 White Audit Logger -- mirrors every finding, incident, proposal, and decision
                       into ONE hash-chained record (the backbone)

 core-orchestrator -- the manager brain you talk to; read-only tools over the
                      stores above; calls core-models for reasoning; never acts
```

---

## 4. The orchestration loop, end to end

1. **Red** probes each managed host (a small fixed port set + ping), keeps a picture of what
   each exposes, and compares it to the host's **accepted baseline**. New exposure, a closed
   port, or a host down becomes a finding.
2. **Blue Monitor** reads the firewall log through `core-mcp-logs` and raises findings for
   scan-style patterns (port scan, host sweep, repeated drops). Red's own address is a known
   prober, so Red is not mistaken for a scanner.
3. **Blue Triage** turns findings into rated **incidents**: it correlates scan findings by
   source and rates them; it assesses Red's `leaking-port` findings as **danger vs. risk**;
   it rates the Health Checker's `service-down` findings. It routes medium/high to Yellow.
4. **Yellow Remediation** matches the incident's category to a **runbook** and writes a
   **proposal**: the exact steps, each with an undo, UNRUN, flagged reversible.
5. **White Policy Checker** gates the proposal: it must be reversible, built from an approved
   runbook, and actually do something.
6. **White Decision Briefer** writes one short **brief** per proposal (what happened, the
   fix, the policy verdict) for the console.
7. **You decide in the console** (Approve / Reject / Mark run). The decision is recorded
   **through the Audit Logger** (the single writer), so it is immutable and in the same chain
   as everything else. The proposal itself is never edited; its status is computed from the
   latest decision.
8. **A person runs the approved steps by hand** on the host, then marks it run.
9. At any point you can **ask the orchestrator** what is happening; it reads the same stores
   and answers from real data.

---

## 5. Containers and agents

Every Core container (not the managed demo hosts) is hardened the same way unless noted:
non-root user, read-only root filesystem, all Linux capabilities dropped, `no-new-privileges`,
a small tmpfs for scratch. Memory is capped per container. Images are Core-built and pinned
(`netstate-core/<name>:0.1.0`), except the model runtime (`ollama/ollama:0.40.11`).

### 5.1 Core infrastructure

**`core-fw`** - the firewall/router (section 3.2). Built from Debian slim with iptables and
ulogd2. Exceptions to hardening: it holds `NET_ADMIN` and `NET_RAW` because it *is* the
firewall. Mounts its log folder and the generated rules file (read-only).

**`core-console`** (`.5` + `core-front .5`, published 127.0.0.1:8080) - the management web
shell. Python/FastAPI, server-rendered pages with light JavaScript, no external scripts or
fonts (Core is offline). It **reads** Core's state (status, firewall, findings, incidents,
proposals, briefs, audit, baseline, deploy history) and **passes decisions**; it never acts
on a host. Login is a user name plus a 12+ character password stored only as a salted
PBKDF2 hash in a git-ignored secrets file; sessions are signed, `SameSite=Strict`, HttpOnly
cookies; five failures in five minutes locks sign-in for five minutes. Strict security
headers (CSP, no-referrer, nosniff, DENY framing). Panels auto-refresh every 5s; every POST
form shows a working state and blocks a second submit until the response. At start-up it
drops its default route and refuses to start if one remains, then runs as a non-root user.
Decisions: none of its own; it computes proposal status from the audit log and shows the
Policy Checker's verdict, but the judgments are the agents'.

**`core-dockerproxy`** (`.15`) - the only container that touches the Docker socket (read-only).
It answers `GET /containers` with Core's containers (name, state, health, image) and refuses
every other path and method, and never forwards to Docker. This is how the console shows live
container status without any agent holding the socket.

**`core-orchestrator`** (`.12`) - Core's own manager engine (section 6). Answers the
Orchestrator contract, calls `core-models` for reasoning, has read-only tools over the state
stores, and never acts.

**`core-orchestrator-stub`** (`.11`, disabled) - a placeholder engine kept as a fallback and
reference; it answers the contract with no model.

**`core-models`** (`.20`) - the model runtime, Ollama `0.40.11`, on the GPU (the only
container allowed the GPU). It runs whatever model the engine uses as its brain. `core-mgmt`
has no internet, so models are fetched out-of-band by `Deploy-Core.ps1 -Action PullModel`
(a throwaway container with network pulls into the shared `models` volume); after that
`core-models` serves the model with no run-time internet. No healthcheck (the Ollama image
has no Python for the generated check); the engine checks model readiness itself.

**`core-hermes`** (`.10`) **[planned, disabled]** - reserved as a future alternative
orchestrator engine, pointed at via the same contract pointer if ever wanted.

### 5.2 Shared MCP / function servers

**`core-mcp-logs`** (`.30`) - read-only log functions over `CORE_DATA_ROOT/logs`:
`Read-LogSlice`, `Get-NewEvents` (cursor-based, so nothing is skipped or re-read),
`Get-FirewallDrops` and `Find-AuthFailures` (grouped summaries for Triage). Refuses any
unknown function and any write.

**`core-mcp-runbooks`** (`.31`) **[planned, disabled]** - will serve runbooks once a second
agent needs them; the Remediation Proposer reads them locally for now.

All function servers share a simple contract: `GET /functions` (the catalogue) and
`POST /call {function, args}` with every argument checked against the catalogue; no free-form
text becomes a command.

### 5.3 White (governance and logging)

**`agt-white-audit`** - the Audit Logger, the **single writer** of one hash-chained audit
log. A background mirror copies every new finding, incident, and proposal into it as a
compact entry; it serves `Write-AuditEntry` (append-only, used by the console's decisions and
other agents) and `Get-AuditTrail` (entries with the chain verified). Decisions: none - it
records, it does not judge. This log is the backbone the approvals and briefs build on.

**`agt-white-policy`** - the Policy Checker. `Test-PolicyCompliance(proposal)` reads the
proposal and `config/policy/policy.yaml` and returns pass/fail plus the failing rule. Rules
now: every changing step must carry a real undo (reversible); the proposal must be built from
an approved runbook; it must have at least one changing step. Decisions: a pure rule - it
never lets a non-reversible or off-policy proposal pass.

**`agt-white-briefer`** - the Decision Briefer. For each proposal it gathers the incident,
the proposal, and the Policy Checker's verdict and writes one short brief (headline, what
happened, the proposed fix, the policy line, and a bottom line drawn strictly from those
inputs). Decisions: a template now (it adds no fact not in its inputs); the mid model writes
the prose later under the same rule. Writes only briefs; never acts.

**`agt-white-egress`** **[planned, disabled]** - the Egress Gatekeeper: the only container
that will join an internet segment, for controlled outbound to external AI with redaction,
logging, alerts, and a budget. Mode off.

**`agt-white-backup`** **[planned, disabled]** - the Backup Sentinel: reports backup health
(last backup, 3-2-1 status, last restore test); reads only.

### 5.4 Blue (detection and triage)

**`agt-blue-monitor`** - the Monitor. Polls `Get-NewEvents` for `fw.log`, applies rule-based
detection (port scan, host sweep, repeated drops), and raises findings. Keeps its log cursor
on disk so a restart resumes without re-raising. Treats Red's address (`KNOWN_PROBERS`,
injected by Deploy-Core) as a known prober. Decisions: rules now; a small model later.

**`agt-blue-triage`** - Triage, the rater. Three paths, all writing hash-chained incidents:
- **Scan correlation**: groups the Monitor's scan findings by source over a window, pulls
  firewall-drop and auth-failure summaries, and rates `scanning < reconnaissance <
  intrusion-attempt` (a large scan, or failed logins on top, escalates).
- **Exposure assessment**: turns Red's `leaking-port` finding into an `exposure` incident,
  rating **danger** (impact if the service is abused) and **risk** (chance of abuse, from the
  service's auth posture) separately, then combining them (impact-weighted).
- **Health assessment**: turns the Health Checker's `service-down` finding into a high
  `service-health` incident.
Medium-or-worse routes to Yellow. Decisions: rules now; a small model later. Raises a fresh
incident only when something is new in the window or its severity rises.

### 5.5 Yellow (health and repair proposals)

**`agt-yellow-health`** - the Health Checker. On a timer it opens TCP connections to the
services the firewall allows it (`HEALTH_CHECKS`, built by Deploy-Core from its allow rules:
SSH 22 and web 80 on `net-server`), records up/down and latency, and raises a `service-down`
finding after a short confirm (so a blip does not cry wolf) and a `service-recovered` note
when it returns. It connects and closes; it never changes a host. Hardening exception: it
holds `NET_ADMIN` only to add its route via `core-fw` at start-up, then drops to a non-root
user (TCP connects need no capability). ICMP liveness to `net-client` is **[planned]** (needs
a raw socket).

**`agt-yellow-remediation`** - the Remediation Proposer. For each incident routed to Yellow it
finds the runbook whose `applies_to` covers the incident's category, fills its steps from the
incident (`{src}`, `{host}`, `{ip}`, `{ports}`, `{service}`...), and writes one proposal: the
exact steps, each with its undo, UNRUN, flagged reversible when every change has a real undo.
It proposes once per incident and **runs nothing**. Current runbooks: `contain-scanning-source`,
`close-exposed-port`, `restart-service`.

### 5.6 Red (scoped reconnaissance)

**`agt-red-emulator`** (`net-lan .13`) - the Baseline Watcher. On a timer it probes each
managed host (a small fixed port set via nmap, plus ping) and keeps a picture of what each
exposes. A **baseline is a decided snapshot**: Red raises a `baseline-pending` finding, the
manager clicks Accept in the console (recorded through the Audit Logger), and Red reads that
decision and promotes the current observation to the accepted baseline. From then on it
raises a finding on drift: a new **leaking-port** (high if it is a risky service - a shell,
database, RDP), a **port-closed**, or a **host-down**. Recon only - it scans and pings, it
never changes a target. Hardening exception: runs as root with `NET_ADMIN` (its route) and
`NET_RAW` (nmap). Always on (profile `core`); an offensive Red is a future `red` profile.

### 5.7 Managed demo hosts

**`net-server`** (`net-dmz .10`) - web on 80 and SSH on 22, logging to its log folder.
**`net-client`** (`net-lan .11`) - an ordinary user machine (ping, curl, nmap). Deliberately
**not** hardened: they behave like ordinary machines for the agents to watch, run as root,
have writable filesystems. They have no route to Core.

---

## 6. The orchestrator engine and the model

**The Orchestrator contract** (the whole surface the console depends on):
- `GET /health` -> `{ok, engine, model, ready}`
- `POST /chat {message, session}` -> `{ok, engine, reply, ready}`

The console speaks only this to whatever `orchestrator_container` names; Deploy-Core injects
`CORE_ORCHESTRATOR=http://<that container>:8000` into the console. **Swapping engines is one
manifest pointer**, nothing else changes.

**`core-orchestrator`** implements the contract:
- It calls `core-models` over Ollama's **OpenAI-compatible** endpoint
  (`/v1/chat/completions`), so the runtime is a standard, swappable backend.
- The **brain** is `rules.orchestrator_model` (now `qwen2.5:3b`), injected as `ORCHESTRATOR_MODEL`;
  swapping the model is a one-line manifest edit, no rebuild.
- `/health` reports `ready` by checking the runtime has the model loaded (no inference).
- A **Core-aware system prompt** makes it answer as Core's orchestrator and forbids inventing
  state or claiming to have acted on a host.

**Read-only tools (v2)** - `tools.py` exposes tools the model can call, each reading a store
the console also reads (mounted read-only): `core_status` (the snapshot: counts by severity
and baseline drift), `list_incidents`, `list_findings`, `list_proposals`, `baseline_status`.
The **tool-calling loop** offers the model these tools, runs whatever it calls, feeds the
results back, and loops (a few steps) until the model answers from real data; it degrades to a
plain answer if the model offers no tool call or the runtime rejects tools. **Every tool is
read-only** - the engine is only ever given tools that read, so "routes and briefs, never
acts" holds by construction.

How it decides: the model decides *which* tool to call and how to summarize; the tools decide
*nothing* (they return facts). Tool-call reliability is model-dependent - a 3B model fetches
and summarizes well but reasons thinly about significance; a function-call-tuned or larger
model (`hermes3:3b`, or a 7-8B on CPU) is a one-line swap when sharper judgment is wanted.

**[planned] v2.1**: tools that call the agents' function servers (firewall drops via
`core-mcp-logs`, the audit trail), and letting the model *draft* (never run) a proposal for a
person to approve.

---

## 7. Data, state, and integrity

All state lives in bind mounts under `CORE_DATA_ROOT` (git-ignored, on the local Windows
filesystem for now, every path behind a variable so it can move with a one-value change).

| Store | Path under `CORE_DATA_ROOT` | Shape | Written by |
|---|---|---|---|
| Findings | `findings/<agent>.jsonl` | append-only, hash-chained | Red, Blue Monitor, Health Checker |
| Incidents | `incidents/incidents.jsonl` | append-only, hash-chained | Blue Triage |
| Proposals | `proposals/proposals.jsonl` | append-only, hash-chained | Yellow Remediation |
| Audit | `audit/audit.jsonl` | append-only, hash-chained, single writer | White Audit Logger |
| Briefs | `briefs/briefs.jsonl` | append-only, hash-chained | White Briefer |
| Baseline | `baseline/baseline.json` | decided snapshot per host | Red (on the manager's accept) |
| Agent state | `agents/<name>/` | cursors, seen-keys, status | each agent |
| Logs | `logs/` | firewall and demo-host logs | core-fw, net-* |
| Models | `models/` | Ollama model blobs (not backed up) | core-models |
| Deploy history | `deploy-history.jsonl` | one line per Build/Up/Down | Deploy-Core |

**Integrity contract:** the append-only logs are **hash-chained** - each record carries the
previous record's hash, so a changed, deleted, or truncated record breaks the chain and shows
exactly where. The console verifies the chain and flags tampering. State files are written
safely (temp file, flush, atomic replace). The intent (and partly built): a container loads
and verifies its state before reporting healthy, and refuses to start on bad data.

**Decided-snapshot baseline:** the baseline is not what Red guesses is normal - it is what the
manager accepted, recorded through the Audit Logger, the same decide-and-record mechanism as
approvals. Red compares observations to that accepted snapshot.

---

## 8. Scripts and objects

**`scripts/Deploy-Core.ps1`** - the one operational script. Actions: `Plan` (validate +
generate, deploy nothing), `Build` (build images), `Up` (create segments, data folders,
secrets, then `docker compose up`), `Down`, `Status`, `Init` (first-run questions ->
manifest), `Login` (set the console password hash), `PullModel -Model <name>` (fetch a model
into the models volume past the no-egress rule). It **generates** `.env`,
`compose/core.compose.yaml`, and `compose/fw-rules.v4` from the manifest - the generated files
are never hand-edited.

**`scripts/Test-CoreNetwork.ps1`** - proves the network after an Up: segments and firewall
legs, rules loaded, no default routes, every allow rule works and everything else is dropped,
Core unreachable from the managed network, no internet anywhere, the chains verify. It
base64-encodes JSON test bodies to survive PowerShell 5.1 quoting.

**`core-manifest.yaml`** - the single source of truth: project, paths, networks, firewall
rules, the team/role rules, and every container (image, team, memory, address, mounts,
profile, enabled). `core-manifest.defaults.yaml` seeds a fresh install.

**`config/runbooks/*.yaml`** - fix procedures (schema: `id`, `applies_to`, `summary`,
`steps[{describe, changes, run, undo}]`). Read-only in git; Core never runs them - a person
does. Current: `contain-scanning-source`, `close-exposed-port`, `restart-service`.

**`config/policy/policy.yaml`** - what the Policy Checker enforces: `require_reversible`,
`approved_runbooks`, `require_action`.

**Shared code objects** (small, repeated by design): a **hash-chained append-only store**
(`append`/`read_all`/`last_hash`), a **findings/record writer**, and each agent's **state
file** helpers (atomic write). The firewall rules, routes, and per-agent env (`RED_TARGETS`,
`KNOWN_PROBERS`, `HEALTH_CHECKS`, `CORE_ORCHESTRATOR`, `CORE_MODELS`, `ORCHESTRATOR_MODEL`) are
all derived by Deploy-Core from the manifest, not hand-written.

---

## 9. Manifest and deployment system

- **First run** (`Init`) asks four questions (data folder, config folder, backups folder,
  address block) and builds the manifest from the defaults.
- **The spec's rules run as validation before anything deploys**: naming, team-in-the-name,
  Red only in its profile and only on managed segments, Core only on `core-mgmt`, only
  `core-fw` across segments and at `.1`, firewall rules that name real segments/containers,
  `NET_ADMIN` only where a route needs it, unique in-subnet addresses, no overlapping subnets,
  only the egress container on an internet segment, only the model runtime on the GPU, no
  Docker socket except the proxy, ports on 127.0.0.1 only, pinned images, and the memory
  budget within Docker's limit plus a reserve.
- **In-place upgrades**: a configured manifest is upgraded version by version (currently
  through **v15**), keeping every operator value, showing what each step adds, and keeping a
  `.v<old>.bak.yaml`. Version history in brief: v3 console/proxy/front; v4 first loop
  (logs + Monitor); v5 Triage; v6 Audit Logger; v7 Remediation Proposer; v8 Policy Checker;
  v9 Red; v10 Health Checker; v11 Decision Briefer; v12 orchestrator seam + stub; v13
  `core-models`; v14 the engine; v15 the engine's read-only store mounts.

---

## 10. Security model

Core's security is structural - enforced by the network and the container runtime, not by
good behavior.

- **Least privilege per container.** All capabilities dropped, then only what a container's
  job needs is added back, each documented: `core-fw` (`NET_ADMIN`, `NET_RAW`); `agt-red-emulator`
  (`NET_ADMIN`, `NET_RAW`); `agt-yellow-health` and `core-console` (`NET_ADMIN` to set/drop a
  route at start-up, then drop to a non-root user). Nothing else holds a capability.
- **Non-root, read-only, no-new-privileges.** Every Core container runs as a non-root user
  with a read-only root filesystem and a small tmpfs; `no-new-privileges` is set. The managed
  demo hosts are deliberately the exception (they imitate ordinary machines).
- **No way out.** No segment has internet except `core-egress` (and only the - currently
  disabled - Egress Gatekeeper may join it). Internal segments have no host gateway, so there
  is no default route to the internet; the console additionally deletes its default route and
  refuses to start if one remains.
- **No lateral trust.** Default-deny firewall between every segment, every drop logged.
  Managed hosts have no route to Core. Blue reads logs rather than sitting on the managed
  network, so nothing there can reach it.
- **Only one container touches the Docker socket** (`core-dockerproxy`, read-only, answers a
  single filtered GET and nothing else). **Only the console publishes a port**, on 127.0.0.1.
- **Agents never act on hosts.** No agent holds a function that changes a managed host; the
  orchestrator's tools are read-only. An approved fix is run by a person, by hand, and that
  decision is recorded immutably.
- **Tamper-evident records.** Hash-chained append-only logs; a single audit writer; the
  console verifies and flags any break.
- **Secrets.** No secret in the repo. The console login is a salted PBKDF2 hash in a
  git-ignored secrets file (set via `Deploy-Core -Action Login`, kept in a password manager); any future
  keys (the Egress Gatekeeper) come from a git-ignored `.env` filled from a password manager.
- **Console hardening.** Login with lockout, signed `SameSite=Strict` HttpOnly session
  cookies, strict CSP and security headers, no external scripts or fonts, local-only on
  127.0.0.1.

**[planned] Encryption.** As noted at the top: intra-Core transport is plaintext HTTP today
(single host, private no-internet segments). It is to be upgraded to encrypted transport
(TLS, likely mutual TLS between Core services, and HTTPS for the console) in a later pass.
The contracts above do not change; only the transport under them.

**[planned] other security items:** pin base images by digest (not just tag); verify Docker's
built-in DNS cannot be a leak channel; the Egress Gatekeeper (redaction, logging, budget) if
and when outbound AI is wanted; remote access to the console, designed later.

---

## 11. Built vs. not yet

**Built and running (manifest v15):** the self-contained network and firewall; the demo hosts;
the console (login, status, firewall, findings, incidents, proposals, briefs, audit, baseline,
deploy history, Talk-to-Core); the read-only Docker proxy; the full detect -> rate -> propose
-> gate -> brief -> decide -> run-by-hand loop (Red, Blue Monitor, Blue Triage, Yellow Health,
Yellow Remediation, White Audit, White Policy, White Briefer); the model runtime
(`core-models`/Ollama on the GPU); the swappable orchestrator engine with read-only
tool-calling over live state.

**Not yet:** encrypted transport; the model's deeper judgment (bigger/function-tuned brain);
engine v2.1 (function-server tools, drafting proposals); the Egress Gatekeeper; the Backup
Sentinel; `core-mcp-runbooks`; an offensive Red profile; Hermes (or another) as an alternative
engine; ICMP liveness in the Health Checker; pinning base images by digest; remote console
access; the autonomy discussion (anything beyond "agents propose, a person acts").
