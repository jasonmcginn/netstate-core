---
title: Framework Spec - NetStateData Systems - Core
visibility: public
verified: false
status: draft (network built and tested; containers drafted)
updated: 2026-10-27
---

# Framework Spec

Everything Core needs is defined here before anything is built (Jason, 2026-10-25): **network, containers, agents, functions.** Items marked `[Decide]` are Claude's proposals until Jason agrees.

## 0. Ground rules (decided)
- **Core is self-contained (Jason, 2026-10-26):** it depends on nothing from The NetState Lab Network and uses none of its parts. Core has its own segments, its own firewall and its own small demo network for the agents to watch. The lab and its ranges are left alone.
- **Core is private.** Its own folder, its own private repo, its own Compose project (`netstate-core`).
- **Every agent and every AI model runs inside Core's container set (Jason, 2026-10-25).** Nothing depends on software installed on the host.
- **The web interface is the only door in (Jason, 2026-10-25):** outside systems connect through it to configure Core and work on orchestration. Local first; how outside access is secured `[TBD]`.
- **Management console: our own web shell, `core-console`, with Hermes inside it** (Jason, 2026-10-25). It's Core's home from day one and grows panel by panel as the build goes (section 2.8).
- **Scripts first.** Every agent function is a script.
- **Agents propose; a person acts.** Autonomy beyond that is open (see Open).

## 1. Network (decided, Jason 2026-10-26: built from scratch)

### 1.1 Segments
Core's address block is **10.50.0.0/16** (Jason, 2026-10-26). It stays clear of 10.10.0.0/16 (the lab) and 10.20.0.0/16 (the Azure tier), which the deploy script treats as reserved.

| Segment | Range | Role | Internet | Who is on it |
|---|---|---|---|---|
| `core-mgmt` | 10.50.0.0/24 | management | No | Hermes, models, MCP servers, console, all agents except Red |
| `net-lan` | 10.50.10.0/24 | managed | No | Users: `net-client` (.11); **agt-red-emulator (.13)** |
| `net-dmz` | 10.50.20.0/24 | managed | No | Services: `net-server` (.10, web 80 and SSH 22) |
| `core-egress` | Docker's own | egress | **Yes** | agt-white-egress only |
| `core-front` | 10.50.250.0/24 | front | No (no masquerade) | core-console only: carries its port to 127.0.0.1 |

`core-*` segments are Core; `net-*` segments are the network Core manages. `core-front` exists because a routed segment can't publish a port (tested 2026-10-26): it's a Docker NAT bridge with masquerade turned off, so the console's port reaches 127.0.0.1 but nothing on it can get out. Docker's gateway on each internal segment sits at .254, so the firewall can be .1.

### 1.2 Core's firewall: `core-fw`
- **One firewall and router, on every internal segment, at .1,** with interfaces named `mgmt`, `lan` and `dmz`. It's the only container on more than one internal segment, so every packet between segments crosses it.
- **Default deny, everything logged.** Only the manifest's `firewall.allow` rules pass; each new allowed connection is logged `CORE-ALLOW`, and everything else, in every direction, is logged `CORE-DROP` and dropped. `core-fw` itself answers pings and nothing else.
- **Rules are generated** by `Deploy-Core.ps1` from the manifest into `compose\fw-rules.v4` and **loaded at every start of `core-fw`,** so a restart or rebuild puts them back by itself. The log is `CORE_DATA_ROOT\logs\core-fw\fw.log`.
- Built by Core (`images\core-fw`): Debian slim with iptables and ulogd2.

Starting rules:

| From | To | Allowed | Why |
|---|---|---|---|
| `net-lan` | `net-server` | tcp 22, 80 | Users reach services |
| `agt-yellow-health` | `net-server` | tcp 22, 80; ping | Health checks |
| `agt-yellow-health` | `net-client` | ping | Health checks |

### 1.3 The demo network (`net-*`)
A small network for the agents to watch and defend, built by Core (`images\net-server`, `images\net-client`):
- **`net-server`** (DMZ .10): web on 80 and SSH on 22 (keys only), logging to `CORE_DATA_ROOT\logs\net-server\` (`web.log`, `auth.log`).
- **`net-client`** (LAN .11): an ordinary user machine with ping, curl and nmap. Also the image `Test-CoreNetwork.ps1` uses for its test hosts.
- Managed hosts behave like ordinary machines (writable file system, normal rights) and add more later as scenarios need them.

### 1.4 How agents see the network
- **Logs, read-only, never by sitting on the network.** `core-fw` and the demo hosts write to `CORE_DATA_ROOT\logs\`; `core-mcp-logs` mounts it read-only and serves slices to Blue. Blue agents never join the managed segments, so nothing there can reach them.
- **Service checks go through `core-fw`, like a real monitoring host** on a management VLAN: only the Health Checker's allowed probes.
- **Red attacks from inside the LAN** as its own host (10.50.10.13), so its traffic crosses `core-fw` and is logged like a user's. It has no rule into Core.

### 1.5 Rules that hold the design together (checked by `Deploy-Core.ps1`)
- No segment has internet except `core-egress`, and only agt-white-egress joins it.
- **Nothing has a default route.** Managed hosts, and Core containers named as a rule's source, get routes via `core-fw` at start-up (passed as `CORE_ROUTES`), so they need `NET_ADMIN`; only `core-fw` and those containers get it. `core-fw` still limits them.
- Core containers sit only on `core-mgmt`; managed hosts and Red only on managed segments.
- **Only `core-dockerproxy` touches the Docker socket** (read-only mount). It's Core's own build: it answers `GET /containers` with Core's containers (`core-*`, `agt-*`, `net-*`: name, state, health, image) and refuses every other path and method, and it never forwards a request to Docker. Any `core-mgmt` container can read that list; nothing can change anything through it.
- **Only `core-console` publishes a port,** only on 127.0.0.1, and only it joins `core-front`.
- **Finding (Jason's machine, 2026-10-26): on Docker Desktop, a network without masquerade still lets traffic out.** The console reached the internet through its front leg. Fix: the console removes its default route at start-up and then runs as user 10001 with no capabilities (`Deploy-Core.ps1` grants it exactly `NET_ADMIN`, `SETUID`, `SETGID` for that). Jason's next run showed the routed segments leak too: a `core-mgmt` container with Docker's default route (via .254) reached the internet, and so did `core-dockerproxy`. **Fix: the internal segments are created with `com.docker.network.bridge.inhibit_ipv4=true`,** so the host bridge has no address, .254 doesn't exist, and a default route leads nowhere. No container needs extra rights for it, so it also covers third-party images (Hermes, Ollama). Routing through `core-fw` is unaffected. **All 45 checks pass on Jason's machine (2026-10-26)**, including no internet from the console, the proxy, and a plain `core-mgmt` container. `Up` refuses segments created the old way. Making the segments `--internal` was tried and rejected: Docker then drops the traffic `core-fw` forwards. Still open: Docker's built-in DNS answers outside names, a possible leak channel `[verify]`.

### 1.6 Built and tested (2026-10-26)
`Deploy-Core.ps1` 0.3 builds the images, the segments and the firewall; `Test-CoreNetwork.ps1` 0.2 proves them: **28 checks passed** in Claude's sandbox on Docker 29 (stand-in base image), and **all checks passed on Jason's machine** (2026-10-26, real `debian:trixie-slim` images, Docker Desktop on Windows).
- **Proven:** segments and `core-fw` legs; rules loaded with a final log-and-drop; no default routes; every allow rule works (ports reached, an unlisted port filtered, ping); Core unreachable from the managed network; no internet from it; the server can't start connections to users; `fw.log` shows `CORE-ALLOW` and `CORE-DROP`.
- **The test catches failures:** with the firewall opened on purpose, 5 checks failed.
- **Restarts recover by themselves:** restarting `core-fw` and the demo hosts without running `Up` still passed all 28.
- **`Down` is clean** and the logs stay in `CORE_DATA_ROOT`.
- **Finding:** Docker's routed networks drop TCP and UDP arriving from other Docker networks (ping is let through), so nothing can go around `core-fw` through Docker's gateway.

### 1.7 Diagram
```
                     core-mgmt 10.50.0.0/24  (no internet)
   core-console .5  core-hermes .10  core-models .20  core-mcp-* .30s
   agt-white-* .50s   agt-blue-* .60s   agt-yellow-* .70s
                              |
                         core-fw .1  (default deny, logs everything)
                         /         \
   net-lan 10.50.10.0/24             net-dmz 10.50.20.0/24
   net-client .11, agt-red-emulator .13     net-server .10 (web, SSH)

   agt-white-egress: on core-mgmt + core-egress (the only internet path; mode off)
   core-console: on core-mgmt + core-front -> http://127.0.0.1:8080 (the only door in); core-dockerproxy .15
   Logs: core-fw and net-* write to CORE_DATA_ROOT\logs; core-mcp-logs reads them
```

## 2. Containers (draft, Claude's proposal `[Decide]` unless marked)

### 2.1 Naming convention (decided, Jason 2026-10-25: agents must be easy to spot)
| Kind | Pattern | Examples |
|---|---|---|
| Core infrastructure | `core-<role>` | `core-fw`, `core-hermes`, `core-models`, `core-kb` |
| Shared MCP servers | `core-mcp-<domain>` | `core-mcp-logs`, `core-mcp-runbooks` |
| **Agents** | `agt-<team>-<role>` | `agt-blue-monitor`, `agt-white-audit` |
| Managed demo hosts | `net-<role>` | `net-server`, `net-client` |
| Segments | `core-<segment>` or `net-<segment>` | `core-mgmt`, `core-egress`, `net-lan`, `net-dmz` |

Container name = Compose service name = hostname. `docker ps --filter name=agt-` lists every agent; `name=agt-blue-` lists a team.

### 2.2 How the pieces talk
- **Every agent is its own container and its own MCP server.** Hermes is the MCP client that calls them. Hermes never holds an agent's tools itself, so each agent keeps only its own network access, mounts and rights (least privilege per agent).
- **Model agents** (Monitor, Triage, Remediation Proposer, Decision Briefer) are a small program wrapped around a model call, as agent-lab designed: the program decides which tools exist; the model only asks. They call `core-models`; none carries its own model.
- **Shared MCP servers** hold read-only data several agents need (logs, runbooks), so no agent mounts more than it must.
- **Hermes's own shell and file tools are switched off.** Its job is to route and brief, not to run commands `[verify how Hermes toolsets are disabled]`.

### 2.3 Wave 1 containers
| Container | Image (pin exact version or digest) | Network | Mounts | Memory limit | Notes |
|---|---|---|---|---|---|
| core-fw | Core build | core-mgmt, net-lan, net-dmz (.1 on each) | `data/logs/core-fw`, `compose/fw-rules.v4` (read-only) | 128 MB | **Built and tested.** `NET_ADMIN`, `NET_RAW` |
| net-server | Core build | net-dmz .10 | `data/logs/net-server` | 256 MB | **Built and tested.** Managed demo host |
| net-client | Core build | net-lan .11 | none | 128 MB | **Built and tested.** Managed demo host |
| core-models | `ollama/ollama:0.40.11` | core-mgmt .20 | `data/models` | 6 GB | **Enabled 2026-10-27.** The model runtime (Ollama) on the GPU; serves the brain the orchestrator engine uses. Models fetched out-of-band (`-Action PullModel`) since core-mgmt has no internet |
| core-console | Core build | core-mgmt .5, core-front .5 (published on 127.0.0.1:8080 only) | `data/console`; `data/logs`, the manifest, `deploy-history.jsonl` (read-only) | 256 MB | **Built 0.1 (2026-10-26).** The management web shell; the only thing you open in a browser |
| core-dockerproxy | Core build | core-mgmt .15 | Docker socket (read-only) | 64 MB | **Built 0.1 (2026-10-26).** Read-only, filtered container status |
| core-orchestrator | Core build | core-mgmt .12 | none | 256 MB | **Built 0.1 (2026-10-27).** Core's own orchestrator engine: answers the Orchestrator contract, calls core-models for reasoning, routes and briefs, never acts. `orchestrator_container` points here; model is `rules.orchestrator_model` |
| core-orchestrator-stub | Core build | core-mgmt .11 | none | 128 MB | Built 0.1 (2026-10-27); now a disabled fallback (answers the contract with no model) |
| core-hermes | `nousresearch/hermes-agent` (versioned tag) | core-mgmt .10 | `data/hermes` -> `/opt/data` | 2 GB | The first real orchestrator engine; pointed at via `orchestrator_container`. Browser tools off. Not published; reached only through core-console |
| core-mcp-logs | Core build | core-mgmt .30 | `data/logs` (read-only) | 128 MB | **Built 0.1 (2026-10-26).** Serves Read-LogSlice, Get-NewEvents |
| core-mcp-runbooks | Core build, Python slim | core-mgmt | `config/runbooks` (read-only) | 128 MB | Runbook lookups; agents quote, never invent |
| agt-white-audit | Core build | core-mgmt .50 | `data/audit`, `data/findings` (ro), `data/incidents` (ro), `data/agents/...` | 128 MB | **Built 0.1 (2026-10-26).** Only writer of the audit log; mirrors findings and incidents |
| agt-white-policy | Core build | core-mgmt .51 | `config/policy` (ro), `data/proposals` (ro) | 128 MB | **Built 0.1 (2026-10-26).** Gates a proposal before approval (Test-PolicyCompliance) |
| agt-white-egress | Core build | core-mgmt + core-egress | none | 128 MB | Mode off at start; the only container with internet |
| agt-white-briefer | Core build | core-mgmt .53 | `data/incidents` (ro), `data/proposals` (ro), `data/briefs`, `data/agents/...` | 256 MB | **Built 0.1 (2026-10-27).** One decision brief per proposal for the console. Template now; mid model later |
| agt-white-backup | Core build | core-mgmt | Backups folder (read-only) | 128 MB | Reads the manifest and history; reports only |
| agt-blue-monitor | Core build | core-mgmt .60 | `data/agents/...`, `data/findings` | 128 MB | **Built 0.1 (2026-10-26).** Rules now, a model later; can only raise findings |
| agt-blue-triage | Core build | core-mgmt .61 | `data/agents/...`, `data/findings` (ro), `data/incidents` | 128 MB | **Built 0.1 (2026-10-26).** Rules now, a model later; raises incidents |
| agt-yellow-health | Core build | core-mgmt (routed via core-fw) | `data/findings`, `data/agents/...` | 128 MB | **Built 0.1 (2026-10-27).** Only agent allowed to probe the managed network; checks services up/down, raises findings. `NET_ADMIN` for its route |
| agt-yellow-remediation | Core build | core-mgmt .71 | `config/runbooks` (ro), `data/incidents` (ro), `data/proposals`, `data/agents/...` | 128 MB | **Built 0.1 (2026-10-26).** Fills a runbook into a proposal with its undo; never runs it |
| agt-red-emulator | Core build | net-lan .13 | `data/findings`, `data/baseline`, `data/audit` (ro), `data/agents/...` | 128 MB | **Built 0.1 (2026-10-26).** Baseline watcher: probes managed hosts, raises drift. Recon only; `NET_RAW` (nmap), `NET_ADMIN` (route). Always on |

`core-kb` (knowledge base) is defined with the knowledge base design, not in wave 1.

### 2.4 Images and code
- **Python** for everything Core builds (decided, Jason 2026-10-25), on Debian slim (`debian:trixie-slim`, the manifest's `images.base`, to pin by digest `[verify]`). Windows host scripts stay PowerShell.
- **Core builds its own images** from `images\<name>\Dockerfile` (`Deploy-Core.ps1 -Action Build`, or `Up` for any missing), tagged `netstate-core/<name>:<version>` locally.
- **Every image pinned** to an exact version or digest; nothing on `latest`.
- **Core images go to GitHub's container registry as private packages** linked to the private `AgentOrchestrationManager` repo (decided, Jason 2026-10-25): `ghcr.io/jasonmcginn/agentorchestrationmanager/<container-name>:<version>`. Built and scanned by GitHub Actions in the private repo, the same release pattern as the site `[Decide: Actions or local push for the first builds]`.

### 2.5 Hardening (all Core containers)
- Non-root user, read-only root file system, all capabilities dropped, `no-new-privileges`.
- Exceptions, each documented: `core-fw` gets `NET_ADMIN` and `NET_RAW` (it is the firewall); rule sources and managed hosts get `NET_ADMIN` for their routes; `agt-red-emulator` gets `NET_RAW` (scans); `core-models` gets the GPU.
- **Managed demo hosts (`net-*`) are not hardened this way on purpose:** they act like ordinary machines for the agents to watch.
- No Docker socket anywhere (section 1.4).
- Secrets (the Hermes dashboard login, later any API key in the Gatekeeper) come from a git-ignored `.env` filled from a password manager, never from the repo.

### 2.6 Profiles and start-up
| Profile | Starts | When |
|---|---|---|
| `core` | Everything enabled in 2.3, including `core-fw`, the demo network and Red the baseline watcher | Normal Core running |
| `red` | (reserved) an offensive Red, later | Only when you run an exercise; stops after. Nothing uses it yet |

Health checks on every container: model runtime answers, Hermes health endpoint (8642), each MCP server's health route. Infrastructure and agents restart `unless-stopped`; Red never restarts on its own.

### 2.7 Memory and GPU budget
| Item | Estimate |
|---|---|
| core-fw and demo hosts | about 0.5 GB |
| core-models | up to 10 GB (mid model on CPU/RAM; small model mostly in the GPU's 6 GB) |
| core-hermes | 2 GB |
| Agents and MCP servers | about 3 GB total |
| **Core total (limits)** | **about 15.5 GB** |

- Your machine has 31.9 GB. **Docker Desktop on WSL2 gives Linux only part of it by default,** so `.wslconfig` needs a memory setting (for example 20 GB) `[verify default and value]`.
- **GPU:** Ollama supports the GTX 1060 (compute capability 6.1), but cards from 5.0 to 6.2 need NVIDIA driver 570 or newer; your report shows 582.78, so that's met. Whether Docker Desktop passes the GPU through on your machine is a one-command test before anything else `[verify]`.
- All numbers are limits and estimates until the benchmark measures them.

### 2.8 The management console: `core-console` (decided, Jason 2026-10-25)
Our own web shell, the home Core is built into. Hermes lives inside it from the start; every later piece adds a panel.

**Version 0.1, built and tested (2026-10-26):** login; summary tiles (containers healthy, segments, firewall allowed and dropped, last deploy); every container in the manifest with its live state (running, healthy, missing, stopped, or not deployed) and addresses; the firewall's allow rules and recent traffic, with addresses named; deploy history; labelled panels for what comes next, each showing whether its source is deployed. Panels refresh every 5 seconds. No external scripts or fonts (Core is offline); light and dark follow the system. Login: user name and a 12-plus character password, stored only as a salted PBKDF2 hash in `secrets\core-console.env` (`Deploy-Core.ps1 -Action Login`); signed session cookies; five failures in five minutes lock sign-in for five minutes (the lock resets if the console restarts). Strict security headers.

**First version (the frame), as planned:**
- **Talk-to-Core chat panel (built 2026-10-27):** sends your message to whatever engine `orchestrator_container` names, over the Orchestrator contract (2.11), and shows the reply and a transcript. It speaks only the contract, so it never knows or cares which engine answers; Hermes is just the first one pointed at. A stub answers it until a model engine is connected.
- **Status strip:** which containers are up, and backup health from agt-white-backup.
- **Audit view:** read-only list of recent entries from agt-white-audit.
- **Empty panels, labelled,** for what comes next: approvals queue, team reports, egress log, briefs.

**How it's built (decided, Jason 2026-10-26):**
- Python web app (FastAPI), server-rendered pages with light JavaScript; no heavy front-end framework, matching the site's approach.
- **The only published port in Core,** bound to `127.0.0.1` on your PC. Hermes, the agents and the models are never reachable from a browser directly.
- **Login required,** credentials from the git-ignored `.env` (filled from a password manager).
- **Reads, and passes your decisions; never acts on systems itself.** Approve and reject buttons record your decision through White (Policy Checker, Audit Logger); the action itself stays a reviewed script a person runs.
- Hermes's own dashboard (port 9119) stays off, so there is one front door `[verify the API covers what the chat panel needs]`.
- **Local only for now (Jason, 2026-10-26).** Remote access is set up later.

### 2.9 Persistent data (decided, Jason 2026-10-25)
**Rules (Jason):**
1. **A rebuild, restart or reload loses nothing.** Every container comes back up with everything it had before, and applies it.
2. **Integrity lives in the logs and files.** What's on disk is the truth, and it must be provably intact.
3. **Storage stays on the local Windows file system for now** (E:), even though it's slower for containers. Moving it is cleanup for later, and must be a one-value change.

#### Storage location: one setting
All paths come from the git-ignored `.env` in the build folder. Compose files only ever use these variables, never a written-out path:

| Variable | Now | Holds |
|---|---|---|
| `CORE_DATA_ROOT` | `<your data folder>` (Jason's Init answer, 2026-10-26) | All Core state (table below) |
| `CORE_CONFIG_ROOT` | `<build folder>\config` | Policy rules, runbooks, settings (in git) |
| `BACKUPS_ROOT` | `TechnicalDevelopment\Backups` | Manifest and history, read-only for agt-white-backup |

Moving storage later (for example into a WSL Linux file system for speed) means changing `CORE_DATA_ROOT`, moving the folder, and updating the backup job's source. Nothing else changes.

#### What's stored where
| What | Path under `CORE_DATA_ROOT` | Backed up |
|---|---|---|
| Hermes state (`/opt/data`: memory, sessions, skills, its config) | `hermes\` | Yes |
| Audit log | `audit\` | Yes |
| Console state (approvals queue, settings) | `console\` | Yes |
| Agent state (open findings, pending proposals, last positions in logs) | `agents\<container-name>\` | Yes |
| Network logs (`core-fw` firewall log, demo hosts' web and SSH logs) | `logs\` | Yes |
| Deploy history | `deploy-history.jsonl` | Yes |
| Model files | `models\` | No: large and re-downloadable |

#### Start-up contract (every Core container)
1. **No state that matters lives only in memory.** Anything a container would need after a restart is written to its folder as it happens, not on shutdown.
2. **On start, a container loads its state, checks it, then applies it,** before it reports healthy. Example: the Monitor reads where it stopped in each log and carries on from there, so nothing is skipped or reviewed twice; the Remediation Proposer reloads its pending proposals; the console reloads its approvals queue.
3. **A container only reports healthy once its state is loaded and verified.** Hermes and the console wait for healthy agents.
4. **Restart policy `unless-stopped`** (except Red), so a crash or a PC reboot brings Core back by itself.

#### Integrity
- **Logs are append-only and hash-chained:** each entry carries the hash of the entry before it, so a changed, deleted or truncated entry breaks the chain and shows exactly where. Applies to the audit log first, then every agent's own log.
- **State files are written safely:** write to a temporary file, flush it to disk, then swap it in. A crash mid-write leaves the old version, never half a file.
- **Every state file carries its own checksum,** checked on load.
- **If a check fails, the container doesn't start on bad data.** It stays unhealthy, says which file and where it broke, and White raises it loudly in the console. Recovery is restoring that file from the last good backup, by a person.
- **Backups already verify every file by SHA256** (`Invoke-Backup.ps1`), and the audit chain can be re-verified from any backup.
- **Speed trade-off (accepted for now):** files on a Windows drive are slower for Linux containers than Docker's own disk; it mainly affects model loading. Cleanup option for later: a WSL Linux file system on E:, through `CORE_DATA_ROOT`.
- **Never run `docker compose down -v`** out of habit; it would delete any Docker volume added later.
- **Backups pause Core, they don't stop it (decided, Jason 2026-10-25):** the `core-data` backup job freezes the `core-` and `agt-` containers for the seconds the copy and hash check take, then releases them (always, even if the copy fails). No restart, nothing lost. Each job's `consistency` setting in the backup manifest picks `live`, `pause`, `stop` or `snapshot`; snapshot (Windows shadow copy, no pause at all) is a built-in option for later and falls back to pause until it's built.

### 2.10 Manifest and deployment (decided, Jason 2026-10-25)
- **`core-manifest.yaml`** in the build folder is the only file edited. It holds the naming rules, paths, networks, and every container (image, team, memory, address, mounts, profile, `enabled`).
- **`scripts\Deploy-Core.ps1`** (man page beside it) plans, builds, deploys, removes and reports, and **generates** `.env`, `compose\core.compose.yaml` and `compose\fw-rules.v4`. Never edit the generated files. **`scripts\Test-CoreNetwork.ps1`** proves the network after every `Up`.
- **First run asks four questions** when no manifest exists (data folder, config folder, backups folder, address block), then builds the manifest from `core-manifest.defaults.yaml`.
- **The spec's rules run as checks before anything deploys:** naming, team in the name, Red only in its profile and only on managed segments, Core only on `core-mgmt`, only `core-fw` across segments and at .1 on each, firewall rules that name real segments or containers, `NET_ADMIN` only where routes need it, unique in-subnet addresses, no overlapping subnets, only the egress container on an internet network, only the model runtime on the GPU, no Docker socket, ports on 127.0.0.1 only, pinned images, memory within Docker's limit plus a reserve.
- **Address plan on `core-mgmt` (host numbers):** .1 fw, .5 console, .15 docker proxy, .10 to .29 infrastructure, .30 to .39 MCP, .50 to .59 White, .60 to .69 Blue, .70 to .79 Yellow, .80 to .89 Purple, .254 Docker's gateway. On `net-lan` and `net-dmz`: .1 core-fw, .10 to .49 managed hosts, Red .13 on `net-lan`.
- **Containers start `enabled: false`** until their image is pinned. Enabled now: `core-fw`, `net-server`, `net-client`. Each decision switches more on.
- Up and Down are written to `deploy-history.jsonl` under `CORE_DATA_ROOT`.

### 2.11 The orchestrator seam (built 2026-10-27; swappable by design, Jason 2026-10-27)
Jason's requirement: Hermes is a good starter, but Core must not be stuck with it. So the orchestrator sits behind a thin, documented boundary, and everything else is built not to care which engine is behind it.

**Why the lock-in is low:**
- **The detect-to-decide loop does not depend on the orchestrator at all.** Red, Blue, Yellow, White and the Health Checker run themselves and talk through files and their own function servers. Remove the orchestrator and Core still detects, rates, proposes, gates, logs, and lets a person decide. The orchestrator is additive (manage-by-talking, and later driving the agents), not load-bearing.
- **The agents are already engine-agnostic:** each is its own function server with a fixed contract (`GET /functions`, `POST /call`, MCP later). Any engine that speaks that can drive them unchanged.
- **So there is one seam to protect: console to orchestrator.** It is kept behind one contract.

**The Orchestrator contract** (what the console speaks; any engine implements it, natively or behind a thin shim):
- `GET /health` -> `{ok, engine, model, ready}` (is it up, does it have a model to think with).
- `POST /chat {message, session}` -> `{ok, engine, reply, ready}` (one turn).
That is the whole surface the console depends on. Richer routes (streaming, tool listing, tool calls into the agents' function servers) are added later and are additive; the console degrades without them.

**How a swap works:** the manifest names the engine in `rules.orchestrator_container`. Deploy-Core injects `CORE_ORCHESTRATOR=http://<that container>:8000` into the console at generate time. To swap engines: point `orchestrator_container` at the new container (which answers the two routes) and pin its image. The console, the agents, the firewall, the loop and the stores do not change. What is inherently engine-specific, its memory, reasoning and skills, lives in that engine's own data dir (`CORE_DATA_ROOT/hermes` for Hermes); nothing else reads its format.

**Built now:** `core-orchestrator-stub` (core-mgmt .11), a placeholder that answers the contract with no model, and a **Talk to Core** chat panel in the console that speaks only the contract to whatever `orchestrator_container` points at. Proven end to end (2026-10-27): the console's adapter round-trips `/health` and `/chat` against the stub and records the transcript; the v11->v12 manifest upgrade adds the rule and the stub with nothing else moved. Hermes becomes the first real engine by pointing `orchestrator_container` at `core-hermes` (which needs `core-models` up and its API reachable, 2.7 and Open); if its native API differs from the contract, a small shim exposes the two routes. Hermes was never wired directly into the console, so it is replaceable from day one.

**The model backend is up (2026-10-27).** `core-models` (Ollama `0.40.11`) is enabled on the GPU; GPU passthrough was confirmed on Jason's machine (a GTX 1060 6GB runs `qwen2.5:3b` at 100% GPU). Because `core-mgmt` has no internet, models are fetched out-of-band by **`Deploy-Core.ps1 -Action PullModel -Model <name>`**, which pulls into the shared `models` volume via a throwaway container with network; `core-models` then serves the model with no run-time egress. That no-egress stance is Core's own offline check: if the engine (or any model engine) ever tried to call out from `core-mgmt`, `core-fw` would log it as `CORE-DROP`. **The engine is built (2026-10-27).** `core-orchestrator` (core-mgmt .12) is Core's own engine: it answers the Orchestrator contract, calls `core-models` over Ollama's OpenAI-compatible endpoint (`/v1/chat/completions`) with a Core-aware system prompt (prompt.py), reports `ready` once the model answers, and routes/briefs without ever acting on a host. `orchestrator_container` now points at it (the stub stays as a disabled fallback), so the "Talk to Core" panel is backed by a real model with no console change. The brain is `rules.orchestrator_model` (now `qwen2.5:3b`), injected as an env, so swapping the model (e.g. `hermes3:3b`) is a manifest edit, not a rebuild; the backend endpoint is the open OpenAI-compatible standard, so the model runtime is swappable too. Verified through the engine's own modules against a mock runtime: ready/not-ready/runtime-down all handled, `/health` and `/chat` correct; manifest v13->v14 (add the engine, disable the stub, flip the pointer, add the model rule) verified against the live manifest. **v2 is built (2026-10-27): the engine now has read-only eyes on live Core state.** `tools.py` exposes a small set of read-only tools (`core_status`, `list_incidents`, `list_findings`, `list_proposals`, `baseline_status`) that read the same stores the console reads (findings, incidents, proposals, baseline), mounted into the engine read-only. A tool-calling loop (server.py) offers the model these tools, runs any it calls, feeds the results back, and loops (up to a few steps) until the model answers from real data; it degrades gracefully to a plain answer if the model offers no tool call or the runtime rejects tools. Every tool is read-only, so the never-acts line holds by construction, the engine is only ever given tools that read. The prompt now tells the model to call a tool (starting with `core_status`) rather than guess, and to base every factual claim on a tool result. Proven end to end through the engine's own modules against a mock runtime: asked "what do you think of this network?", the model called `core_status`, the engine ran it against sample stores, and the model answered grounded in the real counts and the drifting host; manifest v14->v15 (read-only store mounts for the engine) verified. The one model-dependent piece, how reliably a 3B model actually chooses to call the tools, is tuned by the brain: `qwen2.5:3b` to start, `hermes3:3b` (function-call tuned) a one-line `orchestrator_model` swap away. Still to come: tools that call the agents' function servers (firewall drops via core-mcp-logs, the audit trail), and letting the model draft (never run) a proposal for a person to approve. Decision (Jason, 2026-10-27): build our own engine rather than run Hermes Agent, whose shell/code-exec/browser/chat-connector surface runs against Core's "orchestrator routes and briefs, never acts / offline / self-contained" rules; a Nous Hermes 3 model can still be the brain in Ollama when we want its function-calling strength.

## 3. Agents: wave 1 (agreed 2026-10-25)
| Container | Team | Agent | Mostly |
|---|---|---|---|
| agt-white-audit | White | Audit Logger | Script | **Built 0.1 (2026-10-26)** |
| agt-white-policy | White | Policy Checker | Rule | **Built 0.1 (2026-10-26)** |
| agt-white-egress | White | Egress Gatekeeper (mode off) | Script |
| agt-white-briefer | White | Decision Briefer | Rule + mid model | **Built 0.1 (2026-10-27)** |
| agt-white-backup | White | Backup Sentinel | Script |
| agt-blue-monitor | Blue | Monitor (read-only, untrusted text) | Small model |
| agt-blue-triage | Blue | Triage (correlation, severity, routing) | Rule + small model | **Built 0.1 (2026-10-26)** |
| agt-yellow-health | Yellow | Health Checker | Script | **Built 0.1 (2026-10-27)** |
| agt-yellow-remediation | Yellow | Remediation Proposer | Rule + small model | **Built 0.1 (2026-10-26)** |
| agt-red-emulator | Red | Baseline Watcher (light probing, drift from an accepted snapshot) | Script | **Built 0.1 (2026-10-26)** |

Manager layer: `core-hermes` (orchestrator). Waves 2 and 3: see Agent Roster. Manifests per agent: to write.

## 4. Functions (draft 2026-10-26, from one scenario)

A **function** is one tool an agent can call: one job, named like a script (`Verb-Noun`), with fixed inputs and outputs. Most are plain scripts; a few are rules; a model only chooses *which* function to call and reads what it returns, never reaching past these. Functions are how the teams stay least-privilege: an agent can do only what its functions let it, and every function records what it did.

### 4.1 How functions are reached
- Functions live in **function servers**, grouped by what they touch: `core-mcp-logs` (read logs), `core-mcp-net` (read-only service checks), `core-mcp-runbooks` (look up fix procedures), and each agent's own saved state. The audit functions (`Write-AuditEntry`, `Get-AuditTrail`) are served by the Audit Logger agent itself (`agt-white-audit`), which is the single writer of the audit log, rather than a separate server. An agent mounts and reaches only the servers its job needs.
- **Hermes** is the MCP client that routes a model agent's request to the right server. It holds no functions itself.
- **Every function is read-only or append-only, except the few marked "acts".** A function that changes a managed host (restart a service, block an address) is never called by an agent: it's a reviewed script a person runs after approval (4.5). Agents only ever *propose* those.
- Each call returns a small JSON record (who, when, inputs, result) that the caller can forward to the audit log.
- **Protocol (decided, Jason 2026-10-26: function server now, MCP later):** a function server answers `GET /functions` (the catalogue) and `POST /call` ({function, args}), checks every argument against the catalogue, and refuses anything else. No free-form text becomes a command. These are the same functions Hermes will present to model agents as MCP once Hermes lands; the contracts don't change, only the wrapper.

### 4.2 The scenario the first functions serve
Core's test (Agent Roster): on the demo network, `agt-red-emulator` runs active probes against `net-server` from `net-lan` (.13): a ping sweep, an nmap port scan, a service-exposure check. Blue notices the traffic in the logs and rates it; Yellow proposes a fix with a way to undo it; White checks the proposal against policy, logs it, and briefs Jason; Jason decides in the console. **Red is Core's active prober, not an attacker:** it takes real action against other hosts (scans, pings, port checks) to generate traffic the defensive side can see, from a scoped set of named probes against the demo network only.

### 4.3 Wave 1 functions
Grouped by the team that calls them. **Kind:** script, rule, or model-assisted (a script whose result a model then summarizes). **Acts:** no = read-only or append-only; *proposes* = produces a plan for a person to run.

#### Blue (detect and judge)
| Function | Calls | In → Out | Kind | Never |
|---|---|---|---|---|
| `Read-LogSlice` | Monitor | source (fw / auth / web), time window → lines, with a cursor | script | reads outside `CORE_DATA_ROOT/logs`; writes anything |
| `Get-NewEvents` | Monitor | last cursor → events since it, new cursor | script | skips or re-reads (cursor is saved in state) |
| `Find-AuthFailures` | Triage | host, window → grouped failed logins (source, count, span) | script | touches the host; only reads its `auth.log` |
| `Get-FirewallDrops` | Triage | window, optional source → CORE-DROP lines, grouped | script | reads any log but `fw.log` |
| `Rate-Finding` | Triage | correlated events + rules → severity, category, suggested team | rule + model | invents a severity a rule can't justify; acts on anything |
| `Rate-Exposure` | Triage | a Red leaking-port finding + rules → danger, risk, severity, an `exposure` incident | rule | rates a finding that isn't an exposure; acts on anything |

#### Yellow (health and propose)
| Function | Calls | In → Out | Kind | Never |
|---|---|---|---|---|
| `Test-ServiceHealth` | Health Checker | host, service (ssh/web) → up/down, latency | script (probe via core-fw) | connects anywhere but the allowed probe rules |
| `Get-Runbook` | Remediation Proposer | finding category → matching runbook text | script | invents a procedure; returns anything not in `config/runbooks` |
| `New-RemediationProposal` | Remediation Proposer | finding + runbook → a filled plan: the exact commands, the host, **and the undo**, unrun | model-assisted, *proposes* | runs a command; proposes a step with no undo |

#### White (govern)
| Function | Calls | In → Out | Kind | Never |
|---|---|---|---|---|
| `Test-PolicyCompliance` | Policy Checker | a proposal → pass/fail + which rule | rule | lets a proposal with no undo, or outside policy scope, pass |
| `Write-AuditEntry` | any agent, console | actor, action, inputs, result → appended, hash-chained entry | script (append-only) | edits or deletes an earlier entry; the chain would break |
| `Get-AuditTrail` | Briefer, console | filter → entries, with chain verified | script | writes |
| `New-DecisionBrief` | Decision Briefer | a finding + its proposal + policy result → a short brief for Jason | model-assisted | changes the proposal; adds a fact not in its inputs |
| `Get-BackupHealth` | Backup Sentinel | (none) → last backup, 3-2-1 status, last restore test (from the backup manifest + history) | script | writes; runs a backup |

#### Red (active probes, scoped)
Red *acts* against other hosts: it scans, pings and checks exposure, from a fixed set of named probes against the demo network only. "Acts" here means generating traffic (reconnaissance), never changing a target.
| Function | Calls | In → Out | Kind | Never |
|---|---|---|---|---|
| `Invoke-PingSweep` | Attack Emulator | target segment (demo only) → which hosts answer | script, *acts* | sweeps anything but a demo segment; runs outside the `red` profile |
| `Invoke-PortScan` | Attack Emulator | target host (demo only), port set → open/closed/filtered per port (nmap) | script, *acts* | scans a host outside the demo network; changes a target |
| `Test-ServiceExposure` | Attack Emulator | target host + service → what's reachable and how it answers (banner, auth prompt) | script, *acts* | tries to log in, write, or exploit; only observes what's exposed |
| `Get-ProbeReport` | Attack Emulator | run id → every probe it ran, when, and the result, for Blue to match against | script | hides or alters what it did |

### 4.4 Rules every function follows
- **One job, fixed shape.** Inputs and outputs are declared; a model never passes free-form text that becomes a command.
- **Least privilege by mounts and rules,** not by asking nicely: a function can't read a log its server doesn't mount, or reach a host the firewall doesn't allow.
- **Read-only or append-only by default.** Changing a managed host is not a function an agent holds (4.5).
- **Every call is auditable:** it returns a record, and anything that matters is sent to `Write-AuditEntry`.
- **Built as scripts in the project** (`scripts/` and the MCP servers under `mcp/`), approved, then a generic copy is cataloged into `_scripts` (section 5).

### 4.5 Who runs an approved fix (decided, Jason 2026-10-26: run by hand)
A proposal Jason approves is still just a plan. **A person runs it by hand** from the proposal. Nothing in Core changes a managed host: no agent, no container, holds a function that does. The console records the decision and shows the exact commands and the undo; Jason (or an operator) runs them, then marks it done, which goes to the audit log with the actor and result. An automated runner container is deferred to the autonomy discussion, not built in wave 1.

### 4.6 Built: the first loop (2026-10-26)
The smallest real slice, end to end and tested (50 checks pass in Claude's sandbox and on Jason's machine, 2026-10-26):
- **`core-mcp-logs`** serves `Read-LogSlice` and `Get-NewEvents`, read-only on the logs; refuses unknown functions and any write.
- **`agt-blue-monitor`** polls `Get-NewEvents` for `fw.log`, applies rule-based detection (port scan, host sweep, repeated drops), and raises findings. It keeps its cursor on disk, so a restart resumes without re-raising.
- **Findings store:** `CORE_DATA_ROOT/findings/<agent>.jsonl`, append-only and hash-chained (each finding carries the previous one's hash). The console reads it read-only and verifies the chain, flagging any change.
- **Console:** a live Findings panel and a Findings summary tile. A port scan from a host shows up as a finding within seconds.
- Proven: a scan generates drops in `fw.log`; the Monitor raises a port-scan finding; the console shows it; editing one byte of a finding breaks the chain and the console says so.
**Triage (`agt-blue-triage`), built 2026-10-26, tested (52 checks):** it reads the Monitor's findings, pulls `Get-FirewallDrops` and `Find-AuthFailures` from `core-mcp-logs`, correlates by source over a window, rates severity and routes, and raises one hash-chained **incident** per source per window (escalating, not a stream). A scan plus a sweep from one host become a single `reconnaissance` incident routed to White and Yellow; failed SSH logins on top would make it `intrusion-attempt`, high. The console shows incidents (rated) above findings (raw). Proven: a probe run produces two findings, which Triage folds into one high `reconnaissance` incident shown in the console.
- Severity ladder: `scanning` < `reconnaissance` (more than one kind of probe) < `intrusion-attempt` (recon plus failed logins); a large scan (many ports or hosts) is high on its own.
**Audit Logger (`agt-white-audit`), built 2026-10-26, tested (55 checks):** the single writer of one hash-chained audit log. A background mirror copies every new finding and incident into it as a compact entry (actor, action, severity, source, summary), so the log is one chronological, tamper-evident record. It serves `Write-AuditEntry` (for the console's decisions and other agents, append-only) and `Get-AuditTrail` (entries with the chain verified). The console shows the audit log below the findings, with the chain checked; `Get-AuditTrail` reports `chain_ok`. The audit log is the backbone the Approvals and Briefs panels will build on.
**Remediation Proposer (`agt-yellow-remediation`), built 2026-10-26, tested (56 checks):** for each incident Triage routes to Yellow, it finds the runbook whose `applies_to` covers the incident's category (runbooks in `config/runbooks`, served locally now; a `core-mcp-runbooks` server later), fills its steps from the incident, and writes one **proposal**: the exact steps, each with its undo, UNRUN, flagged `reversible` when every change has a real undo. It proposes once per incident and never runs anything (4.5). The Audit Logger mirrors proposals too, and the console shows them in a Proposals panel with each step's run and undo. Proven: a high incident becomes a `contain-scanning-source` proposal that blocks the source at the firewall, with the exact removal as its undo.
**Policy Checker + Approvals (`agt-white-policy` + the console), built 2026-10-26, tested (59 checks):** this closes the detect-to-decision loop. `Test-PolicyCompliance` gates each proposal: it must be reversible, built from an approved runbook (`config/policy/policy.yaml`), and actually do something. In the console's Proposals panel an eligible proposal shows **Approve / Reject**; a blocked one shows the reason instead. Your click records a decision **through the Audit Logger** (`Write-AuditEntry`, the single writer), so the decision is immutable and in the same chain as everything else; the proposal itself is never edited, and its status is computed from the latest decision (`proposed` -> `approved` -> `run`, or `rejected`). After approving you run the steps by hand and click **Mark run** (4.5). Proven end to end: a scan becomes a proposal, Approve records `proposal.approved` by the signed-in user, the panel flips to approved, Mark run records `proposal.done`; an unauthenticated decision is refused.
- **Baselines reuse this (Jason, 2026-10-26):** a baseline is a *decided snapshot* of what the manager accepts as normal (which ports a host exposes, etc.), set by the same show-state -> prompt-with-choices -> record-decision mechanism this panel uses. To define once the model runs end to end.
**Red the Baseline Watcher (`agt-red-emulator`), built 2026-10-26, tested (60 checks):** Red is now a constant, light prober, not an attacker. On a timer it probes each managed host for a small set of ports and whether it pings, and keeps a picture of what each exposes. A **baseline is a decided snapshot**: Red raises a `baseline-pending` finding, the manager clicks **Accept baseline** in the console (recorded through the Audit Logger), and Red reads that decision and promotes the observation to the accepted baseline. From then on it raises a finding on drift: a new **leaking-port** (high if it's a risky service like a shell, database or RDP), a **port-closed**, or a **host-down**. Blue's Monitor treats Red's address as a known prober, so Red's own probing isn't flagged as a scan; Triage now assesses Red's exposure findings into rated incidents (next paragraph). The console has a Baseline panel showing each host's status (no baseline / as expected / drift) with the leaking and closed ports. Proven: Red baselines net-server (22, 80) and net-client (none); after a listener opens on net-client:4444, Red raises a high leaking-port finding and the panel shows the host in drift.
**Blue assesses exposure, Yellow proposes closing it (`agt-blue-triage` + `agt-yellow-remediation`), built 2026-10-27:** this closes Red into the decision chain. Triage now takes each of Red's `leaking-port` findings and rates it on two axes a manager keeps apart: **danger** (how bad it is if the service is abused) and **risk** (how likely it is to be abused, read from the service's auth posture, weak or unauthenticated services ranking highest). It raises one `exposure` incident per leaking set, severity from the two combined (impact weighted), routed to White and, at medium or worse, to Yellow. Yellow matches the new `close-exposed-port` runbook (added to the `config/policy` approved list) and writes a proposal to close the port on the host by hand, with the exact undo, whose first step is a decision: if the port belongs, accept it as the host's new baseline in the console instead of closing it. The runbook never touches the host; a person runs it (4.5). Proven end to end through the agents' own modules (2026-10-27): a leaking RDP (3389) on net-client becomes a high `exposure` incident (danger high, risk medium), Yellow writes a reversible `close-exposed-port` proposal, and the Policy Checker passes it as approvable; the finding, incident and proposal chains all verify.
**Health Checker (`agt-yellow-health`), built 2026-10-27:** Yellow's second agent and the one that watches the services are up. On a timer it connects to each service the firewall allows it (`HEALTH_CHECKS`, built by Deploy-Core from its allow rules: SSH 22 and web 80 on net-server in wave 1), records up/down and connect latency, and raises a `service-down` finding when a service that should be up stops answering, confirmed over a few checks so a blip does not cry wolf, with a `service-recovered` note when it returns. It is the one agent allowed onto the managed network, and only through the probes the firewall permits (`Test-ServiceHealth`); it connects and closes, it never changes a host. It is non-root and capless except `NET_ADMIN` for its route (plain TCP connects need nothing more). The loop closes like exposure: Triage rates a `service-down` finding into a `service-health` incident (high) routed to Yellow, which proposes the policy-approved `restart-service` runbook (understand why it stopped, start it, confirm it recovers, with a real undo). Proven end to end through the agents' own modules (2026-10-27): a live port stays quiet, a dead one raises `service-down` only after two failed checks and `service-recovered` when it comes back, Triage raises the incident, Yellow writes a reversible `restart-service` proposal, and the Policy Checker passes it; all chains verify. The v9->v10 manifest upgrade (enable the Health Checker, add its wiring) was run against the live manifest and checked out, with nothing else moved. v1 does not run the ICMP ping checks (net-client liveness); that needs a raw socket and is a later addition.
**Decision Briefer (`agt-white-briefer`), built 2026-10-27:** the last piece of the decision step. For each of Yellow's proposals it gathers the three things a manager needs, the incident that caused it, the proposed fix, and the Policy Checker's verdict, and writes one short **brief** to a hash-chained briefs store, which the console shows beside the proposal's **Approve / Reject**. The brief restates those three inputs in plain language and draws a bottom line strictly from them (reversible and policy-clear -> approve and run by hand; blocked -> why; no undo -> review carefully). It reads proposals and incidents and asks the Policy Checker; it writes only briefs and never touches a proposal or acts. Template now (`brief.py`); the mid model writes the prose later, held to the same rule it enforces now: add no fact that is not in the inputs. Proven end to end through the agents' own modules (2026-10-27): an exposure incident's proposal gets a `clear` brief whose bottom line says it is reversible and policy-clear, and the console reads it back against the right proposal; a non-reversible, policy-blocked proposal gets a brief that says it is not approvable and why. Console: the Proposals panel shows the brief above each proposal's buttons; the old "Briefs" placeholder is retired. Manifest v10->v11 (enable the Briefer, console reads the briefs store), upgrade verified against the live manifest.
- Not yet: ICMP liveness in the Health Checker; the model prose for the Briefer and the model judgment for the Monitor and Triage; an offensive Red in the `red` profile. Hermes will later route these as MCP; the function contracts stay.

### 4.7 What this leaves open
- The exact severity rules for `Rate-Finding` `[Decide while building Triage]`.
- Runbook format for `Get-Runbook` / `New-RemediationProposal` `[Decide with the first runbook]`.
- How Hermes is told which functions an agent may call (its MCP client config) `[verify when Hermes lands]`.

## 5. Scripts lifecycle (decided, Jason 2026-10-25)
1. Scripts are **built inside the project folder**, so the project stays self-contained.
2. When a working version is **approved**, a generic copy is cataloged into the `_scripts` library.
3. The library records where each script is deployed (`Deployed` in the header); the catalog tool flags copies that drift.

## Open
- [x] Core build folder: `Projects\NetStateData\AITools\AgentOrchestrationManager`, own private git repo (Jason, 2026-10-25)
- [x] Core self-contained, own demo network and firewall, 10.50.0.0/16 (Jason, 2026-10-26)
- [x] Firewall rules restore themselves on restart (loaded at every `core-fw` start)
- [x] First run of `Deploy-Core.ps1 -Action Up` and `Test-CoreNetwork.ps1` on Jason's machine: all passed (2026-10-26)
- Pin `debian:trixie-slim` by digest `[verify]`
- [x] Read-only Docker status proxy: Core's own `core-dockerproxy` (2026-10-26)
- GPU passthrough in Docker Desktop on this machine `[verify]`; `.wslconfig` memory value `[verify]`
- How to switch off Hermes's shell and file tools `[verify]`
- [x] core-console 0.1 built: login, status, firewall, deploy history, placeholders (Jason chose "build a first console now", 2026-10-26)
- Hermes chat panel: pin Hermes's image and check its API covers the chat `[verify]`
- First image builds: GitHub Actions in the private repo, or local push `[Decide]`
- `.env` backed up or a password manager only `[Decide]`
- Build the snapshot backup mode (Windows shadow copy) once Core runs all the time
- **Cleanup later (Jason, 2026-10-25):** move `CORE_DATA_ROOT` off the Windows drive (WSL Linux file system on E:) for container read speed
- [x] Who runs an approved remediation: a person, by hand (Functions 4.5, Jason 2026-10-26)
- Autonomy levels beyond "agents propose" `[Discuss when framework is complete]`
