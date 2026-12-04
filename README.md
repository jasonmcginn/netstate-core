# NetState Core

A **self-contained, offline, self-healing network** you can read end to end: a locked-down set
of Docker containers that watch a small network, detect problems, rate them, propose reversible
fixes, record every step tamper-evidently, and keep a **person in the loop** to approve and run
each fix. A local language model sits on top as a manager you can talk to, with read-only eyes,
never hands.

> Working name: *self-healing network starter kit.* Built as a study in **safe agentic systems**:
> least privilege, offline by construction, and auditable from end to end.

License: [MIT](LICENSE).

---

## Two rules shape everything

1. **Agents propose; a person acts.** Nothing in Core changes a managed host on its own. An
   approved fix is run by a person, by hand, and that decision is recorded immutably.
2. **Self-contained and offline.** Core depends on nothing outside itself. The management plane
   has no route to the internet, and that is enforced by the network, not trusted.

Everything else follows from those two.

---

## How it works

Core runs its own tiny world: a management plane for the brains, and a small demo network
(`net-*`) for them to watch. A default-deny firewall (`core-fw`) sits between every segment and
logs every packet it passes or drops.

```
                     core-mgmt 10.50.0.0/24   (no internet, no host gateway)
   core-console   core-orchestrator   core-models(Ollama)   core-mcp-*   agt-white/blue/yellow-*
                              |
                         core-fw .1   (default deny, logs CORE-ALLOW / CORE-DROP)
                         /         \
       net-lan 10.50.10.0/24         net-dmz 10.50.20.0/24
       net-client, agt-red            net-server (web, SSH)
```

The self-healing loop, one agent at a time:

```
 Red (probe + accepted baseline)        Blue Monitor (read firewall log)
              \                               /
               v                             v
              findings  ──►  Blue Triage  ──►  rated incidents
                                                   │
                                                   ▼
                        Yellow Remediation  ──►  a proposal WITH an undo (unrun)
                                                   │
                                                   ▼
                        White Policy Checker  ──►  gate: reversible? approved runbook? actionable?
                                                   │
                                                   ▼
                        White Briefer  ──►  one plain-language brief per proposal
                                                   │
                                                   ▼
          core-console  ──►  you Approve / Reject / Mark-run   (recorded via the Audit Logger)
                                                   │
                                                   ▼
                        a person runs the approved fix BY HAND on the host

 White Audit Logger: mirrors every finding, incident, proposal and decision into ONE
                      hash-chained record (the tamper-evident backbone)
```

Ask the orchestrator what's happening and it answers from real data: it calls read-only tools
over the same stores the console reads, then reasons with a local model. Every tool it holds is
read-only, so "routes and briefs, never acts" holds **by construction**.

---

## The agents

| Team | Container | Role |
|---|---|---|
| Red | `agt-red-emulator` | Baseline watcher. Lightly probes the managed hosts, keeps an *accepted* baseline, raises drift (a new "leaking" port, a closed port, a host down). Recon only. |
| Blue | `agt-blue-monitor` | Reads the firewall log, raises findings for scan-style patterns. |
| Blue | `agt-blue-triage` | Rates findings into incidents: scan correlation, exposure (danger vs. risk), service health. |
| Yellow | `agt-yellow-health` | Checks that services answer; raises `service-down` / `service-recovered`. |
| Yellow | `agt-yellow-remediation` | Fills an approved runbook into a proposal **with an undo**. Runs nothing. |
| White | `agt-white-policy` | Gates each proposal: reversible, approved runbook, actionable. |
| White | `agt-white-briefer` | Writes one short decision brief per proposal for the console. |
| White | `agt-white-audit` | Single writer of the hash-chained audit log; mirrors everything into it. |

Infrastructure: `core-fw` (firewall/router), `core-console` (the only published port, 127.0.0.1),
`core-orchestrator` (the manager engine), `core-models` (Ollama with the model built in; GPU optional), `core-dockerproxy`
(read-only, filtered container status), `core-mcp-logs` (read-only log functions).

---

## Security model (structural, not trusted)

- **Least privilege per container.** All Linux capabilities dropped, then only what a container's
  job needs is added back, and documented. Non-root, read-only root filesystem, `no-new-privileges`.
- **No way out.** Internal segments are created with no host gateway (`inhibit_ipv4`), so a default
  route leads nowhere; the console additionally deletes its own default route at start-up and refuses
  to start if one remains. The firewall's drop log is the offline proof.
- **No lateral trust.** Default-deny between every segment, every drop logged. Managed hosts have no
  route to the management plane; Blue reads logs rather than sitting on the network.
- **One socket, one door.** Only `core-dockerproxy` touches the Docker socket (read-only, a single
  filtered `GET`). Only the console publishes a port, bound to `127.0.0.1`.
- **Agents never act on hosts.** No agent holds a function that changes a managed host; the
  orchestrator's tools are read-only. An approved fix is run by a person and recorded immutably.
- **Tamper-evident records.** Hash-chained append-only logs; a single audit writer; the console
  verifies the chain and flags any break.
- **Secrets never in the repo.** There is no default password: each machine gets its own generated
  sign-in, kept in a git-ignored file, and once you set your own only a salted PBKDF2 hash is stored.
  The live, machine-specific manifest is git-ignored and generated per host.

Planned: encrypted intra-service transport (mTLS); see [`docs/`](docs/) for the full design and the
`[planned]` roadmap.

---

## Quick start

> **Requirements:** Docker with Compose v2 (Docker Desktop on Windows/macOS, Docker Engine on Linux)
> and PowerShell (built into Windows; [PowerShell 7](https://learn.microsoft.com/powershell/scripting/install/installing-powershell)
> on Linux/macOS). Docker needs about 13 GB of memory for the default setup (the model runtime is 6 GB of that), so plan
> on a machine with 16 GB or more. On Windows, Docker gets half the machine's memory by default:
> `scripts\Install-Prerequisites.ps1` offers to raise that on a 16 GB PC.
> An NVIDIA GPU is optional: setup asks, and the model runs on the CPU if you say no. AMD cards run on
> the CPU for now.

**Fresh Windows machine?** `scripts\Install-Prerequisites.ps1` installs Git and Docker Desktop with
winget, repairs winget first if it is missing, and refreshes PATH so `git` works in the same window.
It needs Windows 10 22H2 or Windows 11 and a PowerShell window run as Administrator, and it skips
anything already installed.

Core is deployed from one manifest by one script. It creates the segments, generates the firewall
rules and the compose file, sets up the console sign-in, and starts everything.

**Windows (PowerShell)**
```powershell
.\scripts\Deploy-Core.ps1 -Action Init                    # five questions (Enter accepts each default)
.\scripts\Get-CoreImages.ps1                              # optional: pull prebuilt images instead of building
.\scripts\Deploy-Core.ps1 -Action Up                      # starts Core and prints the console sign-in
.\scripts\Test-CoreNetwork.ps1                            # prove the network does exactly what the manifest says
```

**Linux / macOS**
```bash
./core.sh init
./core.sh images          # optional: pull prebuilt images instead of building
./core.sh up
./core.sh test
```

Then open **http://127.0.0.1:8080**. (Port taken? Add `-Port 9090` to `Init` or `Up`; it is saved in your manifest.) The first `Up` creates a sign-in for that machine (user `CoreAdmin`,
a random password) and the page fills it in, so you can choose **Sign in** straight away. That is demo
mode: `-Action Login` (or `./core.sh login`) sets your own sign-in and turns it off. `Down` (or `./core.sh down`) stops it; your data stays.

**Start over with clean data.** To test again from nothing, stop Core, delete its data folder and start it.
This clears the findings, incidents, proposals, baseline, logs and audit record. The images are kept, so
nothing is downloaded or rebuilt, and your sign-in stays. The folder is `data` inside the repo unless you
chose another one at `Init`.

```powershell
.\scripts\Deploy-Core.ps1 -Action Down
Remove-Item -Recurse -Force .\data
.\scripts\Deploy-Core.ps1 -Action Up
```

The orchestrator's model (`qwen2.5:1.5b`) is built into the `core-models` image, so "Talk to Core" works
with no download step and Core stays offline. To use a different one, fetch it with
`-Action PullModel -Model <name>` (or `./core.sh model <name>`) and set `orchestrator_model` in the manifest.
The detect, rate, propose, gate, brief and decide loop runs on rules alone and needs no model or GPU.

> **Tested on:** Windows 10 with Docker Desktop (the full loop, all network checks). On Linux the
> setup, validation and file generation are verified under PowerShell 7; a full `up` on Linux and
> macOS still needs wider testing, so please open an issue if a step fails.

---

### Optional: a hosted model (Claude or any other) through the gateway

Core answers with its own local model and never needs the internet. If you want a
stronger model for hard questions, Core can reach one through a single controlled
door: [LiteLLM](https://github.com/BerriAI/litellm) (open source, MIT), running in the
Egress Gatekeeper container, the only container allowed on the internet segment. It is
off until you switch it on.

1. List the model in `core-manifest.yaml`:

   ```yaml
   models:
     hosted:
       - { name: claude, model: 'anthropic/<model id>', key: ANTHROPIC_API_KEY, redact: true }
   ```

2. Run `./scripts/Deploy-Core.ps1 -Action Gateway` (or `./core.sh gateway`). It pulls one
   exact LiteLLM version, checks the release signature with
   [cosign](https://docs.sigstore.dev/cosign/system_config/installation/), pins the image
   by digest in your manifest, asks for the API key and stores it in `secrets/` (git-ignored).
3. Run `-Action Up`. The chat's model picker now lists the hosted model next to the local one.

What stays true with the gateway on: the local model is still the default and still
works if the gateway is down; a hosted question has host names and addresses replaced
with placeholders before it leaves (`redact: true`), a hosted model is never given
Core's tools, and every hosted call is written to the audit log. Provider keys live only
in the gateway; the engine holds just the gateway's own key.

## Repository layout

| Path | Holds |
|---|---|
| `core-manifest.defaults.yaml` | The template the first run copies to your own (git-ignored) `core-manifest.yaml`. |
| `images/` | Dockerfiles and app code for Core's own images (one folder per container). |
| `compose/` | Generated from the manifest (`core.compose.yaml`, `fw-rules.v4`). Don't edit by hand. |
| `config/` | Policy rules and runbooks (no secrets). |
| `scripts/` | `Deploy-Core.ps1`, `Test-CoreNetwork.ps1`, `Get-CoreImages.ps1`, and their man pages. |
| `core.sh` | The same commands for Linux and macOS (a thin wrapper around the scripts). |
| `docs/` | The design: overview, framework spec, technical reference, decision log, agent roster, open items. |
| `ci/` | CI workflow that builds and publishes the images to GHCR (copy to `.github/workflows/` to enable). |

Not in git (per-host or secret): `core-manifest.yaml`, `.env`, `secrets/`, `data/`, `logs/`, `models/`.

---

## Status

**Built and running:** the self-contained network and firewall; the demo hosts; the console (status,
firewall, findings, incidents, proposals, briefs, audit, baseline, deploy history, Talk-to-Core); the
read-only Docker proxy; the full detect → rate → propose → gate → brief → decide → run-by-hand loop;
the local model runtime; and the swappable orchestrator engine with read-only tool-calling over live
state.

**In progress / planned:** wider Linux and macOS testing; AMD GPU support on Linux; encrypted transport (mTLS); deeper model
judgment; and the longer roadmap in
[`docs/Open Items.md`](docs/Open%20Items.md).

---

## Design docs

The reasoning, not just the code, lives in [`docs/`](docs/):
[Overview](docs/Overview.md) ·
[Framework Spec](docs/Framework%20Spec.md) ·
[Technical Reference](docs/Technical%20Reference.md) ·
[Decisions](docs/Decisions.md) ·
[Agent Roster](docs/Agent%20Roster.md) ·
[Open Items](docs/Open%20Items.md).

---

**Third-party:** the `core-models` image contains [Ollama](https://github.com/ollama/ollama) (MIT) and the
Qwen2.5-1.5B model by Alibaba Cloud (Apache License 2.0).

© 2026 Jason R. McGinn. Released under the [MIT License](LICENSE).
