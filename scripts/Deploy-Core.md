# Deploy-Core(1)

## NAME
**Deploy-Core** - plan, build, deploy, remove and report on Core: its segments, its firewall, its demo network, its console and its containers, from one manifest.

## SYNOPSIS
```
Deploy-Core.ps1 [-Action Plan|Build|Up|Down|Status|Init|Login|PullModel|Gateway] [-Port <n>] [-Model <name>] [-GatewayVersion <v>] [-AllowUnverified]
                [-Red] [-RemoveNetworks] [-Force]
                [-BuildRoot <path>] [-ManifestPath <path>] [-DefaultsPath <path>]
                [-EnvPath <path>] [-ComposePath <path>] [-RulesPath <path>]
                [-HistoryPath <path>] [-InstallMissing]
```

## DESCRIPTION
`core-manifest.yaml` is the only file you edit. Everything else is generated from it, and every decision is checked against the Framework Spec's rules first. Core is self-contained: its own segments, its own firewall (`core-fw`) and a small demo network (`net-*`) for the agents to watch. It uses nothing from any other project.

| Action | What it does |
|---|---|
| `Plan` (default) | Checks the manifest, writes `.env`, `compose\core.compose.yaml` and `compose\fw-rules.v4`, shows the plan. Deploys nothing |
| `Build` | Builds Core's own images from `images\<name>\Dockerfile` (only missing ones; `-Force` rebuilds all) |
| `Up` | Plan, builds any missing images, creates the segments, creates data folders, asks for the console login if it isn't set, starts every enabled container in the `core` profile, and reloads the firewall rules |
| `Down` | Stops and removes Core's containers. **Never deletes data.** Segments stay unless `-RemoveNetworks` |
| `Status` | Segments, the firewall's rules and default route, the console's health and address, and Core's containers |
| `Init` | Builds `core-manifest.yaml` by asking a few questions. Runs automatically, with your OK, if no manifest exists |
| `Login` | Sets or resets the console's user name and password (`secrets\core-console.env`). Asked for automatically at the first `Up` |

## THE NETWORK
| Segment | Default | Role | Who's on it |
|---|---|---|---|
| `core-mgmt` | 10.50.0.0/24 | management | Hermes, models, MCP servers, agents |
| `net-lan` | 10.50.10.0/24 | managed | users (`net-client`), Red |
| `net-dmz` | 10.50.20.0/24 | managed | services (`net-server`) |
| `core-egress` | Docker's | internet | the Egress Gatekeeper only |
| `core-front` | 10.50.250.0/24 | front | the console only: carries its port to 127.0.0.1. No masquerade, so no internet |

`core-fw` is .1 on every internal segment, with interfaces named `mgmt`, `lan` and `dmz`, and it's the only thing that connects them. **The internal segments have no host gateway:** they're created with `inhibit_ipv4`, so Docker's .254 doesn't exist and a container that keeps Docker's default route reaches nothing (on Docker Desktop, a routed segment with a gateway lets traffic out). `Up` refuses segments created the old way and says how to recreate them. Managed hosts and `core-fw` also remove their default route. Managed hosts (and Core containers named as a firewall rule's source) get their routes via `core-fw` at start-up, from `CORE_ROUTES`.

**The console** (`core-console`) is at **http://127.0.0.1:8080**, behind a login. It's on `core-mgmt` (.5) to read Core, and on `core-front` (.5) because a routed segment can't publish a port. At start-up it removes its own default route and drops to user 10001 with no capabilities (the script gives it exactly `NET_ADMIN`, `SETUID` and `SETGID` for that), because on Docker Desktop a network without masquerade still lets traffic out. It gets container status from `core-dockerproxy` (`core-mgmt` .15), the only container that mounts the Docker socket: it answers `GET /containers` with Core's containers and refuses everything else.

**Firewall policy:** only the manifest's `firewall.allow` rules cross `core-fw`, each new connection logged as `CORE-ALLOW`. Everything else, in every direction, is logged as `CORE-DROP` and dropped. The log is `CORE_DATA_ROOT\logs\core-fw\fw.log`. The rules load at every start of `core-fw`, so a restart or a rebuild puts them back by itself; `Up` reloads them after a change.

## FIRST RUN
With no manifest, the script offers to set one up and asks:

1. Core's data folder (default: `<build folder>\data`)
2. Core's config folder (default: `<build folder>\config`)
3. The backups folder with `backup-manifest.yaml`, or `none`
4. Core's address block (default `10.50.0.0/16`; must not overlap the reserved ranges)

It shows a summary and writes the manifest only after you confirm. Everything else comes from `core-manifest.defaults.yaml`.

## CONSOLE LOGIN
The first `Up` on a machine with no login creates one in demo mode: user `CoreAdmin` and a random 24-character password, which is also kept in `secrets\core-console.env` (`CORE_CONSOLE_DEMO_PASSWORD`) so the sign-in page can fill it in, and is printed at the end of `Up`. `Login` replaces it with your own and turns demo mode off: it asks for a user name and a password of 12 characters or more, typed twice. It writes `secrets\core-console.env` with the user name, a salted PBKDF2-SHA256 hash (600,000 rounds) and a new session key. The password itself is never stored: keep it in a password manager. After a change, run `Up` so the console restarts with it; everyone signs in again. Five wrong passwords in five minutes lock sign-in for five minutes.

## MODEL GATEWAY

`-Action Gateway` switches on the optional path to hosted models (manifest version 16).
It needs at least one entry under `models.hosted`. It pulls one exact LiteLLM version,
verifies the release signature with cosign (and stops if that fails), writes the image
digest and `enabled: true` into the gateway container's entry, creates
`secrets/gateway.env` (the gateway's own key plus the provider keys it asks you for, or
takes from this window's environment) and `secrets/gateway-client.env` (the gateway key
only, for the engine). `Up` then generates `compose/litellm.config.yaml` from the list
and starts the gateway. To switch it off, set `enabled: false` on `agt-white-egress`.

## CHECKS
`Plan`, `Build` and `Up` refuse to continue on any error:

| Rule | Example of an error |
|---|---|
| Names follow the convention: `agt-<team>-<role>`, `core-<role>`, `core-mcp-<domain>`, `net-<role>`, segments `core-*` or `net-*` | `agt-blu-triage` |
| An agent's team matches its name; Red runs only in the `red` profile | `team: blue` on `agt-white-*` |
| Core containers sit on the management segment; managed hosts and Red on managed segments | a Blue agent on `net-lan` |
| Only `core-fw` sits on more than one internal segment, it's on all of them, and it's .1 on each | a container on `core-mgmt` and `net-dmz` |
| Addresses are unique, inside their subnet, and never .1 or .254 | two containers on `.60` |
| Subnets don't overlap each other or the reserved ranges | a segment in 10.10.0.0/16 |
| Only the egress container joins an internet segment; only the GPU container gets the GPU | anything else on `core-egress` |
| Only `core-dockerproxy` mounts the Docker socket, read-only, as `DOCKER_SOCKET:/var/run/docker.sock:ro` | the socket on any other container |
| Only the console publishes a port, only on `127.0.0.1`, and only from the front segment; only the console joins front | `0.0.0.0:8080:8080` |
| `env_file` uses a path variable; `health` is `http://127.0.0.1:<port>/<path>` | `C:\secrets.env` |
| Firewall rules name real segments or containers, tcp/udp/icmp and valid ports | a rule to an unknown host |
| `NET_ADMIN` only on `core-fw` and containers that need routes via it, and all of those have it | `NET_ADMIN` on the Monitor |
| Enabled containers use a pinned image; Core-built images are tagged `<prefix>/<name>:<version>` | `:latest`, `[TBD]` |
| Memory limits look like `256m` or `2g`, and enabled containers fit in Docker's memory with the reserve | `256x` |

## OPTIONS
All options are settings at the top of the script, with defaults, and can also be passed on the command line.

| Option | Default | Meaning |
|---|---|---|
| `-Action` | `Plan` | Plan, Build, Up, Down, Status or Init |
| `-Port` | `8080` | The console's port on 127.0.0.1. Give it once with Init, Plan or Up: it is saved in the manifest and kept on later runs. Inside Core the console still listens on 8080 |
| `-Model` | none | With PullModel: the Ollama model to fetch into the models folder |
| `-GatewayVersion` | the version in the manifest | With Gateway: the exact LiteLLM version to pull, verify and pin (e.g. `v1.108.23`) |
| `-AllowUnverified` | off | With Gateway: carry on when cosign isn't installed. The signature is then not checked |
| `-Red` | off | With Up: also start the `red` profile. Never started otherwise |
| `-RemoveNetworks` | off | With Down: also remove Core's segments, if nothing is attached |
| `-Force` | off | With Init: replace an existing manifest (old one kept as `.bak`). With Build: rebuild every image |
| `-BuildRoot` | the folder above `scripts\` | Core's build folder |
| `-ManifestPath` | `<BuildRoot>\core-manifest.yaml` | The manifest |
| `-DefaultsPath` | `<BuildRoot>\core-manifest.defaults.yaml` | Defaults for Init |
| `-EnvPath` | `<BuildRoot>\.env` | Generated environment file |
| `-ComposePath` | `<BuildRoot>\compose\core.compose.yaml` | Generated Compose file |
| `-RulesPath` | `<BuildRoot>\compose\fw-rules.v4` | Generated firewall rules |
| `-HistoryPath` | `deploy-history.jsonl` under `CORE_DATA_ROOT` | One line per Build, Up or Down |
| `-InstallMissing` | off | Install missing dependencies without asking |

## FILES
| File | Edited by | In git |
|---|---|---|
| `core-manifest.yaml` | You | No (git-ignored: it holds this host's paths) |
| `core-manifest.defaults.yaml` | Rarely; starting values | Yes |
| `images\<name>\` | Dockerfiles and start-up scripts for Core's own images | Yes |
| `.env` | Generated | No (ignored) |
| `secrets\core-console.env` | `Login`: console user, password hash, session key | No (ignored) |
| `compose\core.compose.yaml`, `compose\fw-rules.v4` | Generated | Yes, so changes can be reviewed |
| `<CORE_DATA_ROOT>\logs\` | Written by `core-fw` and the managed hosts | No (state, backed up) |
| `<CORE_DATA_ROOT>\deploy-history.jsonl` | Appended by Build, Up and Down | No (state, backed up) |

## EXIT STATUS
| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | Manifest errors, or a Build/Up/Down step failed |
| 2 | Could not start: missing dependency, manifest, or Docker not running |

## EXAMPLES
```powershell
.\scripts\Deploy-Core.ps1                         # first run sets up the manifest; then plans
.\scripts\Deploy-Core.ps1 -Action Up              # build images, create segments, start Core
.\scripts\Test-CoreNetwork.ps1                    # prove it
.\scripts\Deploy-Core.ps1 -Action Login           # change the console password, then -Action Up
.\scripts\Deploy-Core.ps1 -Action Up -Red         # also start the attack emulator for an exercise
.\scripts\Deploy-Core.ps1 -Action Status
.\scripts\Deploy-Core.ps1 -Action Down            # containers off, data and segments kept
```

## NOTES
- Enable a container in the manifest only once its image exists and is pinned.
- `Up` is safe to run again: it creates only what's missing and reloads the firewall rules.
- **Manifest version 9** (adds the console and docker proxy, the `core-front` segment, the Blue agents, White's Audit Logger and Policy Checker, Yellow's Remediation Proposer, and Red's baseline watcher `agt-red-emulator` (always on, recon only), with the console's findings, incidents, audit, proposals/approvals and baseline views). An older manifest is **upgraded in place** the first time you run the script: it lists what it will add, asks once, and keeps the old one as `core-manifest.v<old>.bak.yaml`. Your values and edits stay. `Init -Force` is only for starting over.
- The base image for Core's own images is `images.base` in the manifest; pin it to a digest before relying on it.

## SEE ALSO
Test-CoreNetwork(1), Framework Spec (sections 1, 2), Invoke-Backup(1)
