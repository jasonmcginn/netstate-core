# images

Dockerfiles and start-up scripts for the images Core builds itself. `Deploy-Core.ps1 -Action Build` (or `Up`, for any that are missing) builds them with the build folder as the context and `images.base` from the manifest as the base, tagged `netstate-core/<name>:<version>`.

| Image | What it is |
|---|---|
| `core-fw` | Core's firewall and router: on every segment, default deny, logs everything it drops; loads `compose\fw-rules.v4` at every start |
| `net-server` | Demo server on the managed network: web (80) and SSH (22, keys only), logging to `/logs` |
| `core-console` | The management console (FastAPI, server-rendered, no external scripts or fonts): http://127.0.0.1:8080 behind a login |
| `core-dockerproxy` | The only container with the Docker socket: answers `GET /containers` (Core's containers, filtered) and refuses everything else |
| `core-mcp-logs` | The log functions (`Read-LogSlice`, `Get-NewEvents`) over HTTP, read-only on the logs. Hermes will present these to model agents as MCP later |
| `agt-blue-monitor` | Blue's Monitor: reads `fw.log` through `core-mcp-logs`, detects scans and sweeps with rules, and raises hash-chained findings |
| `agt-blue-triage` | Blue's Triage: correlates the Monitor's findings by source, pulls firewall and auth summaries, rates severity, and raises hash-chained incidents |
| `agt-white-audit` | White's Audit Logger: the single writer of the hash-chained audit log; mirrors findings, incidents and proposals and serves `Write-AuditEntry` / `Get-AuditTrail` |
| `agt-white-policy` | White's Policy Checker: gates a proposal before approval (reversible, approved runbook, actionable) via `Test-PolicyCompliance` |
| `agt-red-emulator` | Red's baseline watcher: probes the managed hosts lightly, keeps an accepted baseline of what each exposes, and raises drift (a leaking or closed port). Recon only |
| `agt-yellow-remediation` | Yellow's Remediation Proposer: turns a high incident into a proposed fix with its undo (unrun), from a matching runbook; raises hash-chained proposals |
| `net-client` | Demo user machine on the managed network; also the test image for `Test-CoreNetwork.ps1` |
| `shared/` | Pieces copied into several images (`core-routes`: no default route, routes via `core-fw` from `CORE_ROUTES`) |
