# Test-CoreNetwork(1)

## NAME
**Test-CoreNetwork** - prove Core's network does what its manifest says: listed traffic crosses `core-fw`, nothing else does, and nothing gets out.

## SYNOPSIS
```
Test-CoreNetwork.ps1 [-ManifestPath <path>] [-TestImage <image>] [-TestHost <n>]
                     [-BlockedPort <port>] [-InternetProbe <address>] [-Keep]
```

## DESCRIPTION
Check-my-work for Core's segments and firewall. It reads `core-manifest.yaml`, starts short-lived test containers (`core-test-*`, from the `net-client` image), runs the checks, and removes them. Each check prints PASS, FAIL or SKIP.

| Group | Checks |
|---|---|
| Plumbing | every segment exists; `core-fw` is .1 on each with its named interface, has its rules loaded, ends in log-and-drop, and has no default route; every running managed host has no default route and reaches other segments only via `core-fw` |
| Allowed | every `firewall.allow` rule works from its source to its target: tcp ports open or closed (reached), never filtered; icmp answered. A port in no rule (`-BlockedPort`) is filtered |
| Blocked | a container on the management segment that keeps Docker's default route can't reach the internet (stands in for future agents); a Core address with a route but no rule is stopped by `core-fw`; a Core address with no route reaches nothing; managed hosts can't reach into Core or the internet; the server can't start connections to users |
| Console | (when enabled) the front segment has no masquerade; the console has no default route and runs as user 10001 with no capabilities; the console answers on 127.0.0.1 and asks for a login before showing anything; it can't reach the internet or the managed network; `core-dockerproxy` lists Core's containers but refuses changes (POST) and Docker's own API paths; managed hosts can't reach it |
| Agent loop | (when enabled) `core-mcp-logs` serves its functions (incl. `Get-FirewallDrops`, `Find-AuthFailures`) and answers a `Get-NewEvents` call, and refuses an unknown function and writes; `agt-blue-monitor`, `agt-blue-triage`, `agt-white-audit`, `agt-yellow-remediation`, `agt-white-policy` and `agt-red-emulator` are running, the Audit Logger returns a chain-verified trail, and the Policy Checker serves `Test-PolicyCompliance` |
| Logged | `core-fw`'s log shows `CORE-ALLOW` and `CORE-DROP` lines |

If a rule's source container is already running, its address is taken, so that rule is skipped.

## OPTIONS
All options are settings at the top of the script, with defaults, and can also be passed on the command line.

| Option | Default | Meaning |
|---|---|---|
| `-ManifestPath` | `<build folder>\core-manifest.yaml` | Core's manifest |
| `-TestImage` | the manifest's `net-client` image | Image for test containers (needs sh, ip, ping, curl, nmap) |
| `-TestHost` | 200 | Host number for test containers placed on a segment (and the next one) |
| `-BlockedPort` | 8080 | A TCP port in no rule, to prove `core-fw` blocks it |
| `-InternetProbe` | `1.1.1.1` | An outside address, to prove nothing gets out |
| `-Keep` | off | Leave the test containers running afterwards |

## EXIT STATUS
| Code | Meaning |
|---|---|
| 0 | Every check passed (skips allowed) |
| 1 | At least one check failed |
| 2 | Could not start: Docker, manifest (version 3), module or test image missing |

## EXAMPLES
```powershell
.\scripts\Deploy-Core.ps1 -Action Up
.\scripts\Test-CoreNetwork.ps1
.\scripts\Test-CoreNetwork.ps1 -Keep        # then: docker exec -it core-test-1 sh
```

## NOTES
- Changes nothing except creating and removing its own test containers.
- Run it after every `Deploy-Core.ps1 -Action Up` and after any firewall rule change.

## SEE ALSO
Deploy-Core(1)
