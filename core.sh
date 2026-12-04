#!/usr/bin/env bash
# core.sh: run NetStateData Systems - Core on Linux or macOS.
#
# Core is deployed by scripts/Deploy-Core.ps1, which runs unchanged under
# PowerShell 7 on any platform. This wrapper checks what it needs and passes
# your command through, so you don't have to type pwsh yourself.
#
#   ./core.sh init            first run: asks five questions, writes core-manifest.yaml
#   ./core.sh login           set the console sign-in (only a salted hash is stored)
#   ./core.sh images          pull the prebuilt images instead of building them
#   ./core.sh up              create the segments and start Core
#   ./core.sh model <name>    fetch a model for the orchestrator, e.g. qwen2.5:3b
#   ./core.sh gateway         switch on the hosted-model gateway (LiteLLM): verify, pin, store keys
#   ./core.sh test            prove the network does what the manifest says
#   ./core.sh status | plan | build | down
#
# Anything after the command is passed to the script, e.g. ./core.sh down -RemoveNetworks
set -euo pipefail
cd "$(dirname "$0")"

need() {
  command -v "$1" >/dev/null 2>&1 && return 0
  echo "core.sh: '$1' was not found. $2" >&2
  exit 2
}
need docker "Install Docker Engine (Linux) or Docker Desktop (macOS): https://docs.docker.com/get-docker/"
need pwsh "Install PowerShell 7: https://learn.microsoft.com/powershell/scripting/install/installing-powershell"
docker compose version >/dev/null 2>&1 || { echo "core.sh: 'docker compose' (v2) is needed." >&2; exit 2; }

cmd="${1:-help}"; [ $# -gt 0 ] && shift
deploy() { pwsh -NoLogo -NoProfile -File scripts/Deploy-Core.ps1 -InstallMissing "$@"; }

case "$cmd" in
  init)   deploy -Action Init "$@" ;;
  login)  deploy -Action Login "$@" ;;
  plan)   deploy -Action Plan "$@" ;;
  build)  deploy -Action Build "$@" ;;
  up)     deploy -Action Up "$@" ;;
  down)   deploy -Action Down "$@" ;;
  status) deploy -Action Status "$@" ;;
  model)  [ $# -ge 1 ] || { echo "usage: ./core.sh model <name>   (e.g. qwen2.5:3b)" >&2; exit 2; }
          m="$1"; shift; deploy -Action PullModel -Model "$m" "$@" ;;
  gateway) deploy -Action Gateway "$@" ;;
  images) pwsh -NoLogo -NoProfile -File scripts/Get-CoreImages.ps1 "$@" ;;
  test)   pwsh -NoLogo -NoProfile -File scripts/Test-CoreNetwork.ps1 "$@" ;;
  help|-h|--help) sed -n '2,17p' "$0" | sed 's/^# \{0,1\}//' ;;
  *) echo "core.sh: unknown command '$cmd'. Try ./core.sh help" >&2; exit 2 ;;
esac
