<#
.SYNOPSIS
    Switches on Core's hosted-model gateway (LiteLLM) and proves it works, in one run.

.DESCRIPTION
    Runs the whole first-time path and stops at the first step that fails, saying what
    to look at:

      1. cosign is installed (offers to install it with winget on Windows)
      2. the manifest is current (Deploy-Core asks before upgrading it)
      3. a hosted model is listed in the manifest (adds one if the list is empty)
      4. Deploy-Core -Action Gateway: pull, verify the signature, pin, store the key
      5. Deploy-Core -Action Build, then Up
      6. the gateway container is running and the engine can reach it
      7. one question goes to the hosted model and comes back
      8. the audit log holds the hosted-call entry

    You are asked for the provider's API key once (hidden input). It is stored only in
    secrets/gateway.env, which git ignores. One test question costs a fraction of a cent.

.PARAMETER Name
    What the console's model picker will call the model. Default: claude

.PARAMETER Model
    LiteLLM's provider/model id. Default: anthropic/claude-sonnet-5-5

.PARAMETER Key
    The name of the variable that holds the provider's API key. Default: ANTHROPIC_API_KEY

.PARAMETER Question
    The test question sent to the hosted model.

.PARAMETER SkipBuild
    Skip the image rebuild (use when the images are already current).

.EXAMPLE
    ./scripts/Test-CoreGateway.ps1

.NOTES
    Author:      Jason R. McGinn
    Runs on:     Windows PowerShell 5.1 and PowerShell 7 (Windows, Linux, macOS)
#>
[CmdletBinding()]
param(
    [string]$Name = 'claude',
    [string]$Model = 'anthropic/claude-sonnet-5-5',
    [string]$Key = 'ANTHROPIC_API_KEY',
    [string]$Question = 'In one sentence: what should I check when net-client cannot reach net-server on port 22?',
    [switch]$SkipBuild
)
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$deploy = Join-Path $PSScriptRoot 'Deploy-Core.ps1'
$manifest = Join-Path $root 'core-manifest.yaml'
$step = 0

function Step([string]$Text) { $script:step++; Write-Host ''; Write-Host "[$script:step] $Text" -ForegroundColor Cyan }
function Pass([string]$Text) { Write-Host "    PASS  $Text" -ForegroundColor Green }
function Fail([string]$Text, [string]$Look) {
    Write-Host "    FAIL  $Text" -ForegroundColor Red
    if ($Look) { Write-Host "    Look at: $Look" -ForegroundColor Yellow }
    Write-Host ''
    Write-Host "  Stopped at step $script:step. Everything above it passed." -ForegroundColor Red
    exit 1
}
function Invoke-Deploy([string]$Action) {
    & $deploy -Action $Action | Out-Host
    return $LASTEXITCODE
}
function Invoke-InContainer([string]$Container, [string]$Python, [string[]]$EnvPairs = @()) {
    # Runs a Python snippet inside a container, fed on standard input so no quoting is lost.
    $a = @('exec', '-i'); foreach ($e in $EnvPairs) { $a += @('-e', $e) }; $a += @($Container, 'python3', '-')
    $ErrorActionPreference = 'Continue'
    $out = $Python | & docker @a 2>&1 | ForEach-Object { "$_" }
    $code = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    return [pscustomobject]@{ Code = $code; Out = ($out -join "`n") }
}

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) { Write-Host '  Docker was not found.' -ForegroundColor Red; exit 2 }
if (-not (Test-Path -LiteralPath $manifest)) { Write-Host "  No core-manifest.yaml in $root. Run Deploy-Core.ps1 -Action Init first." -ForegroundColor Red; exit 2 }

# ------------------------------------------------------------------
Step 'cosign is installed (it checks who signed the LiteLLM image)'
if (-not (Get-Command cosign -ErrorAction SilentlyContinue)) {
    $onWindows = ($PSVersionTable.PSVersion.Major -lt 6) -or $IsWindows
    if ($onWindows -and (Get-Command winget -ErrorAction SilentlyContinue)) {
        Write-Host '    cosign is missing. Installing it with winget ...'
        & winget install --id Sigstore.Cosign -e --accept-source-agreements --accept-package-agreements
        # winget changes PATH for new windows only; pick the change up here too.
        $env:Path = [Environment]::GetEnvironmentVariable('Path', 'Machine') + ';' + [Environment]::GetEnvironmentVariable('Path', 'User')
    }
}
if (-not (Get-Command cosign -ErrorAction SilentlyContinue) -and $env:LOCALAPPDATA) {
    # winget installs cosign as a "portable" program: this window may not have its folder on
    # PATH yet, and the file may keep its download name. Find it and use it directly.
    $wg = Join-Path $env:LOCALAPPDATA 'Microsoft\WinGet'
    $found = $null
    if (Test-Path -LiteralPath $wg) { $found = Get-ChildItem -LiteralPath $wg -Recurse -Filter 'cosign*.exe' -ErrorAction SilentlyContinue | Select-Object -First 1 }
    if ($found) { Set-Alias -Name cosign -Value $found.FullName -Scope Global; Write-Host "    using $($found.FullName)" }
}
if (Get-Command cosign -ErrorAction SilentlyContinue) { Pass 'cosign found' }
else { Fail 'cosign is not installed.' 'https://docs.sigstore.dev/cosign/system_config/installation/ . Install it, open a new window, run this again.' }

# ------------------------------------------------------------------
Step 'The manifest is current (answer Y if it asks to upgrade)'
$code = Invoke-Deploy 'Plan'
if ($code -ne 0) { Fail "Deploy-Core -Action Plan ended with code $code." 'the messages just above' }
$text = Get-Content -LiteralPath $manifest -Raw
if ($text -notmatch '(?m)^manifest_version:\s*(1[6-9]|[2-9]\d)\b') { Fail 'The manifest was not upgraded to version 16.' 'run it again and answer Y to the upgrade' }
Pass 'manifest is version 16 or newer'

# ------------------------------------------------------------------
Step 'A hosted model is listed in the manifest'
if ($text -match '(?m)^  hosted:\s*\[\]\s*$') {
    $entry = "  hosted:`n    - { name: $Name, model: '$Model', key: $Key, redact: true }"
    $nl = if ($text -match "`r`n") { "`r`n" } else { "`n" }
    $new = [regex]::Replace(($text -replace "`r`n", "`n"), '(?m)^  hosted:\s*\[\]\s*$', $entry)
    [IO.File]::WriteAllText($manifest, ($new -replace "`n", $nl), (New-Object System.Text.UTF8Encoding($false)))
    Pass "added '$Name' ($Model), redaction on"
} elseif ($text -match '(?m)^  hosted:\s*\n\s+- \{ name: ([a-z0-9._-]+)') {
    $Name = $Matches[1]
    Pass "already listed; testing with '$Name'"
} else { Fail 'Could not find models.hosted in the manifest.' 'core-manifest.defaults.yaml shows the section to copy' }

# ------------------------------------------------------------------
Step 'Gateway: pull LiteLLM, verify its signature, pin it, store the key'
$code = Invoke-Deploy 'Gateway'
if ($code -ne 0) { Fail "Deploy-Core -Action Gateway ended with code $code." 'the messages just above' }
$text = Get-Content -LiteralPath $manifest -Raw
if ($text -notmatch 'ghcr\.io/berriai/litellm@sha256:[0-9a-f]{64}') { Fail 'The LiteLLM image is not pinned by digest in the manifest.' 'the messages just above' }
$secrets = Join-Path (Join-Path $root 'secrets') 'gateway.env'
$stored = @()
if (Test-Path -LiteralPath $secrets) { $stored = @(Get-Content -LiteralPath $secrets | Where-Object { $_ -match '^[A-Z][A-Z0-9_]*=.+' -and $_ -notmatch '^LITELLM_MASTER_KEY=' }) }
if (-not $stored.Count) { Fail 'No provider API key was stored.' 'run this again and paste the key when asked' }
Pass 'image pinned by digest, signature verified, key stored'

# ------------------------------------------------------------------
Step 'Build and start Core'
if (-not $SkipBuild) {
    $code = Invoke-Deploy 'Build'
    if ($code -ne 0) { Fail "Deploy-Core -Action Build ended with code $code." 'the messages just above' }
}
$code = Invoke-Deploy 'Up'
if ($code -ne 0) { Fail "Deploy-Core -Action Up ended with code $code." 'the messages just above' }
Pass 'Core is up'

# ------------------------------------------------------------------
Step 'The gateway is running and the engine can reach it'
$health = "import urllib.request`nprint(urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=20).read().decode())"
$seen = ''; $ok = $false
foreach ($try in 1..24) {
    $state = (& docker inspect --format '{{.State.Status}} restarts={{.RestartCount}}' agt-white-egress 2>&1 | Out-String).Trim()
    $r = Invoke-InContainer 'core-orchestrator' $health
    $seen = $r.Out
    if ($r.Code -eq 0 -and $seen -match '"gateway":\s*"up"' -and $seen -match ('"name":\s*"' + [regex]::Escape($Name) + '"')) { $ok = $true; break }
    Write-Host "    waiting ($try/24): gateway container is $state"
    Start-Sleep -Seconds 5
}
if (-not $ok) {
    Write-Host '    Last 40 lines from the gateway:' -ForegroundColor Yellow
    $ErrorActionPreference = 'Continue'; & docker logs --tail 40 agt-white-egress 2>&1 | ForEach-Object { Write-Host "      $_" }; $ErrorActionPreference = 'Stop'
    Write-Host "    Engine health: $seen" -ForegroundColor Yellow
    Fail "The engine does not see hosted model '$Name' through the gateway." 'the gateway lines above ("Permission denied" or "Read-only file system" names a folder to add to its tmpfs list)'
}
Pass "gateway up; the engine lists '$Name' as a hosted model"

# ------------------------------------------------------------------
Step "One question to '$Name'"
$ask = @'
import json, os, urllib.request
body = json.dumps({"message": os.environ["Q"], "session": "gateway-test", "model": os.environ["M"]}).encode()
req = urllib.request.Request("http://127.0.0.1:8000/chat", data=body, headers={"Content-Type": "application/json"}, method="POST")
print(urllib.request.urlopen(req, timeout=180).read().decode())
'@
$r = Invoke-InContainer 'core-orchestrator' $ask @("Q=$Question", "M=$Name")
$reply = $null
try { $reply = $r.Out | ConvertFrom-Json } catch { $reply = $null }
if ($r.Code -ne 0 -or -not $reply) { Fail 'The engine did not return an answer.' "docker logs --tail 40 core-orchestrator   (got: $($r.Out))" }
Write-Host "    Asked:    $Question"
Write-Host "    Answer:   $($reply.reply)"
Write-Host "    Model:    $($reply.model)   hosted: $($reply.hosted)   redacted: $($reply.redacted)"
if (-not $reply.hosted -or $reply.model -ne $Name) { Fail 'The answer did not come from the hosted model.' "docker logs --tail 40 agt-white-egress   (a wrong API key or model id shows up there)" }
if ("$($reply.reply)" -match 'refused the request|did not answer|not available|unexpected response') { Fail 'The hosted model returned an error instead of an answer.' 'the Answer line above, and: docker logs --tail 40 agt-white-egress' }
Pass 'the hosted model answered'

# ------------------------------------------------------------------
Step 'The call is in the audit log'
$audit = @'
import glob
hits = [l for f in glob.glob("/audit/*.jsonl") for l in open(f, encoding="utf-8") if "model.hosted-call" in l]
print(len(hits)); print(hits[-1].strip()[:400] if hits else "")
'@
$r = Invoke-InContainer 'agt-white-audit' $audit
$lines = @($r.Out -split "`n")
if ($r.Code -ne 0 -or -not ($lines[0] -match '^\d+$') -or [int]$lines[0] -lt 1) { Fail 'No model.hosted-call entry in the audit log.' "docker logs --tail 40 agt-white-audit   (got: $($r.Out))" }
Write-Host "    $($lines[1])"
Pass "$($lines[0]) hosted call(s) recorded"

Write-Host ''
Write-Host '  All steps passed. The gateway works: open the console, Talk to Core, and pick the hosted model in the model menu.' -ForegroundColor Green
exit 0
