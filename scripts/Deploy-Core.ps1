<#
.SYNOPSIS
    Plans, builds, deploys, removes and reports on Core: its segments, its firewall,
    its demo network and its containers, all from one manifest.

.DESCRIPTION
    core-manifest.yaml is the only file you edit. This script:
      - builds it the first time by asking a few questions (Init), from core-manifest.defaults.yaml
      - checks it against the Framework Spec's rules (names, segments, addresses, the firewall,
        internet access, GPU, Docker socket, Red's profile, pinned images, memory budget)
      - generates .env, compose\core.compose.yaml and compose\fw-rules.v4 from it (never edit those)
      - builds Core's own images, creates its segments and starts whatever is enabled
      - sets the management console's login (Login; asked for at the first Up)
    Core is self-contained: its own segments, its own firewall (core-fw) and a small demo
    network (net-*) for the agents to watch. It uses nothing from any other project.

.PARAMETER Action
    Plan (default): check and generate files, run nothing.
    Build: build Core's own images (core-fw, net-server, net-client ...).
    Up: Plan, build any missing images, create segments, start enabled containers, reload firewall rules.
    Down: stop and remove Core's containers (never data; segments only with -RemoveNetworks).
    Status: segments, containers, firewall rules and routes.
    Init: build core-manifest.yaml by asking questions (also runs automatically if it's missing).
    Login: set or reset the console's user name and password (secrets\core-console.env).

.PARAMETER BuildRoot
    Core's build folder.

.PARAMETER ManifestPath
    The manifest you edit.

.PARAMETER DefaultsPath
    The defaults the first manifest is built from.

.PARAMETER EnvPath
    Generated environment file.

.PARAMETER ComposePath
    Generated Compose file.

.PARAMETER RulesPath
    Generated firewall rules (iptables-restore format), loaded by core-fw.

.PARAMETER HistoryPath
    Deploy history (one JSON line per Build, Up or Down). Relative paths sit under CORE_DATA_ROOT.

.PARAMETER Red
    With Up: also start the red profile (the attack emulator). Never started otherwise.

.PARAMETER RemoveNetworks
    With Down: also remove Core's segments, if nothing is attached to them.

.PARAMETER Force
    With Init: replace an existing core-manifest.yaml (the old one is kept as .bak). Not needed when
    the script moves to a new manifest version: an older manifest is upgraded in place, keeping your values.
    With Build: rebuild images that already exist.

.PARAMETER InstallMissing
    Install missing dependencies without asking.

.EXAMPLE
    .\scripts\Deploy-Core.ps1
    .\scripts\Deploy-Core.ps1 -Action Up
    .\scripts\Deploy-Core.ps1 -Action Login
    .\scripts\Deploy-Core.ps1 -Action Status
    .\scripts\Deploy-Core.ps1 -Action Down -RemoveNetworks

.NOTES
    Version:     0.4.2
    Status:      draft
    Changes:     changes-system
    Requires:    Windows PowerShell 5.1 or PowerShell 7; Docker Desktop (Compose v2) for Build,
                 Up, Down and Status; powershell-yaml module
    Author:      Jason R. McGinn
    Created:     2026-10-25
    Updated:     2026-12-03
    LastTested:  never
    Deployed:    none
#>
[CmdletBinding()]
param(
    # ================= SETTINGS: change these, or pass them on the command line =================
    [ValidateSet('Plan', 'Build', 'Up', 'Down', 'Status', 'Init', 'Login', 'PullModel', 'Gateway')]
    [string]$Action = 'Plan',
    [string]$Model = '',   # for -Action PullModel: the Ollama model to fetch into the models volume
    [ValidateRange(0, 65535)]
    [int]$Port = 0,        # the console's port on 127.0.0.1 (default 8080). Given once, it is saved in the manifest
    [string]$BuildRoot = (Split-Path $PSScriptRoot -Parent),
    [string]$ManifestPath = (Join-Path (Split-Path $PSScriptRoot -Parent) 'core-manifest.yaml'),
    [string]$DefaultsPath = (Join-Path (Split-Path $PSScriptRoot -Parent) 'core-manifest.defaults.yaml'),
    [string]$EnvPath = (Join-Path (Split-Path $PSScriptRoot -Parent) '.env'),
    [string]$ComposePath = (Join-Path (Split-Path $PSScriptRoot -Parent) 'compose\core.compose.yaml'),
    [string]$RulesPath = (Join-Path (Split-Path $PSScriptRoot -Parent) 'compose\fw-rules.v4'),
    [string]$HistoryPath = 'deploy-history.jsonl',
    [switch]$Red,
    [switch]$RemoveNetworks,
    [switch]$Force,
    [switch]$InstallMissing,
    [string]$GatewayVersion = '',   # for -Action Gateway: the LiteLLM version to pin, e.g. v1.108.23 (default: the one in the manifest)
    [switch]$AllowUnverified        # for -Action Gateway: carry on when cosign isn't installed (the signature is then NOT checked)
    # ============================================================================================
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

# ------------------------------------------------------------------
# Helpers
# ------------------------------------------------------------------
$script:Errors = New-Object System.Collections.Generic.List[string]
$script:Warns  = New-Object System.Collections.Generic.List[string]
function Add-Err([string]$m)  { $script:Errors.Add($m) }
function Add-Warn([string]$m) { $script:Warns.Add($m) }

function Write-Section([string]$Title) {
    Write-Host ''
    Write-Host ('=' * 70) -ForegroundColor Cyan
    Write-Host " $Title" -ForegroundColor Cyan
    Write-Host ('=' * 70) -ForegroundColor Cyan
}

function Confirm-Action([string]$Question, [string]$Title = 'Confirm') {
    if ($InstallMissing -and $Title -eq 'Dependency missing') { return $true }
    try {
        $choices = [System.Management.Automation.Host.ChoiceDescription[]]@('&Yes', '&No')
        return ($Host.UI.PromptForChoice($Title, $Question, $choices, 1) -eq 0)
    } catch { return $false }
}

function Read-Answer([string]$Question, [string]$Default, [scriptblock]$Check) {
    while ($true) {
        $prompt = $Question; if ($Default) { $prompt += " [$Default]" }
        $a = Read-Host $prompt
        if (-not $a) { $a = $Default }
        $a = "$a".Trim().Trim('"')
        $problem = $null; if ($Check) { $problem = & $Check $a }
        if (-not $problem) { return $a }
        Write-Host "    $problem" -ForegroundColor Yellow
    }
}

function ConvertTo-Hex([byte[]]$Bytes) { return (($Bytes | ForEach-Object { $_.ToString('x2') }) -join '') }
function Get-PasswordHash([string]$Password, [int]$Iterations = 600000) {
    # pbkdf2_sha256:<iterations>:<salt hex>:<hash hex>  (checked by core-console with hashlib.pbkdf2_hmac)
    $rng = New-Object Security.Cryptography.RNGCryptoServiceProvider
    $salt = New-Object byte[] 16; $rng.GetBytes($salt)
    $kdf = New-Object Security.Cryptography.Rfc2898DeriveBytes(([Text.Encoding]::UTF8.GetBytes($Password)), $salt, $Iterations, [Security.Cryptography.HashAlgorithmName]::SHA256)
    return "pbkdf2_sha256:${Iterations}:$(ConvertTo-Hex $salt):$(ConvertTo-Hex ($kdf.GetBytes(32)))"
}

# --- IPv4 helpers
function ConvertTo-IPInt([string]$Ip) {
    $b = ([Net.IPAddress]::Parse($Ip)).GetAddressBytes(); [array]::Reverse($b); return [BitConverter]::ToUInt32($b, 0)
}
function ConvertFrom-IPInt([uint32]$N) {
    $b = [BitConverter]::GetBytes($N); [array]::Reverse($b); return ([Net.IPAddress]$b).ToString()
}
function Get-Cidr([string]$Cidr) {
    if ($Cidr -notmatch '^(\d{1,3}(\.\d{1,3}){3})/(\d{1,2})$') { return $null }
    $prefix = [int]$Matches[3]; if ($prefix -gt 32) { return $null }
    try { $ip = ConvertTo-IPInt $Matches[1] } catch { return $null }
    $mask = [uint32]([Math]::Pow(2, 32) - [Math]::Pow(2, 32 - $prefix))
    return [pscustomobject]@{ Text = $Cidr; Net = [uint32]($ip -band $mask); Mask = $mask; Prefix = $prefix }
}
function Test-Overlap($A, $B) {
    $m = if ($A.Prefix -lt $B.Prefix) { $A.Mask } else { $B.Mask }
    return (($A.Net -band $m) -eq ($B.Net -band $m))
}
function Get-HostIp($C, [int]$HostNumber) { return (ConvertFrom-IPInt ([uint32]($C.Net + $HostNumber))) }

# --- Docker
function Test-Docker {
    if (-not (Get-Command docker -ErrorAction SilentlyContinue)) { return @('missing', 0) }
    $ErrorActionPreference = 'Continue'
    $mem = & docker info --format '{{.MemTotal}}' 2>$null
    if ($LASTEXITCODE -ne 0) { return @('stopped', 0) }
    & docker compose version 2>$null | Out-Null
    if ($LASTEXITCODE -ne 0) { return @('no-compose', [int64]$mem) }
    return @('running', [int64]$mem)
}
function Invoke-Docker([string[]]$DockerArgs, [switch]$Quiet) {
    $ErrorActionPreference = 'Continue'
    $out = & docker @DockerArgs 2>&1 | ForEach-Object { "$_" }
    $code = $LASTEXITCODE
    if (-not $Quiet -and $out) { $out | ForEach-Object { Write-Host "    $_" } }
    return [pscustomobject]@{ Code = $code; Out = ($out -join "`n") }
}
function Get-DockerfilePath([string]$Build) { return (Join-Path (Join-Path (Join-Path $BuildRoot 'images') $Build) 'Dockerfile') }
function ConvertTo-Bytes([string]$Mem) {
    if ($Mem -match '^(\d+)([mg])$') { $n = [int64]$Matches[1]; if ($Matches[2] -eq 'g') { return $n * 1GB } else { return $n * 1MB } }
    return $null
}

# ------------------------------------------------------------------
# Dependencies
# ------------------------------------------------------------------
Write-Section "Deploy-Core: $Action"
if (Get-Module -ListAvailable -Name powershell-yaml) {
    Write-Host '  powershell-yaml: found'
} else {
    Write-Host '  powershell-yaml: MISSING. Needed to read the manifest.' -ForegroundColor Yellow
    Write-Host '    Installs for your user only (no administrator rights needed), from the PowerShell Gallery.'
    if (Confirm-Action 'Install powershell-yaml for your user now?' 'Dependency missing') {
        try {
            [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
            if ($PSVersionTable.PSVersion.Major -lt 6 -and -not (Get-PackageProvider -ListAvailable -Name NuGet -ErrorAction SilentlyContinue)) {
                Install-PackageProvider -Name NuGet -MinimumVersion 2.8.5.201 -Scope CurrentUser -Force | Out-Null
            }
            Install-Module -Name powershell-yaml -Scope CurrentUser -Repository PSGallery -Force
        } catch { Write-Host "  Install failed: $($_.Exception.Message)" -ForegroundColor Red }
        if (-not (Get-Module -ListAvailable -Name powershell-yaml)) {
            Write-Host '  Install it by hand with: Install-Module powershell-yaml -Scope CurrentUser' -ForegroundColor Red; exit 2
        }
    } else {
        Write-Host '  Install it with: Install-Module powershell-yaml -Scope CurrentUser' -ForegroundColor Red; exit 2
    }
}
Import-Module powershell-yaml

# -Port: the console's port on this machine. Only the host side of the console's publish
# entry changes (127.0.0.1:<port>:8080); inside Core the console still listens on 8080.
function Set-ConsolePort([string]$Text, [int]$NewPort) {
    return [regex]::Replace($Text, "(publish:\s*\[\s*'127\.0\.0\.1:)\d+(:\d+'\s*\])", ('${1}' + $NewPort + '${2}'))
}

# ------------------------------------------------------------------
# Init: build the manifest by asking questions
# ------------------------------------------------------------------
function Invoke-Init {
    if (-not (Test-Path -LiteralPath $DefaultsPath)) { Write-Host "  Defaults file not found: $DefaultsPath" -ForegroundColor Red; exit 2 }
    if ((Test-Path -LiteralPath $ManifestPath) -and -not $Force) {
        Write-Host "  $ManifestPath already exists. Use -Force to replace it (the old one is kept as .bak)." -ForegroundColor Yellow; exit 1
    }
    $defaultsText = Get-Content -LiteralPath $DefaultsPath -Raw
    $reserved = @([regex]::Matches($defaultsText, '(?m)^\s+-\s+(\d+\.\d+\.\d+\.\d+/\d+)') | ForEach-Object { $_.Groups[1].Value })
    # Re-running Init: offer the current manifest's answers as the defaults
    $dData = Join-Path $BuildRoot 'data'; $dConfig = Join-Path $BuildRoot 'config'; $dBackups = 'none'; $dBlock = '10.50.0.0/16'; $dGpu = 'no'
    if (Test-Path -LiteralPath $ManifestPath) {
        try {
            $old = Get-Content -LiteralPath $ManifestPath -Raw | ConvertFrom-Yaml
            if ($old['paths']['CORE_DATA_ROOT']) { $dData = [string]$old['paths']['CORE_DATA_ROOT'] }
            if ($old['paths']['CORE_CONFIG_ROOT']) { $dConfig = [string]$old['paths']['CORE_CONFIG_ROOT'] }
            if ($old['paths']['BACKUPS_ROOT']) { $dBackups = [string]$old['paths']['BACKUPS_ROOT'] }
            if (@($old['containers'] | Where-Object { $_['gpu'] -eq $true }).Count) { $dGpu = 'yes' }
            $mg = @($old['networks'].Keys | Where-Object { $old['networks'][$_]['role'] -eq 'management' })
            if ($mg.Count) { $dBlock = (([string]$old['networks'][$mg[0]]['subnet']) -replace '^(\d+\.\d+)\..*$', '$1.0.0/16') }
            Write-Host '  Your current manifest''s answers are the defaults: press Enter to keep each one.' -ForegroundColor Cyan
        } catch { Write-Host '  (Could not read the current manifest for defaults; using the standard ones.)' -ForegroundColor Yellow }
    }
    Write-Section 'Set up core-manifest.yaml'
    Write-Host '  A few questions. Press Enter to accept the [default].'
    Write-Host '  Everything can be changed later in core-manifest.yaml.'
    Write-Host ''
    try {
        $data = Read-Answer '  1. Core data folder (all Core state and logs; backed up)' $dData { param($a) if (-not $a) { 'Required.' } }
        $config = Read-Answer '  2. Core config folder (policy, runbooks; in git)' $dConfig { param($a) if (-not $a) { 'Required.' } }
        $backups = Read-Answer '  3. Backups folder with backup-manifest.yaml (Enter "none" to skip)' $dBackups {
            param($a) if ($a -ne 'none' -and -not (Test-Path -LiteralPath (Join-Path $a 'backup-manifest.yaml'))) { "No backup-manifest.yaml in '$a'." } }
        $block = Read-Answer '  4. Address block for Core (a /16)' $dBlock {
            param($a) $c = Get-Cidr $a
            if (-not $c -or $c.Prefix -ne 16) { 'Use a /16, for example 10.50.0.0/16.' }
            elseif (@($reserved | Where-Object { Test-Overlap $c (Get-Cidr $_) }).Count) { "That overlaps a reserved range ($($reserved -join ', '))." } }
        $gpu = Read-Answer '  5. Use an NVIDIA GPU for the model runtime? yes or no (no = the model runs on the CPU)' $dGpu { param($a) if ($a -notmatch '^(y|yes|n|no)$') { 'Answer yes or no.' } }
    } catch {
        Write-Host '  No one is here to answer (non-interactive). Run Deploy-Core.ps1 -Action Init in a PowerShell window.' -ForegroundColor Red
        exit 2
    }
    $two = ($block -split '\.')[0..1] -join '.'
    Write-Host ''
    Write-Host '  Summary:' -ForegroundColor Cyan
    Write-Host "    Build folder:   $BuildRoot"
    Write-Host "    Core data:      $data"
    Write-Host "    Core config:    $config"
    Write-Host "    Backups:        $backups"
    Write-Host "    Model runtime:  $(if ($gpu -match '^y') { 'NVIDIA GPU' } else { 'CPU' })"
    Write-Host "    Segments:       core-mgmt $two.0.0/24, net-lan $two.10.0/24, net-dmz $two.20.0/24 (core-fw is .1 on each)"
    Write-Host "    Console:        http://127.0.0.1:$(if ($Port) { $Port } else { 8080 }) (core-front $two.250.0/24 carries only that port)"
    if (-not (Confirm-Action "Write $ManifestPath with these values?" 'Create manifest')) { Write-Host '  Nothing written.'; exit 1 }

    $values = @{
        '{{CORE_ROOT}}' = $BuildRoot; '{{CORE_DATA_ROOT}}' = $data; '{{CORE_CONFIG_ROOT}}' = $config
        '{{BACKUPS_ROOT}}' = $(if ($backups -eq 'none') { '' } else { $backups }); '{{BLOCK}}' = $two
        '{{GPU}}' = $(if ($gpu -match '^y') { 'true' } else { 'false' })
    }
    $text = $defaultsText
    foreach ($k in $values.Keys) { $text = $text.Replace($k, ($values[$k] -replace "'", "''")) }
    $text = $text -replace '(?m)^# Core manifest: DEFAULTS', '# Core manifest (built by Deploy-Core.ps1 Init; edit this file)'
    if ($Port) { $text = Set-ConsolePort $text $Port }
    if (Test-Path -LiteralPath $ManifestPath) { Copy-Item -LiteralPath $ManifestPath -Destination "$ManifestPath.bak" -Force }
    [IO.File]::WriteAllText($ManifestPath, $text, (New-Object System.Text.UTF8Encoding($false)))
    Write-Host "  Written: $ManifestPath" -ForegroundColor Green
}

function Invoke-PullModel {
    # Fetch an Ollama model into CORE_DATA_ROOT/models. core-mgmt has no internet, so a
    # throwaway Ollama container with network pulls into the shared models volume; core-models
    # then serves it with no run-time egress. Run anytime; if core-models is already up it will
    # see the new model on its next load.
    if (-not $Model) { Write-Host "  Pass the model to fetch, e.g. -Action PullModel -Model qwen2.5:3b" -ForegroundColor Red; exit 2 }
    $dataRoot = [string]$paths['CORE_DATA_ROOT']
    if (-not $dataRoot) { Write-Host '  CORE_DATA_ROOT is not set in the manifest.' -ForegroundColor Red; exit 2 }
    $modelsDir = Join-Path $dataRoot 'models'
    $cm = @($m['containers'] | Where-Object { $_['name'] -eq 'core-models' })
    if ($cm.Count -eq 0) { Write-Host '  core-models is not in the manifest.' -ForegroundColor Red; exit 2 }
    $image = [string]$cm[0]['image']
    if (-not $image -or $image -match '\[TBD\]') { Write-Host '  core-models has no pinned image yet (upgrade the manifest first).' -ForegroundColor Red; exit 2 }
    New-Item -ItemType Directory -Force -Path $modelsDir | Out-Null
    Write-Section "Pull model '$Model'"
    Write-Host "  Fetching into $modelsDir via a throwaway container (core-mgmt itself has no internet)."
    $name = 'core-model-puller'
    Invoke-Docker @('rm', '-f', $name) -Quiet | Out-Null
    $run = Invoke-Docker @('run', '-d', '--name', $name, '-v', "${modelsDir}:/root/.ollama", $image) -Quiet
    if ($run.Code -ne 0) { Write-Host "  Could not start the puller: $($run.Out)" -ForegroundColor Red; exit 1 }
    Start-Sleep -Seconds 4
    $pull = Invoke-Docker @('exec', $name, 'ollama', 'pull', $Model)
    $ok = ($pull.Code -eq 0)
    Invoke-Docker @('exec', $name, 'ollama', 'list') | Out-Null
    Invoke-Docker @('rm', '-f', $name) -Quiet | Out-Null
    if ($ok) {
        Write-Host "  Pulled '$Model'. core-models will serve it with no run-time internet." -ForegroundColor Green
        Write-Host "  Point the orchestrator engine at it with its model env when that engine lands." -ForegroundColor Green
        exit 0
    }
    Write-Host '  Pull failed. Check the model name and that this machine has internet for the fetch.' -ForegroundColor Red
    exit 1
}

if ($Action -eq 'Init') { Invoke-Init; exit 0 }
if (-not (Test-Path -LiteralPath $ManifestPath)) {
    Write-Host "  No manifest yet at $ManifestPath." -ForegroundColor Yellow
    if (Confirm-Action 'Set one up now by answering a few questions?' 'No manifest') { Invoke-Init } else {
        Write-Host '  Run .\scripts\Deploy-Core.ps1 -Action Init when ready.'; exit 2
    }
}

# ------------------------------------------------------------------
# Load and check the manifest (Framework Spec rules as code)
# ------------------------------------------------------------------
# ------------------------------------------------------------------
# Upgrade an older manifest in place: keep every value and edit, add only what's new
# ------------------------------------------------------------------
function Add-AfterLine([string]$Text, [string]$Pattern, [string]$Insert, [string]$What) {
    $mm = [regex]::Match($Text, $Pattern, 'Multiline')
    if (-not $mm.Success) { throw "can't find where to add $What" }
    $end = $mm.Index + $mm.Length
    return $Text.Substring(0, $end) + "`n" + $Insert.TrimEnd("`n") + $Text.Substring($end)
}
function Update-ManifestText([string]$Text, [string]$Defaults) {
    # v2 -> v3: the console, the docker proxy and the front segment. Returns the new text and a list of changes.
    $t = $Text -replace "`r`n", "`n"; $d = $Defaults -replace "`r`n", "`n"
    $changes = New-Object System.Collections.Generic.List[string]
    $sub = [regex]::Match($t, "(?m)^\s+core-mgmt:.*subnet:\s*'(\d+\.\d+)\.").Groups[1].Value
    if (-not $sub) { throw "can't find core-mgmt's subnet" }
    if ($t -notmatch '(?m)^\s+DOCKER_SOCKET:') {
        $t = Add-AfterLine $t '^  BACKUPS_ROOT:.*$' ([regex]::Match($d, '(?m)^  DOCKER_SOCKET:.*$').Value) 'paths.DOCKER_SOCKET'
        $changes.Add('paths:      DOCKER_SOCKET (/var/run/docker.sock; only core-dockerproxy mounts it)')
    }
    if ($t -notmatch '(?m)^\s+core-front:') {
        $front = [regex]::Match($d, '(?m)((?:^  #.*\n)*)^  core-front:.*$').Value.Replace('{{BLOCK}}', $sub)
        $t = Add-AfterLine $t '^  core-egress:.*$' $front 'the core-front segment'
        $changes.Add("networks:   core-front $sub.250.0/24 (front: the console's port to 127.0.0.1; no internet)")
    }
    if ($t -notmatch '(?m)^\s+console_container:') {
        $rl = [regex]::Match($d, '(?m)^  console_container:.*\n^  docker_proxy_container:.*$').Value
        $t = Add-AfterLine $t '^  firewall_container:.*$' $rl 'rules.console_container'
        $changes.Add('rules:      console_container: core-console, docker_proxy_container: core-dockerproxy')
    }
    if ($t -notmatch '(?m)^# env_file:') {
        $doc = [regex]::Match($d, '(?m)^# env_file:.*\n^# health:.*$').Value
        $t = Add-AfterLine $t '^# mounts: .*$' $doc 'the env_file and health notes'
    }
    if ($t -notmatch '(?m)^\s+- name: core-dockerproxy') {
        $cur = [regex]::Match($t, '(?ms)^  - name: core-console\n.*?(?=^  - name: |^  # ----|\z)')
        if (-not $cur.Success) { throw "can't find the core-console entry" }
        if ($cur.Value -match 'enabled:\s*true') { throw 'core-console is already enabled in your manifest, so it has been customised; upgrade it by hand' }
        $newBlock = [regex]::Match($d, '(?ms)^  # The management console.*?(?=^  - name: core-hermes)').Value
        if (-not $newBlock) { throw "can't find the console in the defaults" }
        $t = $t.Substring(0, $cur.Index) + $newBlock + $t.Substring($cur.Index + $cur.Length)
        $changes.Add('containers: core-console enabled (build core-console, 127.0.0.1:8080, login from secrets\core-console.env)')
        $changes.Add('containers: core-dockerproxy added and enabled (core-mgmt .15, read-only container status)')
    }
    # v3 -> v4: the first agent loop (core-mcp-logs + the Monitor) and the console's findings view.
    if ($t -match "(?ms)^  - name: core-mcp-logs\n(?:(?!^  - ).)*?enabled:\s*false" -and $t -match "(?ms)^  - name: core-mcp-logs\n(?:(?!^  - ).)*?\[TBD\]") {
        $cur = [regex]::Match($t, '(?ms)^(?:  # [^\n]*\n)?  - name: core-mcp-logs\n.*?(?=^  - name: |^  # ----|\z)')
        $new = [regex]::Match($d, '(?ms)^  # Log functions for Blue.*?\n  - name: core-mcp-logs\n.*?(?=^  - name: core-mcp-runbooks)').Value
        if ($cur.Success -and $new) {
            $t = $t.Substring(0, $cur.Index) + $new + $t.Substring($cur.Index + $cur.Length)
            $changes.Add('containers: core-mcp-logs enabled (build; read-only log functions Read-LogSlice, Get-NewEvents)')
        }
    }
    if ($t -match "(?m)^  - \{ name: agt-blue-monitor,[^\n]*\[TBD\]") {
        $new = [regex]::Match($d, "(?m)^  # Blue's Monitor:[^\n]*\n  - \{ name: agt-blue-monitor,[^\n]*\}").Value
        if ($new) {
            $t = [regex]::Replace($t, "(?m)^  - \{ name: agt-blue-monitor,[^\n]*\}", $new.Replace('$', '$$'))
            $changes.Add('containers: agt-blue-monitor enabled (build; reads fw.log via core-mcp-logs, raises findings)')
        }
    }
    if ($t -match '(?m)^  - name: core-console' -and $t -notmatch 'CORE_DATA_ROOT/findings:/core/findings:ro') {
        $t = [regex]::Replace($t, "('CORE_DATA_ROOT/logs:/core/logs:ro', )", "`$1'CORE_DATA_ROOT/findings:/core/findings:ro', ", 1)
        $changes.Add('containers: core-console now reads the findings store (CORE_DATA_ROOT/findings, read-only)')
    }
    # v4 -> v5: Triage (agt-blue-triage) and the console's incidents view.
    if ($t -match "(?m)^  - \{ name: agt-blue-triage,[^\n]*\[TBD\]") {
        $new = [regex]::Match($d, "(?m)^  # Blue's Triage:[^\n]*\n  - \{ name: agt-blue-triage,[^\n]*\}").Value
        if ($new) {
            $t = [regex]::Replace($t, "(?m)^  - \{ name: agt-blue-triage,[^\n]*\}", $new.Replace('$', '$$'))
            $changes.Add('containers: agt-blue-triage enabled (build; correlates findings by source, rates them, raises incidents)')
        }
    }
    if ($t -match '(?m)^  - name: core-console' -and $t -notmatch 'CORE_DATA_ROOT/incidents:/core/incidents:ro') {
        $t = [regex]::Replace($t, "('CORE_DATA_ROOT/findings:/core/findings:ro', )", "`$1'CORE_DATA_ROOT/incidents:/core/incidents:ro', ", 1)
        $changes.Add('containers: core-console now reads the incidents store (CORE_DATA_ROOT/incidents, read-only)')
    }
    # v5 -> v6: the Audit Logger (agt-white-audit) and the console's audit view.
    if ($t -match "(?m)^  - \{ name: agt-white-audit,[^\n]*\[TBD\]") {
        $new = [regex]::Match($d, "(?m)^  # White's Audit Logger:[^\n]*\n  - \{ name: agt-white-audit,[^\n]*\}").Value
        if ($new) {
            $t = [regex]::Replace($t, "(?m)^  - \{ name: agt-white-audit,[^\n]*\}", $new.Replace('$', '$$'))
            $changes.Add('containers: agt-white-audit enabled (build; sole writer of the hash-chained audit log, mirrors findings and incidents)')
        }
    }
    if ($t -match '(?m)^  - name: core-console' -and $t -notmatch 'CORE_DATA_ROOT/audit:/core/audit:ro') {
        $t = [regex]::Replace($t, "('CORE_DATA_ROOT/incidents:/core/incidents:ro', )", "`$1'CORE_DATA_ROOT/audit:/core/audit:ro', ", 1)
        $changes.Add('containers: core-console now reads the audit log (CORE_DATA_ROOT/audit, read-only)')
    }
    # v6 -> v7: the Remediation Proposer (agt-yellow-remediation), the proposals store,
    # and the console's / Audit Logger's view of it.
    if ($t -match "(?m)^  - \{ name: agt-yellow-remediation,[^\n]*\[TBD\]") {
        $new = [regex]::Match($d, "(?m)^  # Yellow's Remediation Proposer:[^\n]*\n  - \{ name: agt-yellow-remediation,[^\n]*\}").Value
        if ($new) {
            $t = [regex]::Replace($t, "(?m)^  - \{ name: agt-yellow-remediation,[^\n]*\}", $new.Replace('$', '$$'))
            $changes.Add('containers: agt-yellow-remediation enabled (build; proposes a fix with its undo for each high incident)')
        }
    }
    if ($t -match "(?m)^  - \{ name: agt-white-audit,[^\n]*/incidents:/incidents:ro" -and $t -notmatch "CORE_DATA_ROOT/proposals:/proposals:ro") {
        $t = [regex]::Replace($t, "('CORE_DATA_ROOT/incidents:/incidents:ro', )", "`$1'CORE_DATA_ROOT/proposals:/proposals:ro', ", 1)
        $changes.Add('containers: agt-white-audit now mirrors proposals into the audit log')
    }
    if ($t -match '(?m)^  - name: core-console' -and $t -notmatch 'CORE_DATA_ROOT/proposals:/core/proposals:ro') {
        $t = [regex]::Replace($t, "('CORE_DATA_ROOT/audit:/core/audit:ro', )", "`$1'CORE_DATA_ROOT/proposals:/core/proposals:ro', ", 1)
        $changes.Add('containers: core-console now reads the proposals store (CORE_DATA_ROOT/proposals, read-only)')
    }
    # v7 -> v8: White's Policy Checker (agt-white-policy), which gates a proposal
    # before the console will let you approve it.
    if ($t -match "(?m)^  - \{ name: agt-white-policy,[^\n]*\[TBD\]") {
        $new = [regex]::Match($d, "(?m)^  # White's Policy Checker:[^\n]*\n  - \{ name: agt-white-policy,[^\n]*\}").Value
        if ($new) {
            $t = [regex]::Replace($t, "(?m)^  - \{ name: agt-white-policy,[^\n]*\}", $new.Replace('$', '$$'))
            $changes.Add('containers: agt-white-policy enabled (build; gates a proposal: reversible, approved runbook, actionable)')
        }
    }
    # v8 -> v9: Red as the baseline watcher (agt-red-emulator, always on), the baseline
    # store, and the prober/monitor wiring.
    if ($t -notmatch '(?m)^\s+prober_container:') {
        $rl = [regex]::Match($d, '(?m)^  prober_container:.*\n^  monitor_container:.*$').Value
        if ($rl) {
            $t = Add-AfterLine $t '^  docker_proxy_container:.*$' $rl 'rules.prober_container'
            $changes.Add('rules:      prober_container: agt-red-emulator, monitor_container: agt-blue-monitor')
        }
    }
    if ($t -match "(?m)^  - \{ name: agt-red-emulator,[^\n]*\[TBD\]") {
        $new = [regex]::Match($d, "(?m)((?:^  # [^\n]*\n)+)  - \{ name: agt-red-emulator,[^\n]*\}").Value
        if ($new) {
            $t = [regex]::Replace($t, "(?m)(?:^  # [^\n]*\n)*^  - \{ name: agt-red-emulator,[^\n]*\}", $new.Replace('$', '$$'))
            $changes.Add('containers: agt-red-emulator enabled as the baseline watcher (build; always on, recon only)')
        }
    }
    if ($t -match '(?m)^  - name: core-console' -and $t -notmatch 'CORE_DATA_ROOT/baseline:/core/baseline:ro') {
        $t = [regex]::Replace($t, "('CORE_DATA_ROOT/proposals:/core/proposals:ro', )", "`$1'CORE_DATA_ROOT/baseline:/core/baseline:ro', ", 1)
        $changes.Add('containers: core-console now reads the baseline store (CORE_DATA_ROOT/baseline, read-only)')
    }
    # v9 -> v10: Yellow's Health Checker (agt-yellow-health), which connects to the
    # services the firewall allows it and raises a finding when one is down.
    if ($t -notmatch '(?m)^\s+health_container:') {
        $rl = [regex]::Match($d, '(?m)^  health_container:.*$').Value
        if ($rl) {
            $t = Add-AfterLine $t '^  monitor_container:.*$' $rl 'rules.health_container'
            $changes.Add('rules:      health_container: agt-yellow-health')
        }
    }
    if ($t -match "(?m)^  - \{ name: agt-yellow-health,[^\n]*\[TBD\]") {
        $new = [regex]::Match($d, "(?m)((?:^  # [^\n]*\n)+)  - \{ name: agt-yellow-health,[^\n]*\}").Value
        if ($new) {
            $t = [regex]::Replace($t, "(?m)(?:^  # [^\n]*\n)*^  - \{ name: agt-yellow-health,[^\n]*\}", $new.Replace('$', '$$'))
            $changes.Add('containers: agt-yellow-health enabled (build; checks the services its firewall rules allow, raises service-down findings)')
        }
    }
    # v10 -> v11: White's Decision Briefer (agt-white-briefer) and the console's view
    # of the briefs beside each proposal.
    if ($t -match "(?m)^  - \{ name: agt-white-briefer,[^\n]*\[TBD\]") {
        $new = [regex]::Match($d, "(?m)((?:^  # [^\n]*\n)+)  - \{ name: agt-white-briefer,[^\n]*\}").Value
        if ($new) {
            $t = [regex]::Replace($t, "(?m)(?:^  # [^\n]*\n)*^  - \{ name: agt-white-briefer,[^\n]*\}", $new.Replace('$', '$$'))
            $changes.Add('containers: agt-white-briefer enabled (build; one decision brief per proposal for the console)')
        }
    }
    if ($t -match '(?m)^  - name: core-console' -and $t -notmatch 'CORE_DATA_ROOT/briefs:/core/briefs:ro') {
        $t = [regex]::Replace($t, "('CORE_DATA_ROOT/proposals:/core/proposals:ro', )", "`$1'CORE_DATA_ROOT/briefs:/core/briefs:ro', ", 1)
        $changes.Add('containers: core-console now reads the briefs store (CORE_DATA_ROOT/briefs, read-only)')
    }
    # v11 -> v12: the orchestrator seam. A stub engine the console talks to over the
    # Orchestrator contract, named by orchestrator_container (point at Hermes later to
    # swap, with no other change). The console's CORE_ORCHESTRATOR env is injected at
    # generate time from that pointer, so no console entry edit is needed here.
    if ($t -notmatch '(?m)^\s+orchestrator_container:') {
        $rl = [regex]::Match($d, '(?m)^  orchestrator_container:.*$').Value
        if ($rl) {
            $t = Add-AfterLine $t '^  health_container:.*$' $rl 'rules.orchestrator_container'
            $changes.Add('rules:      orchestrator_container: core-orchestrator-stub')
        }
    }
    if ($t -notmatch '(?m)^\s+- name: core-orchestrator-stub') {
        $blk = [regex]::Match($d, '(?ms)^  # The orchestrator the console talks to.*?(?=^  - name: core-hermes)').Value
        $anchor = [regex]::Match($t, '(?m)^  - name: core-hermes')
        if ($blk -and $anchor.Success) {
            $t = $t.Substring(0, $anchor.Index) + $blk + $t.Substring($anchor.Index)
            $changes.Add('containers: core-orchestrator-stub added and enabled (core-mgmt .11, the orchestrator the console talks to)')
        }
    }
    # v12 -> v13: enable the model runtime (core-models, Ollama) on the GPU, pinned.
    # Models are fetched out-of-band (-Action PullModel) because core-mgmt has no internet.
    if ($t -match "(?ms)^  - name: core-models\n(?:    [^\n]*\n)*?    image: 'ollama/ollama:\[TBD\]'") {
        # Match the core-models block by its own indented fields (robust to the comments
        # around it), and replace it with the enabled, pinned block from the defaults.
        $cur = [regex]::Match($t, '(?ms)^(?:  # [^\n]*\n)*  - name: core-models\n(?:    [^\n]*\n)*')
        $new = [regex]::Match($d, '(?ms)^(?:  # [^\n]*\n)+  - name: core-models\n(?:    [^\n]*\n)*').Value.Replace('{{GPU}}', 'true')
        if ($cur.Success -and $new) {
            $t = $t.Substring(0, $cur.Index) + $new + $t.Substring($cur.Index + $cur.Length)
            $changes.Add('containers: core-models enabled (Ollama 0.40.11, GPU; fetch a model with -Action PullModel -Model <name>)')
        }
    }
    # v13 -> v14: our own orchestrator engine (core-orchestrator). Add it, retire the stub
    # to a disabled fallback, point orchestrator_container at the engine, and name the model.
    if ($t -notmatch '(?m)^  - name: core-orchestrator$') {
        $cur = [regex]::Match($t, '(?ms)^(?:  # [^\n]*\n)*  - name: core-orchestrator-stub\n(?:    [^\n]*\n)*')
        $new = [regex]::Match($d, '(?ms)^  # Core.s own orchestrator engine.*?  - name: core-orchestrator-stub\n(?:    [^\n]*\n)*').Value
        if ($cur.Success -and $new) {
            $t = $t.Substring(0, $cur.Index) + $new + $t.Substring($cur.Index + $cur.Length)
            $changes.Add('containers: core-orchestrator added and enabled (our own engine); core-orchestrator-stub kept as a disabled fallback')
        }
    }
    if ($t -match '(?m)^  orchestrator_container:\s*core-orchestrator-stub\b') {
        $t = [regex]::Replace($t, '(?m)^(  orchestrator_container:\s*)core-orchestrator-stub', '${1}core-orchestrator')
        $changes.Add('rules:      orchestrator_container now points at core-orchestrator (our engine)')
    }
    if ($t -notmatch '(?m)^\s+orchestrator_model:') {
        $rl = [regex]::Match($d, '(?m)^  orchestrator_model:.*$').Value
        if ($rl) {
            $t = Add-AfterLine $t '^  orchestrator_container:.*$' $rl 'rules.orchestrator_model'
            $changes.Add('rules:      orchestrator_model: qwen2.5:3b (the engine''s brain; swap here)')
        }
    }
    # v14 -> v15: give core-orchestrator read-only access to the state stores so its tools
    # can see live Core state (findings, incidents, proposals, baseline). Scoped to the
    # engine block's own mounts line (the stub keeps mounts: []).
    if ($t -match '(?ms)^  - name: core-orchestrator\n(?:    [^\n]*\n)*?    mounts: \[\]') {
        $mounts = "['CORE_DATA_ROOT/findings:/core/findings:ro', 'CORE_DATA_ROOT/incidents:/core/incidents:ro', 'CORE_DATA_ROOT/proposals:/core/proposals:ro', 'CORE_DATA_ROOT/baseline:/core/baseline:ro']"
        $t = [regex]::Replace($t, '(?ms)(^  - name: core-orchestrator\n(?:    [^\n]*\n)*?    mounts: )\[\]', "`${1}$mounts")
        $changes.Add('containers: core-orchestrator now reads the findings/incidents/proposals/baseline stores (read-only) for its tools')
    }
    # v15 -> v16: the model gateway (LiteLLM in the Egress Gatekeeper slot) and the list of
    # hosted models. All of it is off until -Action Gateway is run.
    if ($t -notmatch '(?m)^\s+gateway_container:') {
        $rl = [regex]::Match($d, '(?m)^  gateway_container:.*$').Value
        if ($rl) { $t = Add-AfterLine $t '^  orchestrator_model:.*$' $rl 'rules.gateway_container'; $changes.Add('rules:      gateway_container: agt-white-egress (the model gateway, off until -Action Gateway)') }
    }
    if ($t -notmatch '(?m)^models:') {
        $mb = [regex]::Match($d, '(?m)^# -{20,}\n# Hosted models(?:[^\n]*\n)+?models:\n(?:  [^\n]*\n?)+').Value
        if ($mb) { $t = Add-AfterLine $t '^  host_reserve_gb:.*$' ("`n" + $mb.TrimEnd("`n")) 'the models section'; $changes.Add('models:     hosted: [] (hosted models you choose to add; none by default)') }
    }
    if ($t -match "(?m)^  - \{ name: agt-white-egress,[^\n]*image: '\[TBD\]'[^\n]*$") {
        $gb = [regex]::Match($d, '(?m)^  # The model gateway[^\n]*\n(?:  #[^\n]*\n)*  - name: agt-white-egress\n(?:    [^\n]*\n?)+').Value
        if ($gb) {
            $t = [regex]::Replace($t, "(?m)^  - \{ name: agt-white-egress,[^\n]*image: '\[TBD\]'[^\n]*$", { param($x) $gb.TrimEnd("`n") })
            $changes.Add('containers: agt-white-egress is now the model gateway (LiteLLM, disabled until -Action Gateway)')
        }
    }
    if ($t -notmatch '(?m)^# command:') {
        $doc = [regex]::Match($d, '(?m)^# command:.*$').Value
        if ($doc -and $t -match '(?m)^# health:.*$') { $t = Add-AfterLine $t '^# health:.*$' $doc 'the command note' }
    }
    $t = [regex]::Replace($t, '(?m)^manifest_version:\s*(?:[2-9]|1[0-5])\b', 'manifest_version: 16')
    return [pscustomobject]@{ Text = $t; Changes = $changes }
}

$MANIFEST_VERSION = 16
$raw = Get-Content -LiteralPath $ManifestPath -Raw
$m = $raw | ConvertFrom-Yaml
$ver = [int]$m['manifest_version']
if ($ver -ge 2 -and $ver -lt $MANIFEST_VERSION) {
    Write-Section "Manifest upgrade (version $ver to $MANIFEST_VERSION)"
    Write-Host "  Your manifest is version $ver. This script uses version $MANIFEST_VERSION."
    Write-Host '  Every value and edit you have stays as it is. Only these are added:'
    try {
        $up = Update-ManifestText $raw (Get-Content -LiteralPath $DefaultsPath -Raw)
        $check = $up.Text | ConvertFrom-Yaml
        if ([int]$check['manifest_version'] -ne $MANIFEST_VERSION -or -not $check['rules']['console_container']) { throw 'the upgraded manifest did not check out' }
    } catch {
        Write-Host "  Can't upgrade it automatically: $($_.Exception.Message)." -ForegroundColor Red
        Write-Host "  Your manifest is unchanged. Add the version $MANIFEST_VERSION pieces by hand (see core-manifest.defaults.yaml), or rebuild it with -Action Init -Force." -ForegroundColor Red
        exit 2
    }
    if ($up.Changes.Count -eq 0) { Write-Host '    (nothing to add; just the version marker)' -ForegroundColor Cyan }
    $up.Changes | ForEach-Object { Write-Host "    + $_" -ForegroundColor Cyan }
    $bak = [IO.Path]::ChangeExtension($ManifestPath, ".v$ver.bak.yaml")
    if (-not (Confirm-Action "Upgrade core-manifest.yaml now? (the current one is kept as $(Split-Path $bak -Leaf))" 'Upgrade manifest')) {
        Write-Host '  Not upgraded. Nothing changed.'; exit 1
    }
    Copy-Item -LiteralPath $ManifestPath -Destination $bak -Force
    $nl = if ($raw -match "`r`n") { "`r`n" } else { "`n" }
    [IO.File]::WriteAllText($ManifestPath, ($up.Text -replace "`n", $nl), (New-Object System.Text.UTF8Encoding($false)))
    Write-Host "  Upgraded. Old version kept as $bak" -ForegroundColor Green
    $raw = Get-Content -LiteralPath $ManifestPath -Raw
    $m = $raw | ConvertFrom-Yaml
} elseif ($ver -ne $MANIFEST_VERSION) {
    Write-Host "  manifest_version is $ver; this script reads 2 to $MANIFEST_VERSION (older ones upgrade automatically). Rebuild it with -Action Init -Force." -ForegroundColor Red; exit 2
}
if ($Port) {
    $ported = Set-ConsolePort $raw $Port
    if ($ported -ne $raw) {
        [IO.File]::WriteAllText($ManifestPath, $ported, (New-Object System.Text.UTF8Encoding($false)))
        $raw = $ported; $m = $raw | ConvertFrom-Yaml
        Write-Host "  Console port set to $Port (saved in the manifest)." -ForegroundColor Green
    }
}
$project = [string]$m['project']['name']
$paths = $m['paths']; $naming = $m['naming']; $rules = $m['rules']; $fwDef = $m['firewall']; $imgDef = $m['images']
$fwName = [string]$rules['firewall_container']
$consoleName = [string]$rules['console_container']
$proxyName = [string]$rules['docker_proxy_container']
$proberName = if ($rules.Contains('prober_container')) { [string]$rules['prober_container'] } else { '' }
$monitorName = if ($rules.Contains('monitor_container')) { [string]$rules['monitor_container'] } else { '' }
$healthName = if ($rules.Contains('health_container')) { [string]$rules['health_container'] } else { '' }
$orchestratorName = if ($rules.Contains('orchestrator_container')) { [string]$rules['orchestrator_container'] } else { '' }
$orchestratorModel = if ($rules.Contains('orchestrator_model')) { [string]$rules['orchestrator_model'] } else { '' }
$modelsName = if ($rules.Contains('gpu_container')) { [string]$rules['gpu_container'] } else { '' }
$gatewayName = if ($rules.Contains('gateway_container')) { [string]$rules['gateway_container'] } else { '' }
$GATEWAY_PORT = 4000
$GATEWAY_REPO = 'ghcr.io/berriai/litellm'
# Who signs LiteLLM's releases (cosign keyless): -Action Gateway refuses an image not signed by this.
$GATEWAY_SIGNER = 'https://github.com/BerriAI/project-releaser/.github/workflows/release.yml@refs/heads/main'
$GATEWAY_ISSUER = 'https://token.actions.githubusercontent.com'
# Hosted models the manifest lists (models.hosted). Empty unless you add some.
$hostedModels = @()
if ($m.Contains('models') -and $m['models'] -and $m['models'].Contains('hosted') -and $m['models']['hosted']) {
    foreach ($hm in @($m['models']['hosted'])) {
        $hn = [string]$hm['name']; $hmod = [string]$hm['model']; $hk = [string]$hm['key']
        $hr = -not ($hm.Contains('redact') -and $hm['redact'] -eq $false)
        if ($hn -notmatch '^[a-z0-9][a-z0-9._-]{0,39}$') { Add-Err "models.hosted: name '$hn' must be lower-case letters, digits, dot, dash or underscore." ; continue }
        if ($hmod -notmatch '^[\w.-]+/[\w./:-]+$') { Add-Err "models.hosted ${hn}: model '$hmod' must look like provider/model-id (LiteLLM's form, e.g. anthropic/claude-sonnet-5-5)."; continue }
        if ($hk -notmatch '^[A-Z][A-Z0-9_]*$' -or $hk -eq 'LITELLM_MASTER_KEY') { Add-Err "models.hosted ${hn}: key '$hk' must be the NAME of a variable (e.g. ANTHROPIC_API_KEY), never the key itself."; continue }
        if (@($hostedModels | Where-Object { $_.Name -eq $hn }).Count) { Add-Err "models.hosted: '$hn' appears twice."; continue }
        $hostedModels += [pscustomobject]@{ Name = $hn; Model = $hmod; Key = $hk; Redact = $hr }
    }
}

if ($Action -eq 'PullModel') { Invoke-PullModel; exit 0 }

if ($raw -match '\{\{\w+\}\}') { Add-Err 'The manifest still has {{placeholders}}. Run -Action Init -Force, or fill them in.' }
foreach ($k in @('CORE_ROOT', 'CORE_DATA_ROOT', 'CORE_CONFIG_ROOT')) { if (-not $paths[$k]) { Add-Err "paths.$k is empty." } }

# Segments
$cidrs = @{}; $internal = @(); $mgmtNet = $null; $front = @{}
foreach ($n in @($m['networks'].Keys | Sort-Object)) {
    if ($n -notmatch $naming['network']) { Add-Err "Segment '$n' doesn't match the naming rule $($naming['network'])." }
    $def = $m['networks'][$n]
    if ($def['mode'] -eq 'routed') {
        $c = Get-Cidr ([string]$def['subnet'])
        if (-not $c -or $c.Prefix -ne 24) { Add-Err "Segment '$n': subnet '$($def['subnet'])' must be a /24." } else { $cidrs[$n] = $c; $internal += $n }
        if ($def['role'] -eq 'management') { if ($mgmtNet) { Add-Err 'Only one management segment is allowed.' } else { $mgmtNet = $n } }
        elseif ($def['role'] -ne 'managed') { Add-Err "Segment '$n': role must be management or managed." }
        if ($def['role'] -eq 'management' -and $n -notlike 'core-*') { Add-Err "Segment '$n': the management segment is named core-<segment>." }
        if ($def['role'] -eq 'managed' -and $n -notlike 'net-*') { Add-Err "Segment '$n': managed segments are named net-<segment>." }
    } elseif ($def['mode'] -eq 'nat' -and $def['role'] -eq 'front') {
        if ($def['internet'] -eq $true) { Add-Err "Segment '$n': the front segment carries the console's port only; it never has internet (internet: false)." }
        if ($n -notlike 'core-*') { Add-Err "Segment '$n': the front segment is named core-<segment>." }
        $c = Get-Cidr ([string]$def['subnet'])
        if (-not $c -or $c.Prefix -ne 24) { Add-Err "Segment '$n': subnet '$($def['subnet'])' must be a /24." } else { $front[$n] = $c }
    } elseif ($def['mode'] -eq 'nat') {
        if ($def['internet'] -ne $true) { Add-Err "Segment '$n': nat segments are for internet access (internet: true), or role: front." }
    } else { Add-Err "Segment '$n': mode must be routed or nat." }
}
if (-not $mgmtNet) { Add-Err 'There must be one management segment (role: management).' }
$all = @()
foreach ($k in $cidrs.Keys) { $all += [pscustomobject]@{ Name = $k; C = $cidrs[$k] } }
foreach ($k in $front.Keys) { $all += [pscustomobject]@{ Name = $k; C = $front[$k] } }
foreach ($r in @($m['reserved_ranges'])) { $all += [pscustomobject]@{ Name = "reserved $r"; C = (Get-Cidr ([string]$r)) } }
for ($i = 0; $i -lt $all.Count; $i++) { for ($k = $i + 1; $k -lt $all.Count; $k++) {
    if (Test-Overlap $all[$i].C $all[$k].C) { Add-Err "Subnets overlap: $($all[$i].Name) and $($all[$k].Name)." }
} }

# Containers
$names = @{}; $used = @{}; $plan = @()
$memEnabled = [int64]0; $memAll = [int64]0
foreach ($c in @($m['containers'])) {
    $name = [string]$c['name']; $kind = [string]$c['kind']
    if ($names.ContainsKey($name)) { Add-Err "Container '$name' appears twice." }; $names[$name] = $true
    if (@('agent', 'core', 'mcp', 'managed') -notcontains $kind) { Add-Err "${name}: kind must be agent, core, mcp or managed." }
    elseif ($name -notmatch $naming[$kind]) { Add-Err "${name}: doesn't match the $kind naming rule $($naming[$kind])." }
    if ($kind -eq 'core' -and $name -match $naming['mcp']) { Add-Err "${name}: looks like an MCP server; set kind: mcp." }
    $team = if ($c.ContainsKey('team')) { [string]$c['team'] } else { '' }
    if ($kind -eq 'agent' -and $name -notmatch "^agt-$team-") { Add-Err "${name}: team '$team' doesn't match the name." }
    # Red may run always-on (core) as a recon/baseline watcher, or opt-in (red) for an
    # offensive exercise. Every other team runs in the core profile.
    $okProfiles = if ($team -eq 'red') { @('core', 'red') } else { @('core') }
    if ($okProfiles -notcontains [string]$c['profile']) { Add-Err "${name}: profile must be $(($okProfiles | ForEach-Object { "'$_'" }) -join ' or ')." }

    $bytes = ConvertTo-Bytes ([string]$c['memory'])
    if ($null -eq $bytes) { Add-Err "${name}: memory '$($c['memory'])' must look like 256m or 2g." } else { $memAll += $bytes; if ($c['enabled'] -eq $true) { $memEnabled += $bytes } }
    if ($c.ContainsKey('gpu') -and $c['gpu'] -eq $true -and $name -ne $rules['gpu_container']) { Add-Err "${name}: only $($rules['gpu_container']) may use the GPU." }

    $ips = [ordered]@{}; $onInternal = @()
    foreach ($nk in @($c['networks'].Keys | Sort-Object)) {
        if (-not $m['networks'].Contains($nk)) { Add-Err "${name}: unknown segment '$nk'."; continue }
        $nd = $m['networks'][$nk]
        if ($nd['internet'] -eq $true) {
            if ($name -ne $rules['egress_container']) { Add-Err "${name}: only $($rules['egress_container']) may join an internet segment ($nk)." }
            $ips[$nk] = ''; continue
        }
        if ($front.ContainsKey($nk)) {
            if ($name -ne $consoleName) { Add-Err "${name}: only $consoleName may join the front segment ($nk)." }
            $hostNum = [int]$c['networks'][$nk]
            if ($hostNum -lt 2 -or $hostNum -gt 254) { Add-Err "${name}: host number $hostNum on $nk must be 2 to 254 (.1 is Docker's gateway)."; continue }
            $ip = Get-HostIp $front[$nk] $hostNum
            if ($used.ContainsKey($ip)) { Add-Err "${name}: address $ip is also used by $($used[$ip])." } else { $used[$ip] = $name }
            $ips[$nk] = $ip; continue
        }
        $onInternal += $nk
        $role = [string]$nd['role']
        if ($name -ne $fwName) {
            if ($kind -eq 'managed' -or $team -eq 'red') { if ($role -ne 'managed') { Add-Err "${name}: $(if ($team -eq 'red') { 'Red' } else { 'managed hosts' }) belong on managed segments, not $nk." } }
            elseif ($role -ne 'management') { Add-Err "${name}: Core containers belong on $mgmtNet, not $nk (only $fwName crosses segments)." }
        }
        $hostNum = [int]$c['networks'][$nk]
        $min = if ($name -eq $fwName) { 1 } else { 2 }
        if ($hostNum -lt $min -or $hostNum -gt 253) { Add-Err "${name}: host number $hostNum on $nk must be $min to 253 (.1 is $fwName, .254 is Docker's gateway)."; continue }
        if ($name -eq $fwName -and $hostNum -ne 1) { Add-Err "${name}: the firewall must be .1 on every segment ($nk)." }
        if (-not $cidrs.ContainsKey($nk)) { continue }
        $ip = Get-HostIp $cidrs[$nk] $hostNum
        if ($used.ContainsKey($ip)) { Add-Err "${name}: address $ip is also used by $($used[$ip])." } else { $used[$ip] = $name }
        $ips[$nk] = $ip
    }
    if ($name -eq $fwName) {
        foreach ($n in $internal) { if ($onInternal -notcontains $n) { Add-Err "${name}: the firewall must be on every internal segment (missing $n)." } }
    } elseif ($onInternal.Count -gt 1) { Add-Err "${name}: only $fwName may sit on more than one internal segment." }

    $vols = @()
    foreach ($mt in @($c['mounts'])) {
        if (-not $mt) { continue }
        if ("$mt" -match 'docker\.sock|^DOCKER_SOCKET') {
            if ($name -ne $proxyName) { Add-Err "${name}: mounts the Docker socket. Only $proxyName may, for a read-only view."; continue }
            if ("$mt" -notmatch '^DOCKER_SOCKET:/var/run/docker\.sock:ro$') { Add-Err "${name}: mount the socket exactly as 'DOCKER_SOCKET:/var/run/docker.sock:ro'."; continue }
        }
        if ("$mt" -notmatch '^([A-Z_]+)(/[^:]*)?:(/[^:]+)(:ro)?$') { Add-Err "${name}: mount '$mt' must look like VARIABLE/sub:/target[:ro]."; continue }
        $var = $Matches[1]; $sub = $Matches[2]; $target = $Matches[3]; $ro = $Matches[4]
        if (-not $paths.Contains($var)) { Add-Err "${name}: mount uses unknown path variable $var."; continue }
        if (-not $paths[$var]) { if ($c['enabled'] -eq $true) { Add-Err "${name}: mounts $var, which is empty in paths." } else { Add-Warn "${name}: mounts $var, which is empty (fine while disabled)." }; continue }
        $vols += [pscustomobject]@{ Var = $var; Sub = [string]$sub; Target = $target; Ro = [bool]$ro }
    }

    $envFile = $null
    if ($c.ContainsKey('env_file') -and $c['env_file']) {
        if ("$($c['env_file'])" -notmatch '^([A-Z_]+)(/[^:]+)$' -or -not $paths.Contains($Matches[1])) { Add-Err "${name}: env_file '$($c['env_file'])' must look like VARIABLE/sub (a known path variable)." }
        else { $envFile = [pscustomobject]@{ Var = $Matches[1]; Sub = $Matches[2]; Host = [IO.Path]::Combine([string]$paths[$Matches[1]], $Matches[2].TrimStart('/')) } }
    }
    $health = if ($c.ContainsKey('health') -and $c['health']) { [string]$c['health'] } else { '' }
    if ($health -and $health -notmatch '^http://127\.0\.0\.1:\d+/[\w/.-]*$') { Add-Err "${name}: health '$health' must be http://127.0.0.1:<port>/<path> (checked inside the container)." }

    $command = @(if ($c.ContainsKey('command') -and $c['command']) { @($c['command']) | ForEach-Object { [string]$_ } })
    foreach ($cw in $command) { if ($cw -notmatch '^[\w./:=@-]+$') { Add-Err "${name}: command part '$cw' may only hold letters, digits and . / : = @ _ -" } }
    $image = [string]$c['image']
    if ($c['enabled'] -eq $true -and ($image -match 'TBD|:latest$' -or $image -notmatch '(:[\w][\w.-]*|@sha256:[0-9a-f]{64})$')) {
        Add-Err "${name}: is enabled but its image '$image' isn't pinned to a version or digest."
    }
    $build = if ($c.ContainsKey('build')) { [string]$c['build'] } else { '' }
    if ($build -and -not (Test-Path -LiteralPath (Get-DockerfilePath $build))) { Add-Err "${name}: build '$build' has no images\$build\Dockerfile." }
    if ($build -and $image -notlike "$($imgDef['prefix'])/*") { Add-Err "${name}: Core-built images are tagged $($imgDef['prefix'])/<name>:<version>." }

    $plan += [pscustomobject]@{ Name = $name; Kind = $kind; Team = $team; Enabled = ($c['enabled'] -eq $true); Image = $image; Build = $build
        Memory = [string]$c['memory']; Profile = [string]$c['profile']; Ips = $ips; Vols = $vols
        Gpu = ($c.ContainsKey('gpu') -and $c['gpu'] -eq $true); CapAdd = @(if ($c.ContainsKey('cap_add')) { @($c['cap_add']) })
        Publish = @(if ($c.ContainsKey('publish')) { @($c['publish']) }); EnvFile = $envFile; Health = $health
        Sysctls = $(if ($c.ContainsKey('sysctls')) { $c['sysctls'] } else { $null })
        Tmpfs = @(if ($c.ContainsKey('tmpfs')) { @($c['tmpfs']) } else { '/tmp' })
        Command = $command; Routes = @() }
}
foreach ($p in $plan) {
    foreach ($pub in $p.Publish) { if ("$pub" -notmatch '^127\.0\.0\.1:\d+:\d+$') { Add-Err "$($p.Name): publishes '$pub'. Core publishes only on 127.0.0.1 (127.0.0.1:<host port>:<container port>)." } }
    if ($p.Publish.Count -and $p.Name -ne $consoleName) { Add-Err "$($p.Name): only $consoleName publishes a port." }
    if ($p.Publish.Count -and -not @($p.Ips.Keys | Where-Object { $front.ContainsKey($_) }).Count) { Add-Err "$($p.Name): publishes a port, so it needs the front segment (a routed segment can't publish)." }
}
# The console's start-up removes its default route (its front leg is only for the port), then
# drops to user 10001 with no capabilities. These three rights are for that, and nothing else.
$consoleCaps = @('NET_ADMIN', 'SETGID', 'SETUID')
foreach ($p in @($plan | Where-Object { $_.Name -eq $consoleName })) {
    $extra = @($p.CapAdd | Where-Object { $consoleCaps -notcontains $_ })
    if ($extra.Count) { Add-Err "${consoleName}: cap_add $($extra -join ', ') isn't allowed (it gets only $($consoleCaps -join ', ') for its start-up)." }
    $p.CapAdd = $consoleCaps
}
# The Health Checker, like the console, starts as root to add its route via core-fw
# (NET_ADMIN), then drops to user 10070 with no capabilities (SETUID, SETGID for that
# one drop). Its own checks are plain TCP connects, which need nothing.
$healthCaps = @('NET_ADMIN', 'SETGID', 'SETUID')
foreach ($p in @($plan | Where-Object { $healthName -and $_.Name -eq $healthName })) {
    $extra = @($p.CapAdd | Where-Object { $healthCaps -notcontains $_ })
    if ($extra.Count) { Add-Err "${healthName}: cap_add $($extra -join ', ') isn't allowed (it gets only $($healthCaps -join ', ') for its start-up)." }
    $p.CapAdd = $healthCaps
}
$console = @($plan | Where-Object { $_.Name -eq $consoleName -and $_.Enabled })
if (-not $names.ContainsKey($fwName)) { Add-Err "The firewall container $fwName isn't in the manifest." }
$fw = @($plan | Where-Object { $_.Name -eq $fwName })

# Firewall policy: resolve each rule's ends to addresses
function Resolve-End([string]$End) {
    if ($cidrs.ContainsKey($End)) { return [pscustomobject]@{ Addr = $cidrs[$End].Text; Seg = $End; Container = $null } }
    $p = @($plan | Where-Object { $_.Name -eq $End })
    if ($p.Count -eq 0) { return $null }
    $seg = @($p[0].Ips.Keys | Where-Object { $p[0].Ips[$_] })
    if ($seg.Count -ne 1) { return $null }
    return [pscustomobject]@{ Addr = [string]$p[0].Ips[$seg[0]]; Seg = $seg[0]; Container = $p[0].Name }
}
$allow = @()
foreach ($rule in @($fwDef['allow'])) {
    $from = Resolve-End ([string]$rule['from']); $to = Resolve-End ([string]$rule['to']); $proto = [string]$rule['protocol']
    $label = "$($rule['from']) -> $($rule['to'])"
    if (-not $from) { Add-Err "Firewall rule ${label}: '$($rule['from'])' is not a segment or a container with one address."; continue }
    if (-not $to) { Add-Err "Firewall rule ${label}: '$($rule['to'])' is not a segment or a container with one address."; continue }
    if ($from.Seg -eq $to.Seg) { Add-Warn "Firewall rule ${label}: both ends are on $($from.Seg), so it never crosses $fwName." }
    if (@('tcp', 'udp', 'icmp') -notcontains $proto) { Add-Err "Firewall rule ${label}: protocol must be tcp, udp or icmp."; continue }
    $ports = @()
    if ($proto -ne 'icmp') {
        $ports = @($rule['ports'] | ForEach-Object { [int]$_ })
        if ($ports.Count -eq 0 -or @($ports | Where-Object { $_ -lt 1 -or $_ -gt 65535 }).Count) { Add-Err "Firewall rule ${label}: ports must be 1 to 65535."; continue }
    }
    if ($to.Seg -eq $mgmtNet) { Add-Warn "Firewall rule ${label}: allows traffic INTO the management segment. Make sure that's intended." }
    $why = if ($rule.ContainsKey('why')) { [string]$rule['why'] } else { '' }
    $allow += [pscustomobject]@{ Label = $label; From = $from; To = $to; Proto = $proto; Ports = $ports; Why = $why }
}

# Routes (CORE_ROUTES): managed hosts reach the other internal segments via core-fw;
# Core containers named as a rule's source reach their targets' segments via core-fw.
foreach ($p in $plan) {
    if ($p.Name -eq $fwName -or $fw.Count -eq 0) { continue }
    $seg = @($p.Ips.Keys | Where-Object { $p.Ips[$_] -and $cidrs.ContainsKey($_) })
    if ($seg.Count -ne 1) { continue }
    if (-not $fw[0].Ips.Contains($seg[0])) { continue }
    $via = [string]$fw[0].Ips[$seg[0]]
    $targets = @()
    if ($m['networks'][$seg[0]]['role'] -eq 'managed') { $targets = @($internal | Where-Object { $_ -ne $seg[0] }) }
    else { $targets = @($allow | Where-Object { $_.From.Container -eq $p.Name -and $_.To.Seg -ne $seg[0] } | ForEach-Object { $_.To.Seg } | Select-Object -Unique) }
    $p.Routes = @($targets | Sort-Object | ForEach-Object { "$($cidrs[$_].Text) via $via" })
}
foreach ($p in $plan) {
    $needsRoute = ($p.Routes.Count -gt 0)
    $hasAdmin = ($p.CapAdd -contains 'NET_ADMIN')
    if ($p.Name -eq $fwName) { if (-not $hasAdmin) { Add-Err "${fwName}: needs NET_ADMIN to manage its rules." }; continue }
    if ($p.Name -eq $consoleName) { continue }
    if ($hasAdmin -and -not $needsRoute) { Add-Err "$($p.Name): NET_ADMIN is only for the firewall and containers that need routes via it." }
    if ($needsRoute -and -not $hasAdmin) { Add-Err "$($p.Name): needs NET_ADMIN to add its routes via $fwName at start-up." }
}

# Memory budget
$docker = Test-Docker; $dockerState = $docker[0]; $dockerMem = [int64]$docker[1]
$reserve = [int64]([double]$rules['host_reserve_gb'] * 1GB)
if ($dockerMem -gt 0) {
    if ($memEnabled + $reserve -gt $dockerMem) { Add-Err ("Enabled containers need {0:N1} GB plus {1:N1} GB reserve, but Docker has {2:N1} GB. Raise Docker's memory (.wslconfig) or lower limits." -f ($memEnabled / 1GB), ($reserve / 1GB), ($dockerMem / 1GB)) }
    if ($memAll + $reserve -gt $dockerMem) { Add-Warn ("All planned containers would need {0:N1} GB plus reserve; Docker has {1:N1} GB. Plan .wslconfig before enabling everything." -f ($memAll / 1GB), ($dockerMem / 1GB)) }
}

# ------------------------------------------------------------------
# Generate .env, the Compose file and the firewall rules
# ------------------------------------------------------------------
function ConvertTo-PosixPath([string]$P) { return ($P -replace '\\', '/').TrimEnd('/') }
$stamp = '# GENERATED by Deploy-Core.ps1 from core-manifest.yaml. Do not edit: change the manifest and run Plan.'

$envLines = @($stamp, "COMPOSE_PROJECT_NAME=$project")
foreach ($k in @($paths.Keys | Sort-Object)) { $envLines += "$k=$(ConvertTo-PosixPath ([string]$paths[$k]))" }

$enabled = @($plan | Where-Object { $_.Enabled })
# The model gateway: running only when its container is enabled; used only when hosted models are listed.
$gatewayPlan = @($plan | Where-Object { $gatewayName -and $_.Name -eq $gatewayName })
$gatewayEnabled = [bool]($gatewayPlan.Count -and $gatewayPlan[0].Enabled -and $gatewayPlan[0].EnvFile)
$gatewayOn = [bool]($gatewayEnabled -and $hostedModels.Count)
$gatewayClientRef = ''; $gatewayClientHost = ''
if ($gatewayPlan.Count -and $gatewayPlan[0].EnvFile) {
    $gsub = $gatewayPlan[0].EnvFile.Sub; $gdir = $gsub.Substring(0, $gsub.LastIndexOf('/'))
    $gatewayClientRef = "`${$($gatewayPlan[0].EnvFile.Var)}$gdir/gateway-client.env"
    $gatewayClientHost = Join-Path (Split-Path $gatewayPlan[0].EnvFile.Host -Parent) 'gateway-client.env'
}
if ($gatewayPlan.Count -and $gatewayPlan[0].Enabled -and -not $hostedModels.Count) { Add-Warn "$gatewayName is enabled but models.hosted is empty: the gateway will run with nothing to serve." }
$y = New-Object System.Collections.Generic.List[string]
$y.Add($stamp); $y.Add("name: $project"); $y.Add('')
$y.Add('networks:   # created by Deploy-Core.ps1, joined here')
foreach ($n in @($m['networks'].Keys | Sort-Object)) { $y.Add("  ${n}: { external: true, name: $n }") }
$y.Add('')
if ($enabled.Count -eq 0) { $y.Add('services: {}   # nothing enabled yet') } else { $y.Add('services:') }
foreach ($p in $enabled) {
    $locked = ($p.Kind -ne 'managed')
    $y.Add("  $($p.Name):")
    $y.Add("    image: $($p.Image)")
    $y.Add("    container_name: $($p.Name)")
    $y.Add("    hostname: $($p.Name)")
    $y.Add('    init: true')
    $y.Add("    profiles: [$($p.Profile)]")
    $y.Add("    restart: $(if ($p.Profile -eq 'red') { '"no"' } else { 'unless-stopped' })")
    $y.Add("    mem_limit: $($p.Memory)")
    $y.Add('    security_opt: ["no-new-privileges:true"]')
    if ($locked) {
        $y.Add('    read_only: true')
        $y.Add("    tmpfs: [$($p.Tmpfs -join ', ')]")
        $y.Add('    cap_drop: [ALL]')
    }
    if ($p.Command.Count) { $y.Add("    command: [$(($p.Command | ForEach-Object { "'$_'" }) -join ', ')]") }
    if ($p.CapAdd.Count) { $y.Add("    cap_add: [$($p.CapAdd -join ', ')]") }
    if ($p.Sysctls) { $y.Add('    sysctls:'); foreach ($sk in @($p.Sysctls.Keys | Sort-Object)) { $y.Add("      ${sk}: $($p.Sysctls[$sk])") } }
    $env2 = [ordered]@{}
    if ($p.Routes.Count) { $env2['CORE_ROUTES'] = ($p.Routes -join ';') }
    if ($proberName -and $p.Name -eq $proberName) {
        # Red watches the managed hosts: give it their name=ip list.
        $tg = @($plan | Where-Object { $_.Kind -eq 'managed' -and $_.Enabled } | ForEach-Object { "$($_.Name)=$(@($_.Ips.Values | Where-Object { $_ })[0])" })
        if ($tg.Count) { $env2['RED_TARGETS'] = ($tg -join ';') }
    }
    if ($monitorName -and $p.Name -eq $monitorName -and $proberName) {
        # The Monitor treats Red's address as a known prober (not a scan).
        $pr = @($plan | Where-Object { $_.Name -eq $proberName })
        if ($pr.Count) { $pip = @($pr[0].Ips.Values | Where-Object { $_ })[0]; if ($pip) { $env2['KNOWN_PROBERS'] = $pip } }
    }
    if ($orchestratorName -and $p.Name -eq $consoleName) {
        # The console talks to whatever engine orchestrator_container names, over the
        # Orchestrator contract. Swapping the engine is this one pointer, not console code.
        $env2['CORE_ORCHESTRATOR'] = "http://${orchestratorName}:8000"
    }
    if ($orchestratorName -and $p.Name -eq $orchestratorName) {
        # The engine's brain: where the model runtime is and which model to use. Swapping
        # the model is rules.orchestrator_model here, no rebuild.
        if ($modelsName) { $env2['CORE_MODELS'] = "http://${modelsName}:11434" }
        if ($orchestratorModel) { $env2['ORCHESTRATOR_MODEL'] = $orchestratorModel }
        if ($gatewayOn) {
            # Hosted models go through the gateway and nowhere else. The local model is
            # still asked directly, so it works whether or not the gateway is up.
            $env2['CORE_GATEWAY'] = "http://${gatewayName}:$GATEWAY_PORT"
            $env2['MODEL_BACKENDS'] = '{' + (($hostedModels | ForEach-Object { '\"' + $_.Name + '\": {\"hosted\": true, \"redact\": ' + $(if ($_.Redact) { 'true' } else { 'false' }) + '}' }) -join ', ') + '}'
        }
    }
    if ($gatewayOn -and $p.Name -eq $gatewayName) {
        # LiteLLM writes small caches under the home folder; the file system is read-only, so point it at /tmp.
        # (LiteLLM's own read-only guidance: every folder it writes to is named here. The admin UI is not used.)
        $env2['HOME'] = '/tmp'; $env2['XDG_CACHE_HOME'] = '/tmp/cache'; $env2['PRISMA_BINARY_CACHE_DIR'] = '/tmp/prisma'
        $env2['LITELLM_NON_ROOT'] = 'true'; $env2['LITELLM_MIGRATION_DIR'] = '/tmp/migrations'
        $env2['LITELLM_UI_PATH'] = '/tmp/ui'; $env2['LITELLM_ASSETS_PATH'] = '/tmp/assets'; $env2['LITELLM_TELEMETRY'] = 'False'
    }
    if ($healthName -and $p.Name -eq $healthName) {
        # The Health Checker probes exactly what the firewall allows it: one check per
        # allowed tcp port, and a ping per allowed icmp rule (ping is not run in v1).
        $hc = @()
        foreach ($a in @($allow | Where-Object { $_.From.Container -eq $healthName -and $_.To.Container })) {
            if ($a.Proto -eq 'tcp') { foreach ($pt in $a.Ports) { $hc += "$($a.To.Container)=$($a.To.Addr):tcp:$pt" } }
            elseif ($a.Proto -eq 'icmp') { $hc += "$($a.To.Container)=$($a.To.Addr):ping" }
        }
        if ($hc.Count) { $env2['HEALTH_CHECKS'] = ($hc -join ';') }
    }
    if ($env2.Count) {
        $y.Add('    environment:')
        foreach ($ek in $env2.Keys) { $y.Add("      ${ek}: `"$($env2[$ek])`"") }
    }
    if ($p.EnvFile) { $y.Add("    env_file: [`"`${$($p.EnvFile.Var)}$($p.EnvFile.Sub)`"]   # secrets, not in git") }
    elseif ($gatewayOn -and $p.Name -eq $orchestratorName) { $y.Add("    env_file: [`"$gatewayClientRef`"]   # the gateway key only; provider keys stay in the gateway") }
    if ($p.Health) {
        $y.Add('    healthcheck:')
        $y.Add("      test: [`"CMD`", `"python3`", `"-c`", `"import sys, urllib.request; urllib.request.urlopen(sys.argv[1], timeout=3)`", `"$($p.Health)`"]")
        $y.Add('      interval: 15s'); $y.Add('      timeout: 5s'); $y.Add('      retries: 3'); $y.Add('      start_period: 10s')
    }
    if ($p.Publish.Count) { $y.Add('    ports:'); foreach ($pub in $p.Publish) { $y.Add("      - `"$pub`"") } }
    $y.Add('    networks:')
    foreach ($nk in $p.Ips.Keys) {
        if (-not $p.Ips[$nk]) { $y.Add("      ${nk}: {}"); continue }
        $line = "      ${nk}: { ipv4_address: $($p.Ips[$nk])"
        if ($p.Name -eq $fwName) { $line += ", driver_opts: { com.docker.network.endpoint.ifname: $(($nk -split '-', 2)[1]) }" }
        # A container on more than one network: make the front segment its primary, so Docker
        # publishes its port through the leg that has a gateway (core-front), not a routed,
        # gateway-less internal leg. Without this, which leg carries the published port is
        # left to chance on recreate, which on Docker Desktop shows up as ERR_EMPTY_RESPONSE.
        if ($p.Ips.Count -gt 1 -and $p.Publish.Count) {
            $line += ", priority: $(if ($front.ContainsKey($nk)) { 100 } else { 10 })"
        }
        $y.Add($line + ' }')
    }
    if ($p.Vols.Count) {
        $y.Add('    volumes:')
        foreach ($v in $p.Vols) { $y.Add("      - `"`${$($v.Var)}$($v.Sub):$($v.Target)$(if ($v.Ro) { ':ro' })`"") }
    }
    if ($p.Gpu) {
        $y.Add('    deploy:'); $y.Add('      resources:'); $y.Add('        reservations:')
        $y.Add('          devices: [{ driver: nvidia, count: all, capabilities: [gpu] }]')
    }
}

# Firewall rules (iptables-restore format): default deny, log everything dropped
$f = New-Object System.Collections.Generic.List[string]
$f.Add($stamp); $f.Add('# Loaded by core-fw at start-up and by Deploy-Core.ps1 Up (load-rules).')
$f.Add('*filter'); $f.Add(':INPUT DROP [0:0]'); $f.Add(':FORWARD DROP [0:0]'); $f.Add(':OUTPUT ACCEPT [0:0]')
$f.Add('# core-fw itself: loopback, replies, and pings from any segment')
$f.Add('-A INPUT -i lo -j ACCEPT')
$f.Add('-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT')
$f.Add('-A INPUT -p icmp -m icmp --icmp-type 8 -j ACCEPT')
$f.Add('-A INPUT -j NFLOG --nflog-prefix CORE-DROP-IN --nflog-group 1')
$f.Add('-A INPUT -j DROP')
$f.Add('# Replies on connections already allowed')
$f.Add('-A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT')
$f.Add('-A FORWARD -m conntrack --ctstate INVALID -j DROP')
foreach ($a in $allow) {
    $match = "-s $($a.From.Addr) -d $($a.To.Addr) -p $($a.Proto)"
    if ($a.Proto -eq 'icmp') { $match += ' -m icmp --icmp-type 8' } else { $match += " -m multiport --dports $($a.Ports -join ',')" }
    $f.Add("# $($a.Label)$(if ($a.Why) { ": $($a.Why)" })")
    $f.Add("-A FORWARD $match -m conntrack --ctstate NEW -j NFLOG --nflog-prefix CORE-ALLOW --nflog-group 1")
    $f.Add("-A FORWARD $match -m conntrack --ctstate NEW -j ACCEPT")
}
$f.Add('# Everything else, in every direction: logged and dropped')
$f.Add('-A FORWARD -j NFLOG --nflog-prefix CORE-DROP --nflog-group 1')
$f.Add('-A FORWARD -j DROP')
$f.Add('COMMIT')

function Write-Generated([string]$Path, [string[]]$Lines) {
    $new = ($Lines -join "`n") + "`n"
    $old = if (Test-Path -LiteralPath $Path) { (Get-Content -LiteralPath $Path -Raw) -replace "`r`n", "`n" } else { $null }
    $dir = Split-Path $Path -Parent; if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir | Out-Null }
    if ($old -eq $new) { return 'unchanged' }
    [IO.File]::WriteAllText($Path, $new, (New-Object System.Text.UTF8Encoding($false)))
    if ($null -eq $old) { return 'created' } else { return 'updated' }
}

# ------------------------------------------------------------------
# Report the plan
# ------------------------------------------------------------------
Write-Section 'Plan'
Write-Host "  Project:  $project   Docker: $dockerState$(if ($dockerMem) { ', {0:N1} GB available' -f ($dockerMem / 1GB) })"
foreach ($n in @($m['networks'].Keys | Sort-Object)) {
    $def = $m['networks'][$n]
    $info = if ($cidrs.ContainsKey($n)) { "$($def['subnet'])  $($def['role']), no internet$(if ($fw.Count -and $fw[0].Ips.Contains($n)) { ", $fwName $($fw[0].Ips[$n])" })" }
            elseif ($front.ContainsKey($n)) { "$($def['subnet'])  front, no internet ($consoleName's port to 127.0.0.1 only)" } else { 'internet (egress only)' }
    Write-Host ("  Segment:  {0,-12} {1}" -f $n, $info)
}
foreach ($a in $allow) { Write-Host ("  Allow:    {0,-36} {1} {2}" -f $a.Label, $a.Proto, ($a.Ports -join ',')) }
Write-Host '  Else:     every other connection between segments is logged (CORE-DROP) and dropped'
if (@('Plan', 'Up') -contains $Action) {
    Write-Host ''
    Write-Host ('  {0,-24} {1,-8} {2,-8} {3,-7} {4,-34} {5}' -f 'Container', 'Kind', 'Enabled', 'Memory', 'Address', 'Image')
    foreach ($p in $plan) {
        $addr = (@($p.Ips.Values | Where-Object { $_ }) -join ', ')
        Write-Host ('  {0,-24} {1,-8} {2,-8} {3,-7} {4,-34} {5}' -f $p.Name, $(if ($p.Team) { $p.Team } else { $p.Kind }), $(if ($p.Enabled) { 'yes' } else { '-' }), $p.Memory, $addr, $p.Image)
    }
    Write-Host ('  Memory: {0:N1} GB enabled, {1:N1} GB if everything were on.' -f ($memEnabled / 1GB), ($memAll / 1GB))
}
if ($script:Warns.Count) { Write-Host ''; Write-Host "  Warnings ($($script:Warns.Count)):" -ForegroundColor Yellow; $script:Warns | ForEach-Object { Write-Host "   - $_" -ForegroundColor Yellow } }
if ($script:Errors.Count) {
    Write-Host ''; Write-Host "  Errors ($($script:Errors.Count)): fix the manifest before deploying." -ForegroundColor Red
    $script:Errors | ForEach-Object { Write-Host "   - $_" -ForegroundColor Red }
    exit 1
}
# ------------------------------------------------------------------
# Console login: secrets\core-console.env (user, password hash, session key)
# ------------------------------------------------------------------
function Set-ConsoleLogin {
    if (-not $console.Count -or -not $console[0].EnvFile) { Write-Host "  $consoleName isn't enabled with an env_file in the manifest; nothing to set." -ForegroundColor Yellow; return $false }
    $file = $console[0].EnvFile.Host
    Write-Section 'Console login'
    Write-Host "  The user name and password you sign in to http://127.0.0.1:$(([string]$console[0].Publish[0] -split ':')[1]) with."
    Write-Host '  Only a salted hash is stored. Keep the password in a password manager.'
    try {
        $user = Read-Answer '  User name' ([Environment]::UserName.ToLower()) { param($a) if ($a -notmatch '^[A-Za-z0-9._-]{2,32}$') { 'Letters, digits, dot, dash or underscore; 2 to 32 characters.' } }
        while ($true) {
            $s1 = Read-Host '  Password (12 characters or more)' -AsSecureString
            $s2 = Read-Host '  Same password again' -AsSecureString
            $p1 = [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($s1))
            $p2 = [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($s2))
            if ($p1 -ne $p2) { Write-Host '  They don''t match. Try again.' -ForegroundColor Yellow; continue }
            if ($p1.Length -lt 12) { Write-Host '  Too short. Use 12 characters or more.' -ForegroundColor Yellow; continue }
            break
        }
    } catch {
        Write-Host '  No one is here to answer (non-interactive). Run Deploy-Core.ps1 -Action Login in a PowerShell window.' -ForegroundColor Red
        return $false
    }
    $hash = Get-PasswordHash $p1
    $p1 = $null; $p2 = $null
    $rng = New-Object Security.Cryptography.RNGCryptoServiceProvider
    $key = New-Object byte[] 32; $rng.GetBytes($key)
    $lines = @(
        '# core-console login. Written by Deploy-Core.ps1 -Action Login. NOT in git (secrets\ is ignored).',
        '# The password is not stored, only a salted PBKDF2 hash. Keep the password itself in a password manager.',
        "# Set: $((Get-Date).ToString('yyyy-MM-dd HH:mm')) by $([Environment]::UserName)",
        "CORE_CONSOLE_USER=$user",
        "CORE_CONSOLE_PASSWORD_HASH=$hash",
        "CORE_CONSOLE_SESSION_KEY=$(ConvertTo-Hex $key)"
    )
    $dir = Split-Path $file -Parent; if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    [IO.File]::WriteAllText($file, (($lines -join "`n") + "`n"), (New-Object System.Text.UTF8Encoding($false)))
    Write-Host "  Written: $file" -ForegroundColor Green
    Write-Host '  Signing in again is needed after a change (the session key is new).'
    return $true
}

function Set-DemoLogin {
    # Nobody has set a login, so make one for this machine: user CoreAdmin and a random
    # password. The password is kept beside its hash (CORE_CONSOLE_DEMO_PASSWORD) so the
    # sign-in page can fill it in. Nothing here is in git, and -Action Login replaces the
    # file without that line, which turns demo mode off.
    $file = $console[0].EnvFile.Host
    $alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789-_+=!@'
    $rng = New-Object Security.Cryptography.RNGCryptoServiceProvider
    $raw = New-Object byte[] 24; $rng.GetBytes($raw)
    $password = -join ($raw | ForEach-Object { $alphabet[$_ % $alphabet.Length] })
    $key = New-Object byte[] 32; $rng.GetBytes($key)
    $lines = @(
        '# core-console login, DEMO MODE. Generated by Deploy-Core.ps1 on the first Up. NOT in git.',
        '# The sign-in page fills this password in. Run Deploy-Core.ps1 -Action Login to set your own;',
        '# that rewrites this file without the DEMO line, and the page stops filling anything in.',
        "# Set: $((Get-Date).ToString('yyyy-MM-dd HH:mm')) (generated)",
        'CORE_CONSOLE_USER=CoreAdmin',
        "CORE_CONSOLE_PASSWORD_HASH=$(Get-PasswordHash $password)",
        "CORE_CONSOLE_SESSION_KEY=$(ConvertTo-Hex $key)",
        "CORE_CONSOLE_DEMO_PASSWORD=$password"
    )
    $dir = Split-Path $file -Parent; if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    [IO.File]::WriteAllText($file, (($lines -join "`n") + "`n"), (New-Object System.Text.UTF8Encoding($false)))
    Write-Host "  Demo sign-in created for this machine (user CoreAdmin): $file" -ForegroundColor Green
    return $true
}
function Get-DemoLogin {
    # The demo sign-in, if this machine is still using the generated one.
    if (-not $console.Count -or -not $console[0].EnvFile -or -not (Test-Path -LiteralPath $console[0].EnvFile.Host)) { return $null }
    $t = Get-Content -LiteralPath $console[0].EnvFile.Host -Raw
    $u = [regex]::Match($t, '(?m)^CORE_CONSOLE_USER=(.+)$'); $p = [regex]::Match($t, '(?m)^CORE_CONSOLE_DEMO_PASSWORD=(.+)$')
    if ($u.Success -and $p.Success) { return [pscustomobject]@{ User = $u.Groups[1].Value.Trim(); Password = $p.Groups[1].Value.Trim() } }
    return $null
}

# ------------------------------------------------------------------
# Model gateway: pin and verify LiteLLM, store the keys, switch it on
# ------------------------------------------------------------------
function New-Secret([int]$Length = 40) {
    $chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789'
    $bytes = New-Object byte[] $Length
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create(); $rng.GetBytes($bytes); $rng.Dispose()
    return -join ($bytes | ForEach-Object { $chars[$_ % $chars.Length] })
}
function Invoke-Gateway {
    Write-Section 'Model gateway (LiteLLM)'
    if (-not $gatewayPlan.Count -or -not $gatewayPlan[0].EnvFile) { Write-Host "  The manifest has no gateway container with an env_file (rules.gateway_container)." -ForegroundColor Red; exit 2 }
    $gw = $gatewayPlan[0]
    if (-not $hostedModels.Count) {
        Write-Host '  No hosted models are listed yet. Add one under models.hosted in core-manifest.yaml, for example:' -ForegroundColor Yellow
        Write-Host "    models:"
        Write-Host "      hosted:"
        Write-Host "        - { name: claude, model: 'anthropic/<model id>', key: ANTHROPIC_API_KEY, redact: true }"
        Write-Host '  Then run -Action Gateway again.'
        exit 2
    }
    Write-Host "  Hosted models: $(($hostedModels | ForEach-Object { "$($_.Name) ($($_.Model)$(if ($_.Redact) { ', redacted' } else { ', NOT redacted' }))" }) -join '; ')"

    # 1. The image: pull one exact version, check who signed it, pin it by digest.
    $pinned = ($gw.Image -match '@sha256:[0-9a-f]{64}$')
    if ($GatewayVersion -or -not $pinned) {
        $tag = if ($GatewayVersion) { $GatewayVersion } else { ($gw.Image -split ':')[-1] }
        if ($tag -notmatch '^v\d+\.\d+\.\d+[\w.-]*$') { Write-Host "  '$tag' isn't an exact version. Pass one, e.g. -GatewayVersion v1.108.23 (never 'latest' or 'main')." -ForegroundColor Red; exit 2 }
        $ref = "${GATEWAY_REPO}:$tag"
        Write-Host "  Pulling $ref ..."
        $pl = Invoke-Docker @('pull', '-q', $ref) -Quiet
        if ($pl.Code -ne 0) { Write-Host "  Could not pull ${ref}: $($pl.Out)" -ForegroundColor Red; exit 1 }
        $dg = Invoke-Docker @('inspect', '--format', '{{index .RepoDigests 0}}', $ref) -Quiet
        $digestRef = $dg.Out.Trim()
        if ($dg.Code -ne 0 -or $digestRef -notmatch "^$([regex]::Escape($GATEWAY_REPO))@sha256:[0-9a-f]{64}$") { Write-Host "  Could not read the image digest ($digestRef)." -ForegroundColor Red; exit 1 }
        $state = 'signature verified'
        if (Get-Command cosign -ErrorAction SilentlyContinue) {
            Write-Host '  Checking the release signature (cosign) ...'
            $ErrorActionPreference = 'Continue'
            $co = & cosign verify --certificate-identity $GATEWAY_SIGNER --certificate-oidc-issuer $GATEWAY_ISSUER $digestRef 2>&1 | ForEach-Object { "$_" }
            $code = $LASTEXITCODE
            $ErrorActionPreference = 'Stop'
            if ($code -ne 0) {
                Write-Host '  The signature did NOT verify. This image is not being used.' -ForegroundColor Red
                $co | Select-Object -Last 6 | ForEach-Object { Write-Host "    $_" }
                exit 1
            }
            Write-Host '  Signed by LiteLLM''s release workflow.' -ForegroundColor Green
        } elseif ($AllowUnverified) {
            $state = 'signature NOT checked'
            Write-Host '  cosign is not installed: the signature was NOT checked (you passed -AllowUnverified).' -ForegroundColor Yellow
        } else {
            Write-Host '  cosign is not installed, so the image''s signature can''t be checked.' -ForegroundColor Red
            Write-Host '  Install it (https://docs.sigstore.dev/cosign/system_config/installation/) and run this again,'
            Write-Host '  or pass -AllowUnverified to pin the digest without checking who signed it.'
            exit 2
        }
        $text = (Get-Content -LiteralPath $ManifestPath -Raw) -replace "`r`n", "`n"
        $block = "(?m)(^  - name: $([regex]::Escape($gatewayName))\n(?:    [^\n]*\n)*?"
        $stamp = "'$digestRef'   # LiteLLM $tag, $state $((Get-Date).ToString('yyyy-MM-dd'))"
        $new = [regex]::Replace($text, ($block + "    image: )'[^'\n]*'[^\n]*"), { param($x) $x.Groups[1].Value + $stamp })
        $new = [regex]::Replace($new, ($block + '    enabled: )false'), '${1}true')
        if ($new -eq $text -or $new -notmatch [regex]::Escape($digestRef)) { Write-Host "  Couldn't update $gatewayName in the manifest. Set its image to '$digestRef' and enabled: true by hand." -ForegroundColor Red; exit 1 }
        [IO.File]::WriteAllText($ManifestPath, $new, (New-Object System.Text.UTF8Encoding($false)))
        Write-Host "  Pinned in the manifest: $digestRef" -ForegroundColor Green
    } else {
        Write-Host "  Image already pinned by digest: $($gw.Image). (Pass -GatewayVersion to move to another version.)"
        if (-not $gw.Enabled) {
            $text = (Get-Content -LiteralPath $ManifestPath -Raw) -replace "`r`n", "`n"
            $new = [regex]::Replace($text, "(?m)(^  - name: $([regex]::Escape($gatewayName))\n(?:    [^\n]*\n)*?    enabled: )false", '${1}true')
            [IO.File]::WriteAllText($ManifestPath, $new, (New-Object System.Text.UTF8Encoding($false)))
            Write-Host "  $gatewayName enabled in the manifest." -ForegroundColor Green
        }
    }

    # 2. The keys: provider keys stay in the gateway's file; the engine gets only the gateway's own key.
    $file = $gw.EnvFile.Host
    $kv = [ordered]@{}
    if (Test-Path -LiteralPath $file) { foreach ($ln in @(Get-Content -LiteralPath $file)) { if ($ln -match '^([A-Z][A-Z0-9_]*)=(.*)$') { $kv[$Matches[1]] = $Matches[2] } } }
    if (-not $kv.Contains('LITELLM_MASTER_KEY') -or -not $kv['LITELLM_MASTER_KEY']) { $kv['LITELLM_MASTER_KEY'] = 'sk-core-' + (New-Secret 40) }
    $dir = Split-Path $file -Parent; if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $save = {
        $out = @('# The model gateway''s secrets. Never commit this file. Written by Deploy-Core.ps1 -Action Gateway.') + @($kv.Keys | ForEach-Object { "$_=$($kv[$_])" })
        [IO.File]::WriteAllText($file, (($out -join "`n") + "`n"), (New-Object System.Text.UTF8Encoding($false)))
        $client = @('# The engine''s key for the model gateway (no provider keys here). Never commit this file.', "CORE_GATEWAY_KEY=$($kv['LITELLM_MASTER_KEY'])")
        [IO.File]::WriteAllText($gatewayClientHost, (($client -join "`n") + "`n"), (New-Object System.Text.UTF8Encoding($false)))
        if ($PSVersionTable.PSVersion.Major -ge 6 -and -not $IsWindows) { & chmod 600 $file $gatewayClientHost 2>$null }
    }
    & $save   # the gateway's own key first, so a cancelled prompt leaves a usable file
    $missing = @()
    foreach ($keyName in @($hostedModels | ForEach-Object { $_.Key } | Select-Object -Unique)) {
        if ($kv.Contains($keyName) -and $kv[$keyName]) { Write-Host "  $keyName is already stored."; continue }
        # A key already in this window's environment is used as is (handy for automation); otherwise ask.
        $plain = [Environment]::GetEnvironmentVariable($keyName)
        if ($plain) { Write-Host "  $keyName taken from this window's environment." }
        else {
            try {
                $sec = Read-Host "  Paste the API key for $keyName (input is hidden)" -AsSecureString
                $plain = [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec))
            } catch { $plain = '' }
        }
        if ($plain -and $plain.Trim()) { $kv[$keyName] = $plain.Trim(); & $save } else { $missing += $keyName }
    }
    Write-Host "  Keys stored: $file" -ForegroundColor Green
    if ($missing.Count) { Write-Host "  Still needed in that file: $($missing -join ', ') (add NAME=value lines, or run -Action Gateway again)." -ForegroundColor Yellow }
    Add-History 'gateway' 'success' "hosted models: $(($hostedModels | ForEach-Object { $_.Name }) -join ', ')"
    Write-Host ''
    Write-Host '  Done. Run -Action Up to start the gateway. The local model stays the default;'
    Write-Host '  hosted models appear in the console''s chat model picker, and every hosted call is audited.'
}

$r1 = Write-Generated $EnvPath $envLines
$r2 = Write-Generated $ComposePath @($y)
$r3 = Write-Generated $RulesPath @($f)
if ($gatewayEnabled) {
    # LiteLLM's config: one entry per hosted model. Keys are read from the gateway's own
    # environment (secrets/gateway.env), never written here.
    $g = New-Object System.Collections.Generic.List[string]
    $g.Add('# Generated by Deploy-Core.ps1 from core-manifest.yaml (models.hosted). Do not edit.')
    if ($hostedModels.Count) { $g.Add('model_list:') } else { $g.Add('model_list: []') }
    foreach ($hm in $hostedModels) {
        $g.Add("  - model_name: $($hm.Name)"); $g.Add('    litellm_params:')
        $g.Add("      model: $($hm.Model)"); $g.Add("      api_key: os.environ/$($hm.Key)")
    }
    $g.Add('general_settings:'); $g.Add('  master_key: os.environ/LITELLM_MASTER_KEY')
    $g.Add('litellm_settings:'); $g.Add('  drop_params: true'); $g.Add('  telemetry: false')
    $r4 = Write-Generated (Join-Path (Split-Path $ComposePath -Parent) 'litellm.config.yaml') @($g)
    Write-Host "  Generated: compose\litellm.config.yaml ($r4) for $($hostedModels.Count) hosted model(s)" -ForegroundColor Green
}
Write-Host ''
Write-Host "  Generated: .env ($r1), compose\core.compose.yaml ($r2), compose\fw-rules.v4 ($r3)" -ForegroundColor Green
if ($Action -eq 'Plan') { Write-Host '  Plan only: nothing deployed. Run with -Action Up to deploy.'; exit 0 }
if ($Action -eq 'Login') {
    if (Set-ConsoleLogin) { Write-Host "  Run .\scripts\Deploy-Core.ps1 -Action Up to apply it ($consoleName restarts with the new login)." -ForegroundColor Green; exit 0 }
    exit 1
}

# ------------------------------------------------------------------
# Build / Up / Down / Status
# ------------------------------------------------------------------
if ($dockerState -ne 'running') { Write-Host "  Docker is $dockerState. Start Docker Desktop (Compose v2 required) and run again." -ForegroundColor Red; exit 2 }
$composeArgs = @('compose', '-p', $project, '-f', $ComposePath, '--env-file', $EnvPath)
$dataRoot = [string]$paths['CORE_DATA_ROOT']
$histFile = if ([IO.Path]::IsPathRooted($HistoryPath)) { $HistoryPath } else { Join-Path $dataRoot $HistoryPath }

function Add-History([string]$What, [string]$Result, [string]$Detail) {
    if (-not (Test-Path -LiteralPath (Split-Path $histFile -Parent))) { New-Item -ItemType Directory -Path (Split-Path $histFile -Parent) -Force | Out-Null }
    $rec = [ordered]@{ time = (Get-Date).ToString('o'); action = $What; result = $Result; enabled = @($enabled | ForEach-Object { $_.Name }); detail = $Detail; user = [Environment]::UserName }
    [IO.File]::AppendAllText($histFile, (ConvertTo-Json $rec -Compress) + [Environment]::NewLine)
}
function Get-NetworkSubnet([string]$Name) {
    $r = Invoke-Docker @('network', 'inspect', $Name, '--format', '{{range .IPAM.Config}}{{.Subnet}}{{end}}') -Quiet
    if ($r.Code -ne 0) { return $null } else { return $r.Out.Trim() }
}
function Test-Image([string]$Image) { return ((Invoke-Docker @('image', 'inspect', $Image) -Quiet).Code -eq 0) }
function Invoke-Build([object[]]$Items) {
    $total = @($Items).Count; $n = 0
    foreach ($p in $Items) {
        $n++
        $slow = ($p.Build -eq 'core-models')
        # A progress bar across the images (one step per image), plus a numbered line that stays on screen.
        Write-Progress -Activity 'Building Core images' -Status "Image $n of $total : $($p.Build)$(if ($slow) { ' (downloads the AI model, the slow one)' })" -PercentComplete ([int](100 * ($n - 1) / $total))
        Write-Host "  [$n/$total] Building $($p.Image) from images\$($p.Build) (base $($imgDef['base']))..."
        if ($slow) { Write-Host '  This image downloads the AI model as it builds, so it can sit here for several minutes with no output. Leave it running.' -ForegroundColor Yellow }
        $started = Get-Date
        $r = Invoke-Docker @('build', '-q', '-f', (Get-DockerfilePath $p.Build), '--build-arg', "BASE=$($imgDef['base'])", '-t', $p.Image, $BuildRoot) -Quiet
        if ($r.Code -ne 0) { Write-Progress -Activity 'Building Core images' -Completed; Write-Host $r.Out; Write-Host "  Build of $($p.Image) failed." -ForegroundColor Red; return $false }
        $took = (Get-Date) - $started
        Write-Host ("  Built $($p.Image) ({0}m {1:00}s)" -f [int][math]::Floor($took.TotalMinutes), $took.Seconds) -ForegroundColor Green
    }
    Write-Progress -Activity 'Building Core images' -Completed
    return $true
}

if ($Action -eq 'Gateway') { Invoke-Gateway; exit 0 }
if ($Action -eq 'Build') {
    Write-Section 'Build'
    $toBuild = @($plan | Where-Object { $_.Build -and ($Force -or -not (Test-Image $_.Image)) })
    if ($toBuild.Count -eq 0) { Write-Host '  All Core-built images exist. Use -Force to rebuild.'; exit 0 }
    if (Invoke-Build $toBuild) { Add-History 'build' 'success' (@($toBuild | ForEach-Object { $_.Image }) -join ', '); exit 0 }
    Add-History 'build' 'failed' ''; exit 1
}

if ($Action -eq 'Status') {
    Write-Section 'Status'
    foreach ($n in @($m['networks'].Keys | Sort-Object)) { $s = Get-NetworkSubnet $n; Write-Host ("  Segment {0,-12} {1}" -f $n, $(if ($null -ne $s) { "present $s" } else { 'not created' })) }
    $fwRun = Invoke-Docker @('inspect', $fwName, '--format', '{{.State.Running}}') -Quiet
    if ($fwRun.Code -eq 0 -and $fwRun.Out.Trim() -eq 'true') {
        $rc = Invoke-Docker @('exec', $fwName, 'sh', '-c', 'iptables -S FORWARD | grep -c ^-A') -Quiet
        $dr = Invoke-Docker @('exec', $fwName, 'ip', 'route', 'show', 'default') -Quiet
        Write-Host "  $fwName : running, $($rc.Out.Trim()) forward rules loaded, $(if ($dr.Out.Trim()) { "DEFAULT ROUTE PRESENT ($($dr.Out.Trim()))" } else { 'no default route' })"
    } else { Write-Host "  $fwName : not running" }
    if ($console.Count -and $console[0].Publish.Count) {
        $hs = Invoke-Docker @('inspect', $consoleName, '--format', '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}') -Quiet
        $port = ([string]$console[0].Publish[0] -split ':')[1]
        Write-Host "  $consoleName : $(if ($hs.Code -eq 0) { $hs.Out.Trim() } else { 'not created' }), http://127.0.0.1:$port$(if (-not (Test-Path -LiteralPath $console[0].EnvFile.Host)) { ' (login not set: -Action Login)' })"
    }
    Write-Host ''
    Invoke-Docker @('ps', '-a', '--filter', "label=com.docker.compose.project=$project", '--format', 'table {{.Names}}\t{{.Status}}\t{{.Image}}') | Out-Null
    exit 0
}

if ($Action -eq 'Up') {
    Write-Section 'Up'
    # Images
    $missing = @($enabled | Where-Object { $_.Build -and -not (Test-Image $_.Image) })
    if ($missing.Count) { if (-not (Invoke-Build $missing)) { Add-History 'up' 'failed' 'image build'; exit 1 } }
    # Segments (idempotent; never recreated if they exist)
    foreach ($n in @($m['networks'].Keys | Sort-Object)) {
        $def = $m['networks'][$n]; $existing = Get-NetworkSubnet $n
        if ($null -ne $existing) {
            if (($cidrs.ContainsKey($n) -or $front.ContainsKey($n)) -and $existing -ne [string]$def['subnet']) { Write-Host "  Segment $n exists with subnet $existing, but the manifest says $($def['subnet']). Fix one of them." -ForegroundColor Red; Add-History 'up' 'failed' "subnet mismatch on $n"; exit 1 }
            if ($cidrs.ContainsKey($n)) {
                $opt = Invoke-Docker @('network', 'inspect', $n, '--format', '{{json .Options}}') -Quiet
                $o = $null; try { $o = $opt.Out | ConvertFrom-Json } catch { }
                $inh = if ($o) { $o.PSObject.Properties['com.docker.network.bridge.inhibit_ipv4'] } else { $null }
                if (-not $inh -or [string]$inh.Value -ne 'true') {
                    Write-Host "  Segment $n was created with a host gateway at .254, which lets containers reach the internet on Docker Desktop." -ForegroundColor Red
                    Write-Host '  Recreate the segments once (data is kept): .\scripts\Deploy-Core.ps1 -Action Down -RemoveNetworks, then -Action Up' -ForegroundColor Red
                    Add-History 'up' 'failed' "segment $n has a host gateway"; exit 1
                }
            }
            Write-Host "  Segment $n : already present"; continue
        }
        $args2 = @('network', 'create', '--driver', 'bridge', '--label', "netstate.project=$project")
        if ($cidrs.ContainsKey($n)) { $args2 += @('--subnet', [string]$def['subnet'], '--gateway', (Get-HostIp $cidrs[$n] 254), '-o', 'com.docker.network.bridge.gateway_mode_ipv4=routed', '-o', 'com.docker.network.bridge.inhibit_ipv4=true') }   # the host bridge gets no address: .254 doesn't exist, so a default route leads nowhere
        elseif ($front.ContainsKey($n)) { $args2 += @('--subnet', [string]$def['subnet'], '-o', 'com.docker.network.bridge.enable_ip_masquerade=false') }
        $args2 += $n
        $r = Invoke-Docker $args2 -Quiet
        if ($r.Code -ne 0) { Write-Host "  Creating $n failed: $($r.Out)" -ForegroundColor Red; Add-History 'up' 'failed' "segment $n"; exit 1 }
        Write-Host "  Segment $n : created" -ForegroundColor Green
    }
    # Data folders for enabled containers. On a Unix host, make the writable ones
    # group/other-writable so a container's non-root user can write (Docker Desktop
    # on Windows already makes bind mounts writable, so this is a no-op there).
    $onWindows = ($PSVersionTable.PSVersion.Major -lt 6) -or $IsWindows
    foreach ($p in $enabled) { foreach ($v in $p.Vols) {
        if ($v.Var -eq 'CORE_DATA_ROOT' -and -not $v.Ro) {
            $dir = Join-Path $dataRoot $v.Sub.TrimStart('/')
            if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null; Write-Host "  Data folder created: $dir" }
            if (-not $onWindows) { & chmod 0777 $dir 2>$null }
        }
    } }
    # Files mounted one by one must exist first, or Docker makes a folder in their place
    if (-not (Test-Path -LiteralPath $histFile)) { New-Item -ItemType File -Path $histFile -Force | Out-Null }
    # Secrets files (the console login is asked for here the first time)
    foreach ($p in $enabled) {
        if (-not $p.EnvFile -or (Test-Path -LiteralPath $p.EnvFile.Host)) { continue }
        if ($p.Name -eq $consoleName) {
            if (-not (Set-DemoLogin)) { Add-History 'up' 'failed' 'console login not set'; exit 1 }
        } else { Write-Host "  $($p.Name): its env_file is missing: $($p.EnvFile.Host)$(if ($p.Name -eq $gatewayName) { '. Run -Action Gateway first.' })" -ForegroundColor Red; Add-History 'up' 'failed' "env_file missing for $($p.Name)"; exit 1 }
    }
    if ($gatewayOn -and -not (Test-Path -LiteralPath $gatewayClientHost)) { Write-Host "  The gateway key file is missing: $gatewayClientHost. Run -Action Gateway first." -ForegroundColor Red; Add-History 'up' 'failed' 'gateway key file missing'; exit 1 }
    if ($enabled.Count -eq 0) { Write-Host '  No containers enabled. Segments are ready.'; Add-History 'up' 'success' 'segments only'; exit 0 }
    $up = $composeArgs + @('--profile', 'core'); if ($Red) { $up += @('--profile', 'red') }
    $up += @('up', '-d')
    $r = Invoke-Docker $up
    if ($r.Code -ne 0) { Write-Host '  docker compose up failed (see above).' -ForegroundColor Red; Add-History 'up' 'failed' $r.Out; exit 1 }
    # Reload the firewall rules (a changed rules file doesn't restart core-fw)
    if (@($enabled | Where-Object { $_.Name -eq $fwName }).Count) {
        Start-Sleep -Seconds 1
        $r = Invoke-Docker @('exec', $fwName, 'load-rules') -Quiet
        if ($r.Code -ne 0) { Write-Host "  ${fwName}: loading rules failed: $($r.Out)" -ForegroundColor Red; Add-History 'up' 'partial' 'firewall rules not loaded'; exit 1 }
        Write-Host "  ${fwName}: $($r.Out.Trim() -replace '^\[core-fw\] ', '')" -ForegroundColor Green
    }
    Write-Host '  Core is up. Check with -Action Status, prove it with .\scripts\Test-CoreNetwork.ps1' -ForegroundColor Green
    if ($console.Count -and $console[0].Publish.Count) { Write-Host "  Console: http://127.0.0.1:$(([string]$console[0].Publish[0] -split ':')[1])" -ForegroundColor Green }
    $demo = Get-DemoLogin
    if ($demo) {
        Write-Host "  Sign in:  $($demo.User) / $($demo.Password)   (demo mode: generated for this machine and filled in on the page)" -ForegroundColor Green
        Write-Host '            Set your own with -Action Login, then -Action Up.'
    }
    Add-History 'up' 'success' "$($enabled.Count) container(s)$(if ($Red) { ' incl. red' })"
    exit 0
}

if ($Action -eq 'Down') {
    Write-Section 'Down'
    $any = (Invoke-Docker @('ps', '-aq', '--filter', "label=com.docker.compose.project=$project") -Quiet).Out.Trim()
    if ($any) {
        $r = Invoke-Docker ($composeArgs + @('--profile', 'core', '--profile', 'red', 'down'))   # never -v: data stays
        if ($r.Code -ne 0) { Write-Host '  docker compose down reported a problem (see above).' -ForegroundColor Yellow }
    } else { Write-Host '  No Core containers to remove.' }
    if ($RemoveNetworks) {
        foreach ($n in @($m['networks'].Keys | Sort-Object)) {
            if ($null -eq (Get-NetworkSubnet $n)) { continue }
            $rr = Invoke-Docker @('network', 'rm', $n) -Quiet
            if ($rr.Code -ne 0) { Write-Host "  Segment $n kept: still in use." -ForegroundColor Yellow } else { Write-Host "  Segment $n removed" }
        }
    }
    Write-Host "  Core is down. Data in $dataRoot is untouched." -ForegroundColor Green
    Add-History 'down' 'success' $(if ($RemoveNetworks) { 'segments removed' } else { 'segments kept' })
    exit 0
}
