<#
.SYNOPSIS
    Pulls Core's prebuilt images from GitHub Container Registry, so Up doesn't have to build them.

.DESCRIPTION
    Deploy-Core.ps1 builds any image that isn't on this machine yet. This script is the
    shortcut: for every Core-built image the manifest enables, it pulls the published copy
    (ghcr.io/<owner>/<repo>/<name>:<version>) and tags it with the local name the manifest
    uses (netstate-core/<name>:<version>). After that, -Action Up finds the images present
    and skips the build.

    Images it can't pull are left for Up to build, so running this is always safe.
    Third-party images (the model runtime) are not touched: Docker pulls those itself.

.PARAMETER Registry
    Where the images are published. Default: ghcr.io/jasonmcginn/netstate-core

.PARAMETER ManifestPath
    The manifest to read. Default: core-manifest.yaml in the build folder; falls back to
    core-manifest.defaults.yaml when you haven't run Init yet.

.PARAMETER WhatIf
    Show what would be pulled, and pull nothing.

.EXAMPLE
    ./scripts/Get-CoreImages.ps1
    ./scripts/Get-CoreImages.ps1 -WhatIf

.NOTES
    Author:      Jason R. McGinn
    Runs on:     Windows PowerShell 5.1 and PowerShell 7 (Windows, Linux, macOS)
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string]$Registry = 'ghcr.io/jasonmcginn/netstate-core',
    [string]$ManifestPath = (Join-Path (Split-Path $PSScriptRoot -Parent) 'core-manifest.yaml')
)
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) { Write-Host '  Docker was not found.' -ForegroundColor Red; exit 2 }
if (-not (Test-Path -LiteralPath $ManifestPath)) {
    $ManifestPath = Join-Path (Split-Path $PSScriptRoot -Parent) 'core-manifest.defaults.yaml'
}
if (-not (Test-Path -LiteralPath $ManifestPath)) { Write-Host "  No manifest found at $ManifestPath." -ForegroundColor Red; exit 2 }

# Read the image names straight from the text, so this works before Init (the defaults
# file still has {{placeholders}}) and needs no YAML module. A container is Core-built
# when it has a build: entry; its image is the next image: value in the same entry.
$text = Get-Content -LiteralPath $ManifestPath -Raw
$images = New-Object System.Collections.Generic.List[string]
foreach ($block in ($text -split '(?m)^  - ')) {
    if ($block -notmatch '(?m)\bbuild:\s*\S') { continue }
    if ($block -match '(?m)\benabled:\s*false\b') { continue }
    if ($block -match "\bimage:\s*'?([a-z0-9./_-]+:[A-Za-z0-9._-]+)'?") { if (-not $images.Contains($Matches[1])) { $images.Add($Matches[1]) } }
}
if ($images.Count -eq 0) { Write-Host "  No Core-built images found in $ManifestPath." -ForegroundColor Yellow; exit 0 }

Write-Host ''
Write-Host "  Pulling $($images.Count) images from $Registry"
$pulled = 0; $left = New-Object System.Collections.Generic.List[string]
foreach ($local in $images) {
    $leaf = ($local -split '/')[-1]            # name:version
    $remote = "$Registry/$leaf"
    if (-not $PSCmdlet.ShouldProcess($remote, "pull and tag as $local")) { continue }
    $ErrorActionPreference = 'Continue'
    & docker pull -q $remote 2>&1 | Out-Null
    $ok = ($LASTEXITCODE -eq 0)
    if ($ok) { & docker tag $remote $local 2>&1 | Out-Null; $ok = ($LASTEXITCODE -eq 0) }
    $ErrorActionPreference = 'Stop'
    if ($ok) { $pulled++; Write-Host ("  {0,-44} pulled" -f $local) -ForegroundColor Green }
    else { $left.Add($local); Write-Host ("  {0,-44} not available; Up will build it" -f $local) -ForegroundColor Yellow }
}
Write-Host ''
if (-not $WhatIfPreference) { Write-Host "  $pulled pulled, $($left.Count) left for Up to build." }
exit 0
