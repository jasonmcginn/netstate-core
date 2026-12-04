<#
.SYNOPSIS
    Installs what NetState Core needs on Windows: Git and Docker Desktop.

.DESCRIPTION
    Run this once on a Windows 10 or 11 machine before cloning Core.
      - Checks first that this Windows can run Docker Desktop, and says so
        plainly if it cannot (Windows too old, virtualization off, not Administrator).
      - Turns on the Windows feature "Virtual Machine Platform" if it is off.
      - Updates WSL, which Docker Desktop's engine runs on, only if it is older than 2.1.5.
      - Offers to raise Docker's memory limit to 13 GB when the default is too low for Core.
      - Checks that winget (the Windows package manager) works, and repairs it
        with Microsoft's own module if it is missing.
      - Installs Git and Docker Desktop if they are not already there.
      - Refreshes PATH in this window, so git works without opening a new one.
    It is safe to run again: anything already installed is skipped.

.EXAMPLE
    # In a PowerShell window opened with "Run as administrator":
    Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
    .\Install-Prerequisites.ps1

.NOTES
    The script ends with "return", never "exit", so it does not close the window
    (or the PowerShell ISE) and any message stays on screen to read.
    Works in Windows PowerShell 5.1 and PowerShell 7.
    Needs Windows 10 version 22H2 (build 19045) or Windows 11. Run as Administrator.
    Docker Desktop is not supported on Windows Server.
#>
[CmdletBinding()]
param()

# Everything runs inside one block with its own scope. That way the settings below are gone when
# the script ends, even when it is run with F5 in the PowerShell ISE (which would otherwise leave
# "stop on any error" switched on for the rest of that session).
& {
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

function Write-Step([string]$Text) { Write-Host ''; Write-Host "== $Text" -ForegroundColor Cyan }
function Test-Command([string]$Name) { [bool](Get-Command $Name -ErrorAction SilentlyContinue) }

# Re-read PATH from the registry, so tools installed a moment ago are found in this window.
function Update-SessionPath {
    $machine = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    $user = [Environment]::GetEnvironmentVariable('Path', 'User')
    $apps = Join-Path $env:LOCALAPPDATA 'Microsoft\WindowsApps'
    $env:Path = (@($machine, $user, $apps) | Where-Object { $_ }) -join ';'
}

# ------------------------------------------------------------------
# 1. Is this a Windows that can run Core?
# ------------------------------------------------------------------
Write-Step 'Checking Windows'
$os = Get-CimInstance Win32_OperatingSystem
$build = [int]$os.BuildNumber
Write-Host "  $($os.Caption), build $build"
if ($build -lt 19045) {
    Write-Host '  This Windows is too old for Docker Desktop, which needs Windows 10 version 22H2 (build 19045) or Windows 11.' -ForegroundColor Red
    Write-Host '  Run Windows Update until you are on 22H2, then run this script again.' -ForegroundColor Red
    return
}
if ($os.ProductType -ne 1) {
    Write-Host '  This is Windows Server. Docker Desktop is not supported on it, so Core''s Windows steps will not work here.' -ForegroundColor Yellow
    Write-Host '  Use Windows 10 or 11, or run Core on Linux with Docker Engine and ./core.sh.' -ForegroundColor Yellow
    return
}

# Administrator: Docker's installer asks for permission in a pop-up, and if that pop-up is
# missed or closed the install is cancelled. Running as Administrator avoids the pop-up.
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host '  This window is not running as Administrator.' -ForegroundColor Red
    Write-Host '  Right-click PowerShell, choose "Run as administrator", and run this script again.' -ForegroundColor Red
    return
}

# Memory and virtual machines. Docker Desktop asks for 8 GB of system memory, and Core wants
# about 10 GB for Docker with the AI model on (3 GB with it off).
$cs = Get-CimInstance Win32_ComputerSystem
$ramGb = [math]::Round($cs.TotalPhysicalMemory / 1GB, 1)
if ($ramGb -lt 8) {
    Write-Host "  Warning: this machine has $ramGb GB of memory. Docker Desktop asks for 8 GB, and Core runs best with 16 GB." -ForegroundColor Yellow
} else {
    Write-Host "  Memory: $ramGb GB."
}
$isVm = "$($cs.Manufacturer) $($cs.Model)" -match 'Virtual|VMware|VirtualBox|KVM|QEMU|Xen|Parallels'
if ($isVm) {
    Write-Host '  This is a virtual machine. For Docker Desktop to start inside it, the VM needs:' -ForegroundColor Yellow
    Write-Host '    - nested virtualization turned on, on the host' -ForegroundColor Yellow
    Write-Host '      (Hyper-V, with the VM off: Set-VMProcessor -VMName <name> -ExposeVirtualizationExtensions $true)' -ForegroundColor Yellow
    Write-Host '    - fixed memory, not Dynamic Memory: 16 GB (16384 MB) if the host can spare it' -ForegroundColor Yellow
    Write-Host '    - 4 virtual processors' -ForegroundColor Yellow
}

# Virtual Machine Platform: the Windows feature Docker Desktop's engine (WSL 2) runs on.
# It is off on many Windows 10 machines. Turning it on needs a restart to take effect.
$needRestart = $false
try {
    $vmp = Get-WindowsOptionalFeature -Online -FeatureName VirtualMachinePlatform
    if ($vmp.State -eq 'Enabled') {
        Write-Host '  Virtual Machine Platform is on.' -ForegroundColor Green
    } else {
        Write-Host '  Turning on the Windows feature "Virtual Machine Platform" (Docker Desktop needs it)...'
        Enable-WindowsOptionalFeature -Online -FeatureName VirtualMachinePlatform -All -NoRestart | Out-Null
        $needRestart = $true
        Write-Host '  Turned on. Windows must restart before it takes effect.' -ForegroundColor Yellow
    }
} catch {
    Write-Host "  Could not check or turn on Virtual Machine Platform: $($_.Exception.Message)" -ForegroundColor Yellow
    Write-Host '  If Docker Desktop will not start later, run this as Administrator and restart:' -ForegroundColor Yellow
    Write-Host '    Enable-WindowsOptionalFeature -Online -FeatureName VirtualMachinePlatform' -ForegroundColor Yellow
}

# ------------------------------------------------------------------
# 2. winget: use it if it is there, repair it if it is not
# ------------------------------------------------------------------
Write-Step 'Checking winget'
Update-SessionPath
if (-not (Test-Command 'winget')) {
    Write-Host '  winget was not found. Asking Windows to register it...'
    try { Add-AppxPackage -RegisterByFamilyName -MainPackage Microsoft.DesktopAppInstaller_8wekyb3d8bbwe } catch { }
    Update-SessionPath
}
if (-not (Test-Command 'winget')) {
    Write-Host '  Still not found. Repairing it with Microsoft''s WinGet module (this downloads from the PowerShell Gallery)...'
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        Install-PackageProvider -Name NuGet -Scope CurrentUser -Force | Out-Null
        Install-Module -Name Microsoft.WinGet.Client -Scope CurrentUser -Force -Repository PSGallery | Out-Null
        Repair-WinGetPackageManager -Force -Latest
    } catch {
        Write-Host "  The repair failed: $($_.Exception.Message)" -ForegroundColor Red
    }
    Update-SessionPath
}
if (-not (Test-Command 'winget')) {
    Write-Host '  winget could not be set up on this machine. Install Git and Docker Desktop by hand:' -ForegroundColor Red
    Write-Host '    https://git-scm.com/download/win'
    Write-Host '    https://www.docker.com/products/docker-desktop/'
    return
}
Write-Host "  winget $(winget --version) is ready." -ForegroundColor Green

# ------------------------------------------------------------------
# 3. Git and Docker Desktop
# ------------------------------------------------------------------
function Install-WithWinget([string]$Id, [string]$Label, [string]$Command) {
    Write-Step $Label
    if (Test-Command $Command) { Write-Host "  Already installed." -ForegroundColor Green; return $true }
    Write-Host "  Installing $Id (Windows may ask for permission)..."
    winget install --id $Id -e --accept-source-agreements --accept-package-agreements
    $code = $LASTEXITCODE
    Update-SessionPath
    if ($code -ne 0 -and -not (Test-Command $Command)) {
        Write-Host "  The install of $Label did not finish (winget exit code $code)." -ForegroundColor Red
        if ($code -eq -1978335226) {
            Write-Host "  That code means $Label's own installer stopped. The usual causes are a permission prompt that was" -ForegroundColor Red
            Write-Host '  closed, a restart Windows is waiting for, or a Windows version the installer does not support.' -ForegroundColor Red
            if ($Id -eq 'Docker.DockerDesktop') { Write-Host "  Docker's install log: $env:LOCALAPPDATA\Docker\install-log.txt" -ForegroundColor Red }
        }
        return $false
    }
    Write-Host "  $Label installed." -ForegroundColor Green
    return $true
}

$gitOk = Install-WithWinget 'Git.Git' 'Git' 'git'
$dockerOk = Install-WithWinget 'Docker.DockerDesktop' 'Docker Desktop' 'docker'

# ------------------------------------------------------------------
# 4. WSL: Docker Desktop's engine runs on it and needs a current version
# ------------------------------------------------------------------
Write-Step 'WSL (Windows Subsystem for Linux)'
$wslLater = $false
$wslMinimum = [version]'2.1.5'      # the oldest WSL that Docker Desktop supports

# The installed WSL version, or $null if it is too old to report one or is not installed.
function Get-WslVersion {
    if (-not (Test-Command 'wsl')) { return $null }
    try {
        $text = ((wsl --version 2>$null) -join ' ') -replace "`0", ''
        if ($LASTEXITCODE -ne 0) { return $null }
        $m = [regex]::Match($text, '(\d+\.\d+\.\d+)')
        if ($m.Success) { return [version]$m.Groups[1].Value }
    } catch { }
    return $null
}
if ($needRestart) {
    $wslLater = $true
    Write-Host '  Skipped for now: Windows has to restart first. Run "wsl --update" after the restart.' -ForegroundColor Yellow
} elseif ((Get-WslVersion) -ge $wslMinimum) {
    Write-Host "  WSL $(Get-WslVersion) is installed, which is new enough. No update needed." -ForegroundColor Green
} elseif (Test-Command 'wsl') {
    Write-Host "  WSL is older than $wslMinimum or its version could not be read. Updating it (wsl --update), which can take a while..."
    wsl --update | Out-Null
    if ($LASTEXITCODE -eq 0) { Write-Host '  WSL is up to date.' -ForegroundColor Green }
    else { $wslLater = $true; Write-Host '  The update did not finish. Run "wsl --update" yourself before starting Docker Desktop.' -ForegroundColor Yellow }
} else {
    $wslLater = $true
    Write-Host '  The wsl command was not found. Run "wsl --update" after Windows restarts.' -ForegroundColor Yellow
}

# ------------------------------------------------------------------
# 5. Memory for Docker
#    Core's default setup needs Docker to have about 12.3 GB (8.3 GB of containers plus a
#    4 GB reserve). On Windows, Docker runs in WSL, and WSL takes half the machine's memory
#    unless .wslconfig says otherwise. So a 16 GB PC gives Docker about 8 GB: not enough.
# ------------------------------------------------------------------
Write-Step 'Memory for Docker'
$needGb = 13
$wslConfigChanged = $false
$cfgPath = Join-Path $env:USERPROFILE '.wslconfig'
$cfgText = ''
if (Test-Path -LiteralPath $cfgPath) { $cfgText = [string](Get-Content -LiteralPath $cfgPath -Raw) }
$memLine = [regex]::Match($cfgText, '(?im)^\s*memory\s*=\s*(\S+)')
if ($memLine.Success) {
    Write-Host "  Your .wslconfig already sets memory=$($memLine.Groups[1].Value). It was left alone."
    Write-Host "  Core's default setup needs Docker to have about $needGb GB. Raise that line yourself if it is lower."
} elseif (($ramGb / 2) -ge $needGb) {
    Write-Host "  Docker gets half of this machine's $ramGb GB by default, which is enough for Core." -ForegroundColor Green
} elseif ($ramGb -ge 15.5) {
    Write-Host "  Core's default setup needs Docker to have about $needGb GB of memory."
    Write-Host "  By default Docker gets half of this machine's $ramGb GB, which is not enough."
    Write-Host "  This script can set the limit to $needGb GB in $cfgPath"
    Write-Host '  (it applies to everything that runs in WSL on this machine; you can edit or delete the file later).'
    $answer = Read-Host "  Set it to $needGb GB now? [Y/n]"
    if ($answer -eq '' -or $answer -match '^(y|yes)$') {
        if ($cfgText) { Copy-Item -LiteralPath $cfgPath -Destination "$cfgPath.bak" -Force }
        if ($cfgText -match '(?im)^\s*\[wsl2\]\s*$') {
            $newText = ([regex]'(?im)^(\s*\[wsl2\]\s*)$').Replace($cfgText, "`$1`r`nmemory=${needGb}GB", 1)
        } elseif ($cfgText) {
            $newText = $cfgText.TrimEnd() + "`r`n`r`n[wsl2]`r`nmemory=${needGb}GB`r`n"
        } else {
            $newText = "[wsl2]`r`nmemory=${needGb}GB`r`n"
        }
        Set-Content -LiteralPath $cfgPath -Value $newText -Encoding ASCII
        $wslConfigChanged = $true
        Write-Host "  Done. Docker will have $needGb GB after WSL restarts (see Next, below)." -ForegroundColor Green
    } else {
        Write-Host "  Left as it is. Core's first start will stop with a memory error until Docker has about $needGb GB." -ForegroundColor Yellow
    }
} else {
    Write-Host "  This machine has $ramGb GB of memory. Core's default setup needs Docker to have about $needGb GB," -ForegroundColor Yellow
    Write-Host '  so it will not fit here as it is. A machine with 16 GB or more is needed.' -ForegroundColor Yellow
}

# ------------------------------------------------------------------
# 6. What to do next
# ------------------------------------------------------------------
Write-Step 'Result'
Update-SessionPath
Write-Host ("  git    : {0}" -f $(if (Test-Command 'git') { (git --version) } else { 'not found in this window yet' }))
Write-Host ("  docker : {0}" -f $(if (Test-Command 'docker') { 'installed' } else { 'not found in this window yet' }))
if (-not ($gitOk -and $dockerOk)) {
    Write-Host ''
    Write-Host '  Something did not install. Fix the step above, then run this script again.' -ForegroundColor Red
    return
}
Write-Host ''
Write-Host '  Next:'
if ($needRestart) {
    Write-Host '    1. Restart Windows now. A Windows feature was turned on and needs the restart.' -ForegroundColor Yellow
    Write-Host '       After the restart, run:  wsl --update'
    Write-Host '       Then start Docker Desktop and wait until it says the engine is running.'
} elseif ($wslConfigChanged) {
    Write-Host '    1. Restart Windows now, so Docker picks up its new memory limit.' -ForegroundColor Yellow
    Write-Host '       Then start Docker Desktop and wait until it says the engine is running.'
} elseif ($wslLater) {
    Write-Host '    1. Run:  wsl --update   (restart Windows first if that fails)' -ForegroundColor Yellow
    Write-Host '       Then start Docker Desktop and wait until it says the engine is running.'
} else {
    Write-Host '    1. If Docker Desktop was just installed, restart Windows if it asks, then start Docker Desktop'
    Write-Host '       and wait until it says the engine is running.'
}
Write-Host '    2. Carry on with "Get it and set it up" in the README.'
return
}
