<#
.SYNOPSIS
    Proves Core's network does what its manifest says: listed traffic crosses core-fw,
    nothing else does, and nothing gets out.

.DESCRIPTION
    Check-my-work for Core's segments and firewall. Reads core-manifest.yaml, starts
    short-lived test containers, runs the checks, and removes the containers.

      Plumbing   every segment exists; core-fw runs on each at .1 with its named interface,
                 has its rules loaded, ends in log-and-drop, and has no default route;
                 every running managed host has no default route and its routes via core-fw
      Allowed    every firewall 'allow' rule works from its source to its target
                 (tcp: ports open or closed, never filtered; icmp: answered)
      Blocked    a port in no rule is filtered; a Core address with a route but no rule
                 is stopped by core-fw; a Core address with no route can't reach anything;
                 services can't start connections to users; managed hosts can't reach
                 into Core; managed hosts can't reach the internet
      Console    (when enabled) answers on 127.0.0.1 and asks for a login; its front segment
                 has no masquerade; it has no default route, runs as user 10001 with no
                 capabilities, and can't reach the internet or the managed network;
                 core-dockerproxy answers reads only and refuses everything else
      Logged     core-fw's log shows CORE-ALLOW and CORE-DROP lines

    Test containers are named core-test-* and use the net-client image. If a rule's source
    container is already running, its address is taken and that rule is skipped.

.PARAMETER ManifestPath
    Core's manifest.

.PARAMETER TestImage
    Image for the test containers (needs sh, ip, ping, curl, nmap). Default: Core's net-client.

.PARAMETER TestHost
    Host number used for test containers placed on a segment (and +1 for the second one).

.PARAMETER BlockedPort
    A TCP port that's in no rule, used to prove core-fw blocks it.

.PARAMETER InternetProbe
    An outside address used to prove nothing gets out.

.PARAMETER Keep
    Leave the test containers running afterwards.

.EXAMPLE
    .\scripts\Test-CoreNetwork.ps1
    .\scripts\Test-CoreNetwork.ps1 -Keep

.NOTES
    Version:     0.4.0
    Status:      draft
    Changes:     writes-files
    Requires:    Windows PowerShell 5.1 or PowerShell 7; Docker; powershell-yaml module;
                 Core deployed with Deploy-Core.ps1 -Action Up
    Author:      Jason R. McGinn
    Created:     2026-10-26
    Updated:     2026-10-26
    LastTested:  never
    Deployed:    none
#>
[CmdletBinding()]
param(
    # ================= SETTINGS: change these, or pass them on the command line =================
    [string]$ManifestPath = (Join-Path (Split-Path $PSScriptRoot -Parent) 'core-manifest.yaml'),
    [string]$TestImage = '',
    [int]$TestHost = 200,
    [int]$BlockedPort = 8080,
    [string]$InternetProbe = '1.1.1.1',
    [switch]$Keep
    # ============================================================================================
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

$results = New-Object System.Collections.Generic.List[object]
function Add-Result([string]$Check, [bool]$Pass, [string]$Detail = '') {
    $results.Add([pscustomobject]@{ Check = $Check; Result = $(if ($Pass) { 'PASS' } else { 'FAIL' }); Detail = $Detail })
    Write-Host ("  {0,-4}  {1}{2}" -f $(if ($Pass) { 'PASS' } else { 'FAIL' }), $Check, $(if ($Detail) { "  ($Detail)" })) -ForegroundColor $(if ($Pass) { 'Green' } else { 'Red' })
}
function Add-Skip([string]$Check, [string]$Why) {
    $results.Add([pscustomobject]@{ Check = $Check; Result = 'SKIP'; Detail = $Why })
    Write-Host ("  SKIP  {0}  ({1})" -f $Check, $Why) -ForegroundColor Yellow
}
function Write-Group([string]$Name) { Write-Host ''; Write-Host "  -- $Name" -ForegroundColor Cyan }
function Invoke-Docker([string[]]$DockerArgs) {
    $ErrorActionPreference = 'Continue'
    $out = & docker @DockerArgs 2>&1 | ForEach-Object { "$_" }
    return [pscustomobject]@{ Code = $LASTEXITCODE; Out = ($out -join "`n") }
}
function Invoke-In([string]$Container, [string]$Command) { return (Invoke-Docker @('exec', $Container, 'sh', '-c', $Command)) }
function Test-Running([string]$Name) { $r = Invoke-Docker @('inspect', $Name, '--format', '{{.State.Running}}'); return ($r.Code -eq 0 -and $r.Out.Trim() -eq 'true') }
function Get-Base([string]$Subnet) { return ($Subnet -replace '\.\d+/24$', '') }
function Get-HttpStatusOnce([string]$Url) {
    # Status code without following redirects; 0 if nothing answered. Never uses a
    # system/WinHTTP proxy: 127.0.0.1 must be reached directly (a proxy would make
    # a local request fail with no response).
    try {
        $req = [Net.HttpWebRequest]::Create($Url); $req.AllowAutoRedirect = $false; $req.Timeout = 5000
        $req.Proxy = $null
        $resp = $req.GetResponse(); $code = [int]$resp.StatusCode; $resp.Close(); return $code
    } catch {
        $e = $_.Exception; while ($e -and -not ($e -is [Net.WebException])) { $e = $e.InnerException }
        if ($e -and $e.Response) { return [int]$e.Response.StatusCode }
        return 0
    }
}
function Get-HttpStatus([string]$Url) {
    # Retry briefly: the console may still be binding its port right after Up.
    for ($i = 0; $i -lt 10; $i++) {
        $code = Get-HttpStatusOnce $Url
        if ($code -ne 0) { return $code }
        Start-Sleep -Milliseconds 1000
    }
    return 0
}

# --- Dependencies
if (-not (Get-Module -ListAvailable -Name powershell-yaml)) {
    Write-Host '  powershell-yaml is needed: Install-Module powershell-yaml -Scope CurrentUser (or run Deploy-Core.ps1, which offers to install it).' -ForegroundColor Red; exit 2
}
Import-Module powershell-yaml
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) { Write-Host '  Docker is not installed.' -ForegroundColor Red; exit 2 }
if ((Invoke-Docker @('info', '--format', '{{.ServerVersion}}')).Code -ne 0) { Write-Host '  Docker is not running.' -ForegroundColor Red; exit 2 }
if (-not (Test-Path -LiteralPath $ManifestPath)) { Write-Host "  No manifest at $ManifestPath. Run Deploy-Core.ps1 first." -ForegroundColor Red; exit 2 }

$m = Get-Content -LiteralPath $ManifestPath -Raw | ConvertFrom-Yaml
if ([int]$m['manifest_version'] -ne 16) { Write-Host "  This test needs a version 16 manifest and yours is version $($m['manifest_version']): run .\scripts\Deploy-Core.ps1 once (it upgrades an older one in place)." -ForegroundColor Red; exit 2 }
$fwName = [string]$m['rules']['firewall_container']
$consoleName = [string]$m['rules']['console_container']
$proxyName = [string]$m['rules']['docker_proxy_container']
$segs = @{}; $mgmt = $null
foreach ($n in @($m['networks'].Keys)) {
    $d = $m['networks'][$n]
    if ($d['mode'] -eq 'routed') { $segs[$n] = [string]$d['subnet']; if ($d['role'] -eq 'management') { $mgmt = $n } }
}
$byName = @{}
foreach ($c in @($m['containers'])) {
    $ips = @{}
    foreach ($nk in @($c['networks'].Keys)) { if ($segs.ContainsKey($nk)) { $ips[$nk] = "$(Get-Base $segs[$nk]).$([int]$c['networks'][$nk])" } }
    $byName[[string]$c['name']] = [pscustomobject]@{ Name = [string]$c['name']; Kind = [string]$c['kind']; Ips = $ips; Enabled = ($c['enabled'] -eq $true) }
}
if (-not $TestImage) {
    $nc = @($m['containers'] | Where-Object { $_['name'] -eq 'net-client' })
    $TestImage = if ($nc.Count) { [string]$nc[0]['image'] } else { 'netstate-core/net-client:0.1.0' }
}
if ((Invoke-Docker @('image', 'inspect', $TestImage)).Code -ne 0) { Write-Host "  Test image $TestImage not found. Run Deploy-Core.ps1 -Action Build." -ForegroundColor Red; exit 2 }
$fwIp = @{}; foreach ($n in $segs.Keys) { $fwIp[$n] = "$(Get-Base $segs[$n]).1" }
$logFile = Join-Path (Join-Path (Join-Path ([string]$m['paths']['CORE_DATA_ROOT']) 'logs') $fwName) 'fw.log'

Write-Host ''
Write-Host ('=' * 70) -ForegroundColor Cyan
Write-Host ' Test-CoreNetwork' -ForegroundColor Cyan
Write-Host ('=' * 70) -ForegroundColor Cyan

# ------------------------------------------------------------------
Write-Group 'Plumbing'
foreach ($n in @($segs.Keys | Sort-Object)) {
    $r = Invoke-Docker @('network', 'inspect', $n, '--format', '{{range .IPAM.Config}}{{.Subnet}}{{end}}')
    Add-Result "segment $n exists" ($r.Code -eq 0 -and $r.Out.Trim() -eq $segs[$n]) $r.Out.Trim()
}
foreach ($n in @($segs.Keys | Sort-Object)) {
    $oi = Invoke-Docker @('network', 'inspect', $n, '--format', '{{json .Options}}')
    $o = $null; try { $o = $oi.Out | ConvertFrom-Json } catch { }
    Add-Result "segment $n has no host gateway (Docker's .254 doesn't exist, so no way out)" ($null -ne $o -and $null -ne $o.PSObject.Properties['com.docker.network.bridge.inhibit_ipv4'] -and [string]$o.PSObject.Properties['com.docker.network.bridge.inhibit_ipv4'].Value -eq 'true')
}
if (-not (Test-Running $fwName)) { Add-Result "$fwName is running" $false; Write-Host '  Nothing more to test. Run Deploy-Core.ps1 -Action Up.' -ForegroundColor Red; exit 1 }
foreach ($n in @($segs.Keys | Sort-Object)) {
    $if = ($n -split '-', 2)[1]
    Add-Result "$fwName is $($fwIp[$n]) on $n as '$if'" ((Invoke-In $fwName "ip -o -4 addr show dev $if | grep -q $($fwIp[$n])/").Code -eq 0)
}
$rc = Invoke-In $fwName 'iptables -S FORWARD | grep -c ^-A'
Add-Result "$fwName has its rules loaded" ($rc.Code -eq 0 -and [int]("0" + $rc.Out.Trim()) -gt 2) "$($rc.Out.Trim()) forward rules"
Add-Result "$fwName ends in log and drop" ((Invoke-In $fwName "iptables -S FORWARD | tail -1 | grep -qx -e '-A FORWARD -j DROP'").Code -eq 0 -and (Invoke-In $fwName "iptables -S FORWARD | head -1 | grep -qx -e '-P FORWARD DROP'").Code -eq 0)
Add-Result "$fwName has no default route (no way out)" ((Invoke-In $fwName 'ip route show default | grep -q .').Code -ne 0)
foreach ($h in @($byName.Values | Where-Object { $_.Kind -eq 'managed' -and $_.Enabled } | Sort-Object Name)) {
    if (-not (Test-Running $h.Name)) { Add-Result "$($h.Name) is running" $false; continue }
    $seg = @($h.Ips.Keys)[0]
    Add-Result "$($h.Name) has no default route" ((Invoke-In $h.Name 'ip route show default | grep -q .').Code -ne 0)
    $others = @($segs.Keys | Where-Object { $_ -ne $seg })
    $ok = $true; foreach ($o in $others) { if ((Invoke-In $h.Name "ip route show $($segs[$o]) | grep -q 'via $($fwIp[$seg])'").Code -ne 0) { $ok = $false } }
    Add-Result "$($h.Name) reaches other segments only via $fwName" $ok
}

# ------------------------------------------------------------------
$made = New-Object System.Collections.Generic.List[string]
$testSeq = 0
function New-TestContainer([string]$Segment, [string]$Ip, [string[]]$RouteTo, [string]$Label, [switch]$KeepDefault) {
    # A short-lived test container on a segment, optionally with routes via core-fw.
    $script:testSeq++
    $name = "core-test-$script:testSeq"
    $routes = (@($RouteTo | Where-Object { $_ }) | ForEach-Object { "ip route replace $($segs[$_]) via $($fwIp[$Segment])" }) -join '; '
    $cmd = $(if ($KeepDefault) { '' } else { 'ip route del default 2>/dev/null; ' }) + $(if ($routes) { "$routes; " } else { '' }) + 'sleep 900'
    $r = Invoke-Docker @('run', '-d', '--name', $name, '--label', 'netstate.test=core', '--network', $Segment, '--ip', $Ip, '--cap-drop', 'ALL', '--cap-add', 'NET_ADMIN', '--cap-add', 'NET_RAW', '--entrypoint', 'sh', $TestImage, '-c', $cmd)
    if ($r.Code -ne 0) { Add-Result "start test container for $Label" $false $r.Out; return $null }
    $made.Add($name) | Out-Null
    Start-Sleep -Milliseconds 800
    return $name
}
function Get-PortStates([string]$From, [string]$Addr, [int[]]$Ports) {
    $scan = Invoke-In $From "nmap -Pn -n --max-retries 1 --host-timeout 20s -p $($Ports -join ',') $Addr"
    $states = @{}
    foreach ($p in $Ports) {
        $line = @($scan.Out -split "`n" | Where-Object { $_ -match "^$p/tcp" })
        $states[$p] = if ($line.Count) { ($line[0] -split '\s+')[1] } else { 'none' }
    }
    return $states
}

try {
    # --------------------------------------------------------------
    Write-Group 'Allowed traffic crosses core-fw'
    $n = 0
    foreach ($rule in @($m['firewall']['allow'])) {
        $from = [string]$rule['from']; $to = [string]$rule['to']; $proto = [string]$rule['protocol']; $n++
        # target address
        if ($byName.ContainsKey($to)) { $tAddr = @($byName[$to].Ips.Values)[0] } elseif ($segs.ContainsKey($to)) { Add-Skip "$from -> $to" 'segment targets are not probed'; continue } else { Add-Skip "$from -> $to" 'unknown target'; continue }
        $tSeg = @($byName[$to].Ips.Keys)[0]
        # source: a segment (test container at TestHost) or a container (test container at its address)
        if ($segs.ContainsKey($from)) { $sSeg = $from; $sIp = "$(Get-Base $segs[$from]).$TestHost" }
        elseif ($byName.ContainsKey($from)) {
            if (Test-Running $from) { Add-Skip "$from -> $to $proto" 'the source is running, so its address is taken'; continue }
            $sSeg = @($byName[$from].Ips.Keys)[0]; $sIp = $byName[$from].Ips[$sSeg]
        } else { Add-Skip "$from -> $to" 'unknown source'; continue }
        $src = New-TestContainer $sSeg $sIp @($tSeg) "$from -> $to"
        if (-not $src) { continue }
        if ($proto -eq 'icmp') {
            Add-Result "$from -> $to ping" ((Invoke-In $src "ping -c 1 -W 2 $tAddr").Code -eq 0) $tAddr
        } elseif ($proto -eq 'tcp') {
            $ports = @($rule['ports'] | ForEach-Object { [int]$_ })
            $st = Get-PortStates $src $tAddr ($ports + $BlockedPort)
            foreach ($p in $ports) { Add-Result "$from -> $to tcp $p" ($st[$p] -eq 'open' -or $st[$p] -eq 'closed') $st[$p] }
            Add-Result "$from -> $to tcp $BlockedPort (in no rule) is blocked" ($st[$BlockedPort] -eq 'filtered') $st[$BlockedPort]
        } else { Add-Skip "$from -> $to $proto" 'only tcp and icmp are probed' }
        Invoke-Docker @('rm', '-f', $src) | Out-Null; $made.Remove($src) | Out-Null
    }

    # --------------------------------------------------------------
    Write-Group 'Everything else is stopped'
    $server = @($byName.Values | Where-Object { $_.Kind -eq 'managed' -and $_.Enabled -and $_.Name -like '*server*' } | Select-Object -First 1)
    $client = @($byName.Values | Where-Object { $_.Kind -eq 'managed' -and $_.Enabled -and $_.Name -like '*client*' } | Select-Object -First 1)
    if ($mgmt -and $server.Count) {
        $sAddr = @($server[0].Ips.Values)[0]; $sSeg = @($server[0].Ips.Keys)[0]
        $base = Get-Base $segs[$mgmt]
        $routed = New-TestContainer $mgmt "$base.$TestHost" @($sSeg) 'routed, no rule'
        if ($routed) {
            $st = Get-PortStates $routed $sAddr @(22, 80)
            Add-Result "Core address with a route but no rule is stopped by $fwName" ($st[22] -eq 'filtered' -and $st[80] -eq 'filtered') "22 $($st[22]), 80 $($st[80])"
        }
        $quiet = New-TestContainer $mgmt "$base.$($TestHost + 1)" @() 'no route'
        if ($quiet) { Add-Result "Core address with no route can't reach $($server[0].Name)" ((Invoke-In $quiet "curl -s -o /dev/null --max-time 3 http://$sAddr/").Code -ne 0) }
        # Like a future agent: on the management segment with the default route Docker gives it
        $plain = New-TestContainer $mgmt "$base.$($TestHost + 3)" @() 'Docker default route' -KeepDefault
        if ($plain) {
            $gw = (Invoke-In $plain 'ip route show default').Out.Trim()
            Add-Result "a $mgmt container with Docker's default route can't reach the internet" ((Invoke-In $plain "curl -s -o /dev/null --max-time 5 http://$InternetProbe/").Code -ne 0 -and (Invoke-In $plain "curl -s -o /dev/null --max-time 5 https://$InternetProbe/").Code -ne 0) $(if ($gw) { "route: $gw" } else { 'no default route' })
        }
        if ($client.Count -and (Test-Running $client[0].Name)) {
            if ($routed) { Add-Result "$($client[0].Name) can't reach into Core" ((Invoke-In $client[0].Name "ping -c 1 -W 2 $base.$TestHost").Code -ne 0) }
            Add-Result "$($client[0].Name) can't reach the internet" ((Invoke-In $client[0].Name "curl -s -o /dev/null --max-time 3 http://$InternetProbe/").Code -ne 0)
        }
        if ($client.Count -and (Test-Running $server[0].Name)) {
            $cAddr = @($client[0].Ips.Values)[0]
            Add-Result "$($server[0].Name) can't start connections to users ($($client[0].Name))" ((Invoke-In $server[0].Name "python3 -c 'import socket,sys; socket.create_connection((sys.argv[1], 22), 3)' $cAddr 2>/dev/null").Code -ne 0)
        }
    } else { Add-Skip 'Blocked-traffic checks' 'needs a management segment and an enabled server' }


    # --------------------------------------------------------------
    $cDef = @($m['containers'] | Where-Object { $_['name'] -eq $consoleName -and $_['enabled'] -eq $true })
    if ($cDef.Count) {
        Write-Group 'Console'
        $frontNet = @($m['networks'].Keys | Where-Object { $m['networks'][$_]['role'] -eq 'front' })
        foreach ($fn in $frontNet) {
            $fi = Invoke-Docker @('network', 'inspect', $fn, '--format', '{{json .Options}}')
            $opts = if ($fi.Code -eq 0) { $fi.Out | ConvertFrom-Json } else { $null }
            $mq = if ($opts) { $opts.PSObject.Properties['com.docker.network.bridge.enable_ip_masquerade'] } else { $null }
            Add-Result "segment $fn exists with no masquerade" ($null -ne $mq -and [string]$mq.Value -eq 'false')
        }
        $port = ([string]@($cDef[0]['publish'])[0] -split ':')[1]
        $url = "http://127.0.0.1:$port"
        Add-Result "$consoleName answers at $url/health" ((Get-HttpStatus "$url/health") -eq 200)
        $dash = Get-HttpStatus "$url/"
        Add-Result "$consoleName asks for a login before showing anything" ($dash -eq 303 -or $dash -eq 302) "GET / -> $dash"
        Add-Result "$consoleName login page loads" ((Get-HttpStatus "$url/login") -eq 200)
        if (Test-Running $consoleName) {
            $who = Invoke-In $consoleName "for f in /proc/[0-9]*; do grep -q uvicor[n] `$f/cmdline 2>/dev/null && grep -e ^Uid: -e ^CapEff: `$f/status; done"
            $uidOk = ($who.Out -match '(?m)^Uid:\s+10001\s') ; $capOk = ($who.Out -match '(?m)^CapEff:\s+0+\s*$')
            Add-Result "$consoleName runs as user 10001 with no capabilities" ($uidOk -and $capOk) $(if (-not ($uidOk -and $capOk)) { ($who.Out -replace '\s+', ' ').Trim() })
            Add-Result "$consoleName has no default route (removed at start-up)" ((Invoke-In $consoleName 'cut -f2 /proc/net/route | grep -qx 00000000').Code -ne 0)
            Add-Result "$consoleName can't reach the internet" ((Invoke-In $consoleName "python3 -c 'import socket,sys; socket.create_connection((sys.argv[1], 443), 3)' $InternetProbe 2>/dev/null").Code -ne 0)
            if ($server.Count) { Add-Result "$consoleName can't reach the managed network ($($server[0].Name))" ((Invoke-In $consoleName "python3 -c 'import socket,sys; socket.create_connection((sys.argv[1], 80), 3)' $(@($server[0].Ips.Values)[0]) 2>/dev/null").Code -ne 0) }
        } else { Add-Result "$consoleName is running" $false }
        if ($byName.ContainsKey($proxyName) -and $byName[$proxyName].Enabled -and $mgmt) {
            $pAddr = $byName[$proxyName].Ips[$mgmt]
            $probe = New-TestContainer $mgmt "$(Get-Base $segs[$mgmt]).$($TestHost + 2)" @() 'proxy probe'
            if ($probe -and (Test-Running $proxyName)) {
                Add-Result "$proxyName can't reach the internet" ((Invoke-In $proxyName "python3 -c 'import socket,sys; socket.create_connection((sys.argv[1], 443), 3)' $InternetProbe 2>/dev/null").Code -ne 0)
            }
            if ($probe) {
                Add-Result "$proxyName lists Core's containers" ((Invoke-In $probe "curl -s --max-time 5 http://${pAddr}:8000/containers | grep -q $fwName").Code -eq 0)
                $post = (Invoke-In $probe "curl -s -o /dev/null -w %{http_code} --max-time 5 -X POST http://${pAddr}:8000/containers").Out.Trim()
                Add-Result "$proxyName refuses changes (POST)" ($post -eq '405') "POST -> $post"
                $raw = (Invoke-In $probe "curl -s -o /dev/null -w %{http_code} --max-time 5 http://${pAddr}:8000/containers/json").Out.Trim()
                Add-Result "$proxyName refuses Docker's own API paths" ($raw -eq '404') "GET /containers/json -> $raw"
            }
            if ($client.Count -and (Test-Running $client[0].Name)) {
                Add-Result "$($client[0].Name) can't reach $proxyName" ((Invoke-In $client[0].Name "curl -s -o /dev/null --max-time 3 http://${pAddr}:8000/health").Code -ne 0)
            }
        }
    }
    # --------------------------------------------------------------
    $mcpLogs = @($m['containers'] | Where-Object { $_['name'] -eq 'core-mcp-logs' -and $_['enabled'] -eq $true })
    $monitor = @($m['containers'] | Where-Object { $_['name'] -eq 'agt-blue-monitor' -and $_['enabled'] -eq $true })
    if (($mcpLogs.Count -or $monitor.Count) -and $mgmt) {
        Write-Group 'Agent loop (Blue)'
        $base = Get-Base $segs[$mgmt]
        $probe = New-TestContainer $mgmt "$base.$($TestHost + 4)" @() 'loop probe'
        if ($mcpLogs.Count -and $probe) {
            $mcpIp = "$base.$([int]$mcpLogs[0]['networks']['core-mgmt'])"
            $fns = Invoke-In $probe "curl -s --max-time 5 http://${mcpIp}:8000/functions"
            Add-Result "core-mcp-logs serves its functions (Read-LogSlice, Get-NewEvents)" ($fns.Out -match 'Read-LogSlice' -and $fns.Out -match 'Get-NewEvents')
            Add-Result "core-mcp-logs serves Triage's functions (Get-FirewallDrops, Find-AuthFailures)" ($fns.Out -match 'Get-FirewallDrops' -and $fns.Out -match 'Find-AuthFailures')
            # base64 the JSON body so it carries no quotes or spaces: that passes
            # cleanly through PowerShell 5.1's native-argument handling and through sh.
            function Post-Json([string]$Json, [switch]$CodeOnly) {
                $b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Json))
                $w = if ($CodeOnly) { '-o /dev/null -w %{http_code} ' } else { '' }
                $cmd = 'echo ' + $b64 + ' | base64 -d | curl -s ' + $w + '--max-time 5 -X POST --data-binary @- http://' + $mcpIp + ':8000/call'
                return (Invoke-In $probe $cmd)
            }
            Add-Result "core-mcp-logs answers a Get-NewEvents call" ((Post-Json '{"function":"Get-NewEvents","args":{"source":"fw"}}').Out -match '"ok":\s*true')
            $bad = (Post-Json '{"function":"Delete-Everything","args":{}}' -CodeOnly).Out.Trim()
            Add-Result "core-mcp-logs refuses an unknown function" ($bad -eq '404') "-> $bad"
            $wr = (Invoke-In $probe "curl -s -o /dev/null -w %{http_code} --max-time 5 -X PUT http://${mcpIp}:8000/call").Out.Trim()
            Add-Result "core-mcp-logs refuses writes (PUT)" ($wr -eq '405') "-> $wr"
        }
        if ($monitor.Count) {
            Add-Result "agt-blue-monitor is running" (Test-Running 'agt-blue-monitor')
        }
        $triage = @($m['containers'] | Where-Object { $_['name'] -eq 'agt-blue-triage' -and $_['enabled'] -eq $true })
        if ($triage.Count) {
            Add-Result "agt-blue-triage is running" (Test-Running 'agt-blue-triage')
        }
        $remediation = @($m['containers'] | Where-Object { $_['name'] -eq 'agt-yellow-remediation' -and $_['enabled'] -eq $true })
        if ($remediation.Count) {
            Add-Result "agt-yellow-remediation is running" (Test-Running 'agt-yellow-remediation')
        }
        $red = @($m['containers'] | Where-Object { $_['name'] -eq 'agt-red-emulator' -and $_['enabled'] -eq $true })
        if ($red.Count) {
            Add-Result "agt-red-emulator (baseline watcher) is running" (Test-Running 'agt-red-emulator')
        }
        $policy = @($m['containers'] | Where-Object { $_['name'] -eq 'agt-white-policy' -and $_['enabled'] -eq $true })
        if ($policy.Count -and $probe) {
            Add-Result "agt-white-policy is running" (Test-Running 'agt-white-policy')
            $pIp = "$base.$([int]$policy[0]['networks']['core-mgmt'])"
            $pf = Invoke-In $probe "curl -s --max-time 5 http://${pIp}:8000/functions"
            Add-Result "agt-white-policy serves Test-PolicyCompliance" ($pf.Out -match 'Test-PolicyCompliance')
            $b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes('{"function":"Test-PolicyCompliance","args":{"ref":"does-not-exist"}}'))
            $pc = Invoke-In $probe ('echo ' + $b64 + ' | base64 -d | curl -s --max-time 5 -X POST --data-binary @- http://' + $pIp + ':8000/call')
            Add-Result "agt-white-policy answers a policy check" ($pc.Out -match '"pass":\s*false' -and $pc.Out -match 'not_found')
        }
        $audit = @($m['containers'] | Where-Object { $_['name'] -eq 'agt-white-audit' -and $_['enabled'] -eq $true })
        if ($audit.Count -and $probe) {
            Add-Result "agt-white-audit is running" (Test-Running 'agt-white-audit')
            $aIp = "$base.$([int]$audit[0]['networks']['core-mgmt'])"
            $af = Invoke-In $probe "curl -s --max-time 5 http://${aIp}:8000/functions"
            Add-Result "agt-white-audit serves its functions (Write-AuditEntry, Get-AuditTrail)" ($af.Out -match 'Write-AuditEntry' -and $af.Out -match 'Get-AuditTrail')
            $b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes('{"function":"Get-AuditTrail","args":{"limit":5}}'))
            $gt = Invoke-In $probe ('echo ' + $b64 + ' | base64 -d | curl -s --max-time 5 -X POST --data-binary @- http://' + $aIp + ':8000/call')
            Add-Result "agt-white-audit returns a verified audit trail" ($gt.Out -match '"chain_ok":\s*true')
        }
    }
    # --------------------------------------------------------------
    Write-Group 'Logged'
    if (Test-Path -LiteralPath $logFile) {
        Start-Sleep -Seconds 1
        $tail = @(Get-Content -LiteralPath $logFile -Tail 500)
        Add-Result "$fwName logged allowed connections (CORE-ALLOW)" (@($tail | Where-Object { $_ -match 'CORE-ALLOW' }).Count -gt 0)
        Add-Result "$fwName logged blocked traffic (CORE-DROP)" (@($tail | Where-Object { $_ -match 'CORE-DROP' }).Count -gt 0)
    } else { Add-Result "$fwName log exists" $false $logFile }
} finally {
    if (-not $Keep) { foreach ($c in @($made)) { Invoke-Docker @('rm', '-f', $c) | Out-Null } }
    elseif ($made.Count) { Write-Host "  Test containers kept: $($made -join ', ') (remove with: docker rm -f $($made -join ' '))" -ForegroundColor Yellow }
}

$fail = @($results | Where-Object { $_.Result -eq 'FAIL' }).Count
$pass = @($results | Where-Object { $_.Result -eq 'PASS' }).Count
Write-Host ''
Write-Host ("  {0} passed, {1} failed, {2} skipped" -f $pass, $fail, @($results | Where-Object { $_.Result -eq 'SKIP' }).Count) -ForegroundColor $(if ($fail) { 'Red' } else { 'Green' })
if ($fail) { exit 1 }
exit 0
