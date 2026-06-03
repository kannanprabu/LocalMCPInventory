<#
.SYNOPSIS
    Invoke-MCPFleetScan.ps1 — Enterprise Fleet MCP Discovery via PSRemoting / MDE Live Response
.DESCRIPTION
    Orchestrates MCP discovery across multiple endpoints using either:
    A) PowerShell Remoting (WinRM) for domain-joined devices
    B) MDE Live Response (manual trigger via security.microsoft.com)
    C) Intune PowerShell Scripts (push & collect)

    Aggregates results into a unified fleet report.
.USAGE
    # Scan specific computers via WinRM
    .\Invoke-MCPFleetScan.ps1 -ComputerNames "PC001","PC002","PC003" -Credential (Get-Credential)

    # Scan all computers from an OU
    .\Invoke-MCPFleetScan.ps1 -ADOrgUnit "OU=Workstations,DC=corp,DC=contoso,DC=com"

    # Scan from a CSV list
    .\Invoke-MCPFleetScan.ps1 -ComputerListCSV ".\endpoints.csv"
.NOTES
    Requires: RSAT, ActiveDirectory module, WinRM enabled on targets
    Alternative: Use MDE Live Response with Detect-MCPServers-Local.ps1
.VERSION
    2.0.0
#>

[CmdletBinding(DefaultParameterSetName = "List")]
param(
    [Parameter(ParameterSetName = "List")]
    [string[]]$ComputerNames,

    [Parameter(ParameterSetName = "AD")]
    [string]$ADOrgUnit,

    [Parameter(ParameterSetName = "CSV")]
    [string]$ComputerListCSV,

    [System.Management.Automation.PSCredential]$Credential,
    [int]$ThrottleLimit     = 20,
    [string]$ReportPath     = ".\MCP_FleetReport_$(Get-Date -Format 'yyyyMMdd_HHmmss')",
    [switch]$ExportHtml,
    [switch]$ExportCsv,
    [switch]$ExportJson
)

#Requires -Modules ActiveDirectory

$ErrorActionPreference = "SilentlyContinue"
$allFindings = [System.Collections.Concurrent.ConcurrentBag[PSCustomObject]]::new()
$scanErrors  = [System.Collections.Concurrent.ConcurrentBag[PSCustomObject]]::new()

# ─── Resolve target computer list ─────────────────────────────────────────────

$targets = switch ($PSCmdlet.ParameterSetName) {
    "List" { $ComputerNames }
    "AD"   {
        Import-Module ActiveDirectory
        Get-ADComputer -SearchBase $ADOrgUnit -Filter { OperatingSystem -like "*Windows*" } |
            Select-Object -ExpandProperty DNSHostName
    }
    "CSV"  { Import-Csv $ComputerListCSV | Select-Object -ExpandProperty ComputerName }
}

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "     MCP Enterprise Fleet Scanner v2.0                      " -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  Targets: $($targets.Count) endpoints | Threads: $ThrottleLimit`n" -ForegroundColor Gray

# ─── Remote detection scriptblock (runs on each endpoint) ─────────────────────

$remoteScript = {
    $findings = @()
    $hostname = $env:COMPUTERNAME

    # Shared redaction function
    function Invoke-Redact {
        param([string]$Text)
        if (-not $Text) { return "" }
        $Text = $Text -replace '(?i)(password|secret|token|key|apikey|api_key|bearer|credential)=[^\s;]+', '$1=[REDACTED]'
        $Text = $Text -replace '(?i)--(password|secret|token|api-key|apikey)\s+[^\s]+', '--$1 [REDACTED]'
        $Text = $Text -replace '(?i)"(password|secret|token|key|apikey|api_key)"\s*:\s*"[^"]*"', '"$1":"[REDACTED]"'
        $Text = $Text -replace '(?i)(Authorization:\s*Bearer\s+)[^\s]+', '$1[REDACTED]'
        return $Text
    }

    # Shared patterns (aligned with local script v2.0)
    $mcpProcessPatterns = @(
        '@modelcontextprotocol', 'mcp-server', 'mcp_server', '@anthropic', 'fastmcp',
        'server-filesystem', 'server-github', 'server-slack', 'server-postgres',
        'server-brave-search', 'mcp-.*server', 'mcp\.server', 'uvx.*mcp',
        'stdio_server', 'claude.*mcp', 'mcphost', 'mcp-proxy', 'supergateway', 'smithery', 'mcpo'
    )

    $mcpPorts = @(
        3000, 3001, 3002, 3100, 3333, 4000, 4001, 5000, 5001, 5555,
        7654, 8000, 8001, 8080, 8443, 8888, 9000, 9001, 11434
    )

    # ── 1. Config files (all user profiles) ────────────────────────────────────
    $userProfiles = Get-ChildItem "C:\Users" -Directory -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -notin @('Public','Default','Default User','All Users') }

    foreach ($profile in $userProfiles) {
        $p = $profile.FullName
        $configs = @(
            "$p\AppData\Roaming\Claude\claude_desktop_config.json",
            "$p\AppData\Local\Claude\claude_desktop_config.json",
            "$p\.cursor\mcp.json",
            "$p\.copilot\mcp-config.json",
            "$p\.mcp\config.json",
            "$p\.mcp.json",
            "$p\.claude.json",
            "$p\.claude\settings.json",
            "$p\.claude\settings.local.json",
            "$p\AppData\Roaming\Code\User\mcp.json",
            "$p\AppData\Roaming\Code\User\settings.json",
            "$p\AppData\Roaming\Code - Insiders\User\mcp.json",
            "$p\AppData\Roaming\Cursor\User\settings.json",
            "$p\AppData\Roaming\Windsurf\User\mcp.json",
            "$p\AppData\Roaming\Windsurf\User\settings.json",
            "$p\AppData\Roaming\VSCodium\User\mcp.json"
        )
        foreach ($f in $configs) {
            if (Test-Path $f) {
                $raw = Get-Content $f -Raw 2>$null
                if ($raw -match "mcpServers|mcp_server|mcp\.servers") {
                    # Extract server names
                    $serverNames = @()
                    try {
                        $json = $raw | ConvertFrom-Json
                        if ($json.mcpServers) {
                            $serverNames = $json.mcpServers.PSObject.Properties.Name
                        }
                    } catch {}
                    $findings += [PSCustomObject]@{
                        Host       = $hostname
                        Category   = "Config"
                        Source     = $f
                        Detail     = "mcpServers: $($serverNames -join ', ')"
                        Risk       = "High"
                        Confidence = "Confirmed"
                        PID        = 0
                    }
                }
            }
        }
    }

    # ── 2. Processes ───────────────────────────────────────────────────────────
    $procs = Get-CimInstance Win32_Process -ErrorAction SilentlyContinue
    $matchedPIDs = @{}
    foreach ($p in $procs) {
        if (-not $p.CommandLine) { continue }
        foreach ($pattern in $mcpProcessPatterns) {
            if ($p.CommandLine -match $pattern) {
                if (-not $matchedPIDs.ContainsKey($p.ProcessId)) {
                    $owner = try { ($p | Invoke-CimMethod -MethodName GetOwner -ErrorAction SilentlyContinue).User } catch { "Unknown" }
                    $findings += [PSCustomObject]@{
                        Host       = $hostname
                        Category   = "Process"
                        Source     = "PID:$($p.ProcessId)"
                        Detail     = "$($p.Name) | Owner: $owner"
                        Risk       = "High"
                        Confidence = "Confirmed"
                        PID        = $p.ProcessId
                        Evidence   = (Invoke-Redact $p.CommandLine)
                    }
                    $matchedPIDs[$p.ProcessId] = $true
                }
                break
            }
        }
    }

    # Runtime processes with stdio/RPC patterns
    $runtimeProcs = $procs | Where-Object {
        $_.Name -match "^(node|python|python3|uvx|npx|deno|bun)\.exe$" -and
        -not $matchedPIDs.ContainsKey($_.ProcessId)
    }
    foreach ($rp in $runtimeProcs) {
        if ($rp.CommandLine -match "stdio|jsonrpc|json-rpc|rpc_server|mcp") {
            $owner = try { ($rp | Invoke-CimMethod -MethodName GetOwner -ErrorAction SilentlyContinue).User } catch { "Unknown" }
            $findings += [PSCustomObject]@{
                Host       = $hostname
                Category   = "Process:Runtime"
                Source     = "PID:$($rp.ProcessId)"
                Detail     = "$($rp.Name) with stdio/RPC | Owner: $owner"
                Risk       = "Medium"
                Confidence = "Likely"
                PID        = $rp.ProcessId
                Evidence   = (Invoke-Redact $rp.CommandLine)
            }
        }
    }

    # ── 3. Ports (IPv4 + IPv6 via Get-NetTCPConnection) ────────────────────────
    try {
        $listeners = Get-NetTCPConnection -State Listen -ErrorAction Stop |
            Where-Object { $_.LocalPort -in $mcpPorts }
        foreach ($entry in $listeners) {
            $proc = Get-Process -Id $entry.OwningProcess -ErrorAction SilentlyContinue
            $procName = if ($proc) { $proc.Name } else { "Unknown" }
            $confidence = if ($procName -match "node|python|uvx|npx|deno|bun") { "Likely" } else { "Candidate" }
            $findings += [PSCustomObject]@{
                Host       = $hostname
                Category   = "Network"
                Source     = "$($entry.LocalAddress):$($entry.LocalPort)"
                Detail     = "Process: $procName (PID:$($entry.OwningProcess))"
                Risk       = "Medium"
                Confidence = $confidence
                PID        = $entry.OwningProcess
            }
        }
    } catch {
        # Fallback: netstat
        $netLines = netstat -ano 2>$null | Select-String "LISTENING"
        foreach ($line in $netLines) {
            if ($line -match "[\[\s]*([\d\.:]+?)[\]]*:(\d+)\s+.*LISTENING\s+(\d+)") {
                $port = [int]$Matches[2]; $pid2 = [int]$Matches[3]
                if ($port -in $mcpPorts) {
                    $pname = (Get-Process -Id $pid2 -ErrorAction SilentlyContinue)?.Name
                    $findings += [PSCustomObject]@{
                        Host       = $hostname
                        Category   = "Network"
                        Source     = "Port:$port"
                        Detail     = "Process: $pname (PID:$pid2)"
                        Risk       = "Medium"
                        Confidence = "Candidate"
                        PID        = $pid2
                    }
                }
            }
        }
    }

    # ── 4. NPM/pip packages ────────────────────────────────────────────────────
    $npmOut = npm list -g --depth=0 2>$null
    if ($npmOut -match "modelcontextprotocol|mcp-server|@anthropic|fastmcp") {
        $findings += [PSCustomObject]@{
            Host       = $hostname
            Category   = "NPM"
            Source     = "npm global"
            Detail     = "MCP npm package installed"
            Risk       = "Low"
            Confidence = "Confirmed"
            PID        = 0
        }
    }

    $pipList = pip list --format=json 2>$null | ConvertFrom-Json -ErrorAction SilentlyContinue
    foreach ($pkg in $pipList) {
        if ($pkg.name -match "mcp|anthropic|fastmcp|langchain.*mcp") {
            $findings += [PSCustomObject]@{
                Host       = $hostname
                Category   = "PIP"
                Source     = "pip"
                Detail     = "$($pkg.name) v$($pkg.version)"
                Risk       = "Low"
                Confidence = "Confirmed"
                PID        = 0
            }
        }
    }

    # ── 5. Env vars (all user profiles via registry) ───────────────────────────
    $envPatterns = @("ANTHROPIC_API_KEY", "CLAUDE_API_KEY", "MCP_", "MODEL_CONTEXT", "MCP_SERVER", "CLAUDE_")
    foreach ($profile in $userProfiles) {
        $sid = try {
            (New-Object System.Security.Principal.NTAccount($profile.Name)).Translate(
                [System.Security.Principal.SecurityIdentifier]).Value
        } catch { $null }
        if ($sid) {
            $regPath = "Registry::HKEY_USERS\$sid\Environment"
            if (Test-Path $regPath) {
                $envProps = Get-ItemProperty -Path $regPath -ErrorAction SilentlyContinue
                if ($envProps) {
                    $envProps.PSObject.Properties | ForEach-Object {
                        foreach ($pat in $envPatterns) {
                            if ($_.Name -match $pat) {
                                $findings += [PSCustomObject]@{
                                    Host       = $hostname
                                    Category   = "EnvVar"
                                    Source     = "User:$($profile.Name)"
                                    Detail     = "Var: $($_.Name) [value redacted]"
                                    Risk       = "High"
                                    Confidence = "Confirmed"
                                    PID        = 0
                                }
                                break
                            }
                        }
                    }
                }
            }
        }
    }

    # ── 6. Docker containers ───────────────────────────────────────────────────
    $dockerAvailable = Get-Command docker -ErrorAction SilentlyContinue
    if ($dockerAvailable) {
        $containers = docker ps --format "{{.ID}}|{{.Image}}|{{.Names}}" 2>$null
        foreach ($line in $containers) {
            if ($line -match "mcp|modelcontextprotocol|anthropic|fastmcp|claude") {
                $findings += [PSCustomObject]@{
                    Host       = $hostname
                    Category   = "Docker"
                    Source     = "container"
                    Detail     = $line
                    Risk       = "Medium"
                    Confidence = "Confirmed"
                    PID        = 0
                }
            }
        }
    }

    return $findings
}

# ─── Parallel execution ────────────────────────────────────────────────────────

$progress   = 0
$totalHosts = $targets.Count

$targets | ForEach-Object -ThrottleLimit $ThrottleLimit -Parallel {
    $computer  = $_
    $bag       = $using:allFindings
    $errBag    = $using:scanErrors
    $cred      = $using:Credential
    $script    = $using:remoteScript

    $params = @{
        ComputerName = $computer
        ScriptBlock  = $script
        ErrorAction  = "Stop"
    }
    if ($cred) { $params.Credential = $cred }

    try {
        $results = Invoke-Command @params
        foreach ($r in $results) { $bag.Add($r) }
    } catch {
        $errBag.Add([PSCustomObject]@{
            Host  = $computer
            Error = $_.Exception.Message
        })
    }
} -AsJob | Wait-Job | Receive-Job

# ─── Report Generation ─────────────────────────────────────────────────────────

$sortedFindings = $allFindings | Sort-Object Risk, Host

$highRisk   = $sortedFindings | Where-Object Risk -eq "High"
$medRisk    = $sortedFindings | Where-Object Risk -eq "Medium"
$lowRisk    = $sortedFindings | Where-Object Risk -eq "Low"
$affected   = ($sortedFindings | Select-Object -ExpandProperty Host -Unique).Count

Write-Host "`n--- FLEET SCAN RESULTS ---" -ForegroundColor Cyan
Write-Host "  Scanned  : $totalHosts endpoints"    -ForegroundColor White
Write-Host "  Errors   : $($scanErrors.Count)"     -ForegroundColor Yellow
Write-Host "  Affected : $affected endpoints"       -ForegroundColor $(if($affected -gt 0){"Red"}else{"Green"})
Write-Host "  High     : $($highRisk.Count)"        -ForegroundColor Red
Write-Host "  Medium   : $($medRisk.Count)"         -ForegroundColor Yellow
Write-Host "  Low      : $($lowRisk.Count)"         -ForegroundColor Green

# Confidence breakdown
Write-Host "`n--- CONFIDENCE BREAKDOWN ---" -ForegroundColor Cyan
$sortedFindings | Group-Object Confidence | ForEach-Object {
    Write-Host "  $($_.Name): $($_.Count)" -ForegroundColor Gray
}

Write-Host "`n--- TOP AFFECTED HOSTS ---" -ForegroundColor Cyan
$sortedFindings | Group-Object Host |
    Sort-Object Count -Descending |
    Select-Object -First 10 |
    Format-Table @{L="Host";E={$_.Name}}, Count, @{L="Risks";E={($_.Group.Risk | Sort-Object -Unique) -join ","}} -AutoSize

if ($ExportCsv) {
    $csvPath = "$ReportPath.csv"
    $sortedFindings | ForEach-Object {
        $obj = $_
        foreach ($prop in $obj.PSObject.Properties) {
            if ($prop.Value -is [string] -and $prop.Value -match '^[=+\-@\t\r]') {
                $prop.Value = "'" + $prop.Value
            }
        }
        $obj
    } | Export-Csv $csvPath -NoTypeInformation
    Write-Host "  CSV: $csvPath" -ForegroundColor Cyan
}

if ($ExportJson) {
    $jsonPath = "$ReportPath.json"
    @{
        ScanTime      = (Get-Date -Format "o")
        TotalHosts    = $totalHosts
        AffectedHosts = $affected
        Findings      = $sortedFindings
        Errors        = ($scanErrors | Select-Object -Property Host, Error)
    } | ConvertTo-Json -Depth 6 | Out-File $jsonPath -Encoding UTF8
    Write-Host "  JSON: $jsonPath" -ForegroundColor Cyan
}

if ($ExportHtml) {
    $htmlPath = "$ReportPath.html"
    $rows = $sortedFindings | ForEach-Object {
        $color = switch ($_.Risk) { "High" { "#ff4444" } "Medium" { "#ffaa00" } "Low" { "#22cc44" } }
        "<tr><td>$([System.Web.HttpUtility]::HtmlEncode($_.Host))</td><td style='color:$color;font-weight:bold'>$($_.Risk)</td><td>$($_.Confidence)</td><td>$([System.Web.HttpUtility]::HtmlEncode($_.Category))</td><td>$([System.Web.HttpUtility]::HtmlEncode($_.Source))</td><td>$([System.Web.HttpUtility]::HtmlEncode($_.Detail))</td></tr>"
    }
    $html = @"
<!DOCTYPE html><html><head><title>MCP Fleet Report</title>
<style>body{font-family:Segoe UI,sans-serif;margin:2rem}
table{width:100%;border-collapse:collapse}
th{background:#1a1a2e;color:#fff;padding:8px}
td{padding:6px 8px;border:1px solid #ddd}
tr:nth-child(even){background:#f9f9f9}
h1{color:#1a1a2e}
</style></head><body>
<h1>MCP Server Fleet Discovery Report v2.0</h1>
<p>Scan Time: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') | Hosts: $totalHosts | Affected: $affected</p>
<table><thead><tr><th>Host</th><th>Risk</th><th>Confidence</th><th>Category</th><th>Source</th><th>Detail</th></tr></thead>
<tbody>$($rows -join '')</tbody></table>
</body></html>
"@
    $html | Out-File $htmlPath -Encoding UTF8
    Write-Host "  HTML: $htmlPath" -ForegroundColor Cyan
}

# Return findings to pipeline if output is being piped
if ([Console]::IsOutputRedirected) {
    return $sortedFindings
}
