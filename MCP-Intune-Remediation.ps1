<#
.SYNOPSIS
    MCP-Intune-Remediation.ps1 — Intune Proactive Remediation: Remediation Script
.DESCRIPTION
    Runs only when Detection script exits 1.
    Actions: collect detailed inventory, tag device, optionally alert SOC.
    Does NOT kill processes by default (discovery-only mode).
    Set $EnforceRemediation = $true to enable process termination (requires approval).
.NOTES
    Paired with: MCP-Intune-Detection.ps1
    Runs as: SYSTEM (64-bit)
.VERSION
    2.0.0
#>

$ErrorActionPreference = "SilentlyContinue"
$EnforceRemediation = $false   # Set $true to enable kill/block actions (SOC approval required)
$SOCWebhookUrl     = ""        # Optional: Teams/Sentinel webhook URL for alerting
$registryPath      = "HKLM:\SOFTWARE\Microsoft\MCP_Discovery"

# ─── Shared patterns (aligned with Detect-MCPServers-Local.ps1 v2.0) ──────────

$script:MCPProcessPatterns = @(
    '@modelcontextprotocol', 'mcp-server', 'mcp_server', '@anthropic', 'fastmcp',
    'server-filesystem', 'server-github', 'server-slack', 'server-postgres',
    'server-brave-search', 'mcp-.*server', 'mcp\.server', 'uvx.*mcp',
    'stdio_server', 'claude.*mcp', 'mcphost', 'mcp-proxy', 'supergateway', 'smithery', 'mcpo'
)

# ─── Redaction function ───────────────────────────────────────────────────────

function Invoke-Redact {
    param([string]$Text)
    if (-not $Text) { return "" }
    $Text = $Text -replace '(?i)(password|secret|token|key|apikey|api_key|bearer|credential)=[^\s;]+', '$1=[REDACTED]'
    $Text = $Text -replace '(?i)--(password|secret|token|api-key|apikey)\s+[^\s]+', '--$1 [REDACTED]'
    $Text = $Text -replace '(?i)"(password|secret|token|key|apikey|api_key)"\s*:\s*"[^"]*"', '"$1":"[REDACTED]"'
    $Text = $Text -replace '(?i)(Authorization:\s*Bearer\s+)[^\s]+', '$1[REDACTED]'
    $Text = $Text -replace '(?i)(Server=|User Id=|Password=)[^;]+', '$1[REDACTED]'
    return $Text
}

# ─── Build report ─────────────────────────────────────────────────────────────

$report = [PSCustomObject]@{
    Timestamp   = (Get-Date -Format "yyyy-MM-ddTHH:mm:ssZ")
    Hostname    = $env:COMPUTERNAME
    Domain      = $env:USERDOMAIN
    OS          = (Get-CimInstance Win32_OperatingSystem).Caption
    Processes   = @()
    Configs     = @()
    Ports       = @()
    EnvVars     = @()
    Docker      = @()
    ActionTaken = @()
}

# ── Full process inventory ─────────────────────────────────────────────────────

$allProcs = Get-CimInstance Win32_Process -ErrorAction SilentlyContinue
$mcpProcs = @()
$matchedPIDs = @{}

foreach ($p in $allProcs) {
    if (-not $p.CommandLine) { continue }
    foreach ($pattern in $script:MCPProcessPatterns) {
        if ($p.CommandLine -match $pattern) {
            if (-not $matchedPIDs.ContainsKey($p.ProcessId)) {
                $owner = try { ($p | Invoke-CimMethod -MethodName GetOwner -ErrorAction SilentlyContinue).User } catch { "Unknown" }
                $mcpProcs += [PSCustomObject]@{
                    PID         = $p.ProcessId
                    Name        = $p.Name
                    Owner       = $owner
                    CommandLine = (Invoke-Redact $p.CommandLine)
                    StartTime   = $p.CreationDate
                }
                $matchedPIDs[$p.ProcessId] = $true
            }
            break
        }
    }
}

# Also check runtime procs with stdio/RPC
$runtimeProcs = $allProcs | Where-Object {
    $_.Name -match "^(node|python|python3|uvx|npx|deno|bun)\.exe$" -and
    -not $matchedPIDs.ContainsKey($_.ProcessId)
}
foreach ($rp in $runtimeProcs) {
    if ($rp.CommandLine -match "stdio|jsonrpc|json-rpc|rpc_server|mcp") {
        $owner = try { ($rp | Invoke-CimMethod -MethodName GetOwner -ErrorAction SilentlyContinue).User } catch { "Unknown" }
        $mcpProcs += [PSCustomObject]@{
            PID         = $rp.ProcessId
            Name        = $rp.Name
            Owner       = $owner
            CommandLine = (Invoke-Redact $rp.CommandLine)
            StartTime   = $rp.CreationDate
        }
    }
}

$report.Processes = $mcpProcs

if ($EnforceRemediation) {
    foreach ($p in $mcpProcs) {
        Stop-Process -Id $p.PID -Force -ErrorAction SilentlyContinue
        $report.ActionTaken += "KILLED:PID$($p.PID):$($p.Name)"
    }
}

# ── Config file collection (all user profiles, expanded paths) ─────────────────

$userProfiles = Get-ChildItem "C:\Users" -Directory -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -notin @('Public','Default','Default User','All Users') }

$allConfigPaths = @()
foreach ($profile in $userProfiles) {
    $p = $profile.FullName
    $allConfigPaths += @(
        # Claude Desktop
        "$p\AppData\Roaming\Claude\claude_desktop_config.json",
        "$p\AppData\Local\Claude\claude_desktop_config.json",
        # Cursor
        "$p\.cursor\mcp.json",
        "$p\AppData\Roaming\Cursor\User\settings.json",
        # Copilot CLI
        "$p\.copilot\mcp-config.json",
        # Generic MCP
        "$p\.mcp\config.json",
        "$p\.mcp.json",
        # Claude Code
        "$p\.claude.json",
        "$p\.claude\settings.json",
        "$p\.claude\settings.local.json",
        # VS Code
        "$p\AppData\Roaming\Code\User\mcp.json",
        "$p\AppData\Roaming\Code\User\settings.json",
        # VS Code Insiders
        "$p\AppData\Roaming\Code - Insiders\User\mcp.json",
        # Windsurf
        "$p\AppData\Roaming\Windsurf\User\mcp.json",
        "$p\AppData\Roaming\Windsurf\User\settings.json",
        # VSCodium
        "$p\AppData\Roaming\VSCodium\User\mcp.json"
    )
}
$configs = $allConfigPaths | Where-Object { Test-Path $_ }

$report.Configs = $configs | ForEach-Object {
    $raw = Get-Content $_ -Raw 2>$null
    $redacted = Invoke-Redact $raw
    # Truncate for registry storage
    $summary = if ($redacted.Length -gt 500) { $redacted.Substring(0, 500) + "..." } else { $redacted }
    [PSCustomObject]@{ Path = $_; ContentSummary = $summary }
}

# ── Port inventory ─────────────────────────────────────────────────────────────

$mcpPorts = @(
    3000, 3001, 3002, 3100, 3333, 4000, 4001, 5000, 5001, 5555,
    7654, 8000, 8001, 8080, 8443, 8888, 9000, 9001, 11434
)

try {
    $listeners = Get-NetTCPConnection -State Listen -ErrorAction Stop |
        Where-Object { $_.LocalPort -in $mcpPorts }
    $report.Ports = $listeners | ForEach-Object {
        $proc = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue
        [PSCustomObject]@{
            Address = "$($_.LocalAddress):$($_.LocalPort)"
            Process = if ($proc) { $proc.Name } else { "Unknown" }
            PID     = $_.OwningProcess
        }
    }
} catch { }

# ── Docker containers ──────────────────────────────────────────────────────────

$dockerAvailable = Get-Command docker -ErrorAction SilentlyContinue
if ($dockerAvailable) {
    $containers = docker ps --format "{{.ID}}|{{.Image}}|{{.Names}}|{{.Ports}}" 2>$null
    foreach ($line in $containers) {
        if ($line -match "mcp|modelcontextprotocol|anthropic|fastmcp|claude") {
            $report.Docker += $line
        }
    }
}

# ── Write enriched report to registry ─────────────────────────────────────────

$reportJson = $report | ConvertTo-Json -Depth 5 -Compress
# Truncate if too large for registry (max ~1MB but keep reasonable)
if ($reportJson.Length -gt 16000) {
    $reportJson = $reportJson.Substring(0, 16000) + '..."TRUNCATED"}'
}
New-ItemProperty -Path $registryPath -Name "RemediationReport" -Value $reportJson       -PropertyType String -Force | Out-Null
New-ItemProperty -Path $registryPath -Name "RemediationTime"   -Value $report.Timestamp -PropertyType String -Force | Out-Null
New-ItemProperty -Path $registryPath -Name "Status"            -Value "REMEDIATED"      -PropertyType String -Force | Out-Null
New-ItemProperty -Path $registryPath -Name "ScriptVersion"     -Value "2.0.0"           -PropertyType String -Force | Out-Null

# ── Optional: Send to SOC webhook (Teams / Logic App / Sentinel) ──────────────

if ($SOCWebhookUrl) {
    $payload = @{
        "@type"      = "MessageCard"
        "@context"   = "http://schema.org/extensions"
        "summary"    = "MCP Server Detected"
        "themeColor" = "FF0000"
        "title"      = "⚠️ MCP Server Detected: $($env:COMPUTERNAME)"
        "sections"   = @(@{
            "facts" = @(
                @{ name = "Host";       value = $env:COMPUTERNAME },
                @{ name = "Time";       value = $report.Timestamp },
                @{ name = "Processes";  value = ($mcpProcs.Name -join ", ") },
                @{ name = "Configs";    value = "$($configs.Count) config files" },
                @{ name = "Containers"; value = "$($report.Docker.Count) Docker containers" }
            )
        })
    } | ConvertTo-Json -Depth 10

    Invoke-RestMethod -Uri $SOCWebhookUrl -Method Post `
        -ContentType "application/json" -Body $payload -ErrorAction SilentlyContinue
}

Write-Output "MCP_REMEDIATION_COMPLETE: $($report.ActionTaken -join ', ')"
exit 0
