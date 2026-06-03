<#
.SYNOPSIS
    MCP-Intune-Detection.ps1 — Intune Proactive Remediation: Detection Script
.DESCRIPTION
    Runs silently on all Intune-managed endpoints.
    Returns exit code 1 (non-compliant) if MCP server indicators found.
    Logs findings to a registry key for MDE Advanced Hunting query.
    Deploy via: Intune > Devices > Scripts & Remediations > Proactive Remediations
.NOTES
    - Runs as: SYSTEM (64-bit)
    - Frequency: Every 1 hour (recommended)
    - Remediation paired script: MCP-Intune-Remediation.ps1
.VERSION
    2.0.0
#>

$ErrorActionPreference = "SilentlyContinue"
$findings = @()
$registryPath = "HKLM:\SOFTWARE\Microsoft\MCP_Discovery"

# ─── Shared patterns (aligned with Detect-MCPServers-Local.ps1 v2.0) ──────────

$script:MCPProcessPatterns = @(
    '@modelcontextprotocol', 'mcp-server', 'mcp_server', '@anthropic', 'fastmcp',
    'server-filesystem', 'server-github', 'server-slack', 'server-postgres',
    'server-brave-search', 'mcp-.*server', 'mcp\.server', 'uvx.*mcp',
    'stdio_server', 'claude.*mcp', 'mcphost', 'mcp-proxy', 'supergateway', 'smithery', 'mcpo'
)

$script:MCPPorts = @(
    3000, 3001, 3002, 3100, 3333, 4000, 4001, 5000, 5001, 5555,
    7654, 8000, 8001, 8080, 8443, 8888, 9000, 9001, 11434
)

# ─── Detection Logic ──────────────────────────────────────────────────────────

function Test-MCPPresence {
    # ── Config files (enumerate all user profiles) ────────────────────────────
    $userProfiles = Get-ChildItem "C:\Users" -Directory -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -notin @('Public','Default','Default User','All Users') }

    foreach ($profile in $userProfiles) {
        $p = $profile.FullName
        $configFiles = @(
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
        foreach ($f in $configFiles) {
            if (Test-Path $f) {
                $raw = Get-Content $f -Raw 2>$null
                if ($raw -match "mcpServers|mcp_server|mcp\.servers") {
                    $script:findings += "CONFIG:$($profile.Name):$f"
                }
            }
        }
    }

    # ── Active processes ──────────────────────────────────────────────────────
    $procs = Get-CimInstance Win32_Process | Select-Object ProcessId, Name, CommandLine
    $matchedPIDs = @{}
    foreach ($p in $procs) {
        if (-not $p.CommandLine) { continue }
        foreach ($pattern in $script:MCPProcessPatterns) {
            if ($p.CommandLine -match $pattern) {
                if (-not $matchedPIDs.ContainsKey($p.ProcessId)) {
                    $script:findings += "PROCESS:$($p.Name)(PID:$($p.ProcessId))"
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
            $script:findings += "PROCESS_RUNTIME:$($rp.Name)(PID:$($rp.ProcessId))"
        }
    }

    # ── Listening on MCP ports (IPv4 + IPv6) ──────────────────────────────────
    try {
        $listeners = Get-NetTCPConnection -State Listen -ErrorAction Stop |
            Where-Object { $_.LocalPort -in $script:MCPPorts }
        foreach ($entry in $listeners) {
            $proc = Get-Process -Id $entry.OwningProcess -ErrorAction SilentlyContinue
            $procName = if ($proc) { $proc.Name } else { "Unknown" }
            # Only flag if process is a typical runtime (reduce false positives)
            if ($procName -match "node|python|python3|uvx|npx|deno|bun|java|dotnet") {
                $script:findings += "PORT:$($entry.LocalPort):$procName(PID:$($entry.OwningProcess))"
            }
        }
    } catch {
        # Fallback: netstat
        $netLines = netstat -ano 2>$null | Select-String "LISTENING"
        foreach ($line in $netLines) {
            if ($line -match ":(\d+)\s+.*LISTENING\s+(\d+)") {
                if ([int]$Matches[1] -in $script:MCPPorts) {
                    $script:findings += "PORT:$($Matches[1]):PID$($Matches[2])"
                }
            }
        }
    }

    # ── Package managers ──────────────────────────────────────────────────────
    $npmOut = & npm list -g --depth=0 2>$null
    if ($npmOut -match "modelcontextprotocol|mcp-server|@anthropic|fastmcp") {
        $script:findings += "NPM:MCPPackage"
    }

    $pipList = pip list --format=json 2>$null | ConvertFrom-Json -ErrorAction SilentlyContinue
    foreach ($pkg in $pipList) {
        if ($pkg.name -match "^(mcp|anthropic|fastmcp)$|langchain.*mcp") {
            $script:findings += "PIP:$($pkg.name)"
        }
    }

    # pipx
    $pipxList = pipx list --json 2>$null | ConvertFrom-Json -ErrorAction SilentlyContinue
    if ($pipxList.venvs) {
        foreach ($venv in $pipxList.venvs.PSObject.Properties) {
            if ($venv.Name -match "mcp|fastmcp|anthropic") {
                $script:findings += "PIPX:$($venv.Name)"
            }
        }
    }

    # ── Environment variables (check all users via registry) ──────────────────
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
                                $script:findings += "ENVVAR:$($_.Name):$($profile.Name)"
                                break
                            }
                        }
                    }
                }
            }
        }
    }

    # ── Docker containers ─────────────────────────────────────────────────────
    $dockerAvailable = Get-Command docker -ErrorAction SilentlyContinue
    if ($dockerAvailable) {
        $containers = docker ps --format "{{.Image}}|{{.Names}}" 2>$null
        foreach ($line in $containers) {
            if ($line -match "mcp|modelcontextprotocol|anthropic|fastmcp|claude") {
                $script:findings += "DOCKER:$line"
            }
        }
    }

    return $script:findings
}

$results = Test-MCPPresence

# Write findings to registry so MDE can query via DeviceRegistryEvents
if (-not (Test-Path $registryPath)) {
    New-Item -Path $registryPath -Force | Out-Null
}

$now = Get-Date -Format "yyyy-MM-ddTHH:mm:ssZ"
New-ItemProperty -Path $registryPath -Name "LastScan"     -Value $now            -PropertyType String -Force | Out-Null
New-ItemProperty -Path $registryPath -Name "FindingCount" -Value $results.Count  -PropertyType DWord  -Force | Out-Null
New-ItemProperty -Path $registryPath -Name "Findings"     -Value ($results -join "|") -PropertyType String -Force | Out-Null
New-ItemProperty -Path $registryPath -Name "Hostname"     -Value $env:COMPUTERNAME -PropertyType String -Force | Out-Null
New-ItemProperty -Path $registryPath -Name "ScriptVersion" -Value "2.0.0" -PropertyType String -Force | Out-Null

if ($results.Count -gt 0) {
    New-ItemProperty -Path $registryPath -Name "Status" -Value "DETECTED" -PropertyType String -Force | Out-Null
    Write-Output "MCP_DETECTED: $($results -join ' | ')"
    exit 1
} else {
    New-ItemProperty -Path $registryPath -Name "Status" -Value "CLEAN" -PropertyType String -Force | Out-Null
    Write-Output "MCP_CLEAN: No MCP server indicators found"
    exit 0
}
