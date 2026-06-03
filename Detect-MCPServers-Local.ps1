<#
.SYNOPSIS
    Detect-MCPServers-Local.ps1 - Enterprise MCP Server Discovery (Local)
.DESCRIPTION
    Detects locally running MCP servers via:
    - Config file parsing (Claude, VS Code, Cursor, Windsurf, Copilot CLI, etc.)
    - Process inspection (node, python, npx, uvx, deno patterns)
    - Network port scanning with SSE/HTTP probing
    - Named pipe enumeration
    - Registry & scheduled task scan
    - Docker container inspection
    - WSL environment detection
    - Package manager scan (npm, pip, pipx, pnpm, yarn, bun, conda, uv)
    - Environment variable scan
    - stdio MCP process detection via command-line analysis
.AUTHOR
    Microsoft Security Engineering
.VERSION
    2.0.0
.NOTES
    Run as: Administrator preferred (for full process details)
    Compatible: Windows 10/11, Windows Server 2019+
#>

[CmdletBinding()]
param(
    [switch]$ExportJson,
    [switch]$ExportCsv,
    [string]$OutputPath = "$env:TEMP\MCP_Discovery_$(Get-Date -Format 'yyyyMMdd_HHmmss')",
    [int[]]$AdditionalPorts = @(),
    [switch]$SkipPackages,
    [switch]$SkipPortProbe,
    [switch]$DeepScan
)

$ErrorActionPreference = "SilentlyContinue"
$script:Findings = [System.Collections.Generic.List[PSCustomObject]]::new()
$script:StartTime = Get-Date

# ─── Shared Constants ─────────────────────────────────────────────────────────

$script:MCPProcessPatterns = @(
    '@modelcontextprotocol',
    'mcp-server',
    'mcp_server',
    '@anthropic',
    'fastmcp',
    'server-filesystem',
    'server-github',
    'server-slack',
    'server-postgres',
    'server-brave-search',
    'mcp-.*server',
    'mcp\.server',
    'uvx.*mcp',
    'stdio_server',
    'claude.*mcp',
    'mcphost',
    'mcp-proxy',
    'supergateway',
    'smithery',
    'mcpo'
)

$script:MCPPorts = @(
    3000, 3001, 3002, 3100, 3333,
    4000, 4001,
    5000, 5001, 5555,
    7654,
    8000, 8001, 8080, 8443, 8888,
    9000, 9001,
    11434
) + $AdditionalPorts | Select-Object -Unique

$script:ExcludedDirs = @(
    'node_modules', '.git', '.venv', '__pycache__', 'AppData\Local\Temp',
    'AppData\Local\Microsoft', 'AppData\Local\Google', 'AppData\Local\Mozilla',
    '.nuget', '.npm', '.cache', 'OneDrive', '.conda', 'miniconda3', 'anaconda3'
)

# ─── Helpers ──────────────────────────────────────────────────────────────────

function Write-Section ($title) {
    Write-Host "`n━━━ $title ━━━" -ForegroundColor Cyan
}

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

function Add-Finding {
    param(
        [string]$Category,
        [string]$Source,
        [string]$Detail,
        [string]$Risk = "Medium",
        [string]$Confidence = "Candidate",
        [string]$Evidence = "",
        [int]$ProcessId = 0
    )
    $f = [PSCustomObject]@{
        Timestamp  = (Get-Date -Format "yyyy-MM-ddTHH:mm:ss")
        Hostname   = $env:COMPUTERNAME
        User       = "$env:USERDOMAIN\$env:USERNAME"
        Category   = $Category
        Source     = $Source
        Detail     = (Invoke-Redact $Detail)
        Risk       = $Risk
        Confidence = $Confidence
        Evidence   = (Invoke-Redact $Evidence)
        PID        = $ProcessId
    }
    $script:Findings.Add($f)
}

function Get-MCPConfigPaths {
    # Returns comprehensive list of known MCP config file locations
    $paths = @(
        # Claude Desktop
        "$env:APPDATA\Claude\claude_desktop_config.json",
        "$env:LOCALAPPDATA\Claude\claude_desktop_config.json",
        # VS Code
        "$env:APPDATA\Code\User\settings.json",
        "$env:APPDATA\Code\User\mcp.json",
        # VS Code Insiders
        "$env:APPDATA\Code - Insiders\User\settings.json",
        "$env:APPDATA\Code - Insiders\User\mcp.json",
        # Cursor
        "$env:APPDATA\Cursor\User\settings.json",
        "$env:LOCALAPPDATA\Programs\cursor\resources\app\settings.json",
        "$env:USERPROFILE\.cursor\mcp.json",
        # Windsurf
        "$env:APPDATA\Windsurf\User\settings.json",
        "$env:APPDATA\Windsurf\User\mcp.json",
        # VSCodium
        "$env:APPDATA\VSCodium\User\settings.json",
        "$env:APPDATA\VSCodium\User\mcp.json",
        # Copilot CLI
        "$env:USERPROFILE\.copilot\mcp-config.json",
        # Claude Code
        "$env:USERPROFILE\.claude.json",
        "$env:USERPROFILE\.claude\settings.json",
        "$env:USERPROFILE\.claude\settings.local.json",
        # Generic
        "$env:USERPROFILE\.mcp\config.json",
        "$env:USERPROFILE\.mcp.json"
    )
    return $paths
}

# ─── 1. MCP CONFIG FILE DISCOVERY ─────────────────────────────────────────────

function Find-MCPConfigFiles {
    Write-Section "MCP Configuration Files"

    $configPaths = Get-MCPConfigPaths

    # Search project directories for MCP config files (targeted names first)
    $searchRoots = @(
        $env:USERPROFILE,
        "C:\Projects",
        "C:\Repos",
        "C:\Dev",
        "C:\src"
    ) | Where-Object { Test-Path $_ }

    $targetFilenames = @(
        'claude_desktop_config.json', 'mcp.json', 'mcp-config.json',
        'mcp_config.json', '.mcp.json'
    )

    foreach ($root in $searchRoots) {
        $found = Get-ChildItem -Path $root -Recurse -Depth 4 `
            -Include $targetFilenames -ErrorAction SilentlyContinue |
            Where-Object {
                $excluded = $false
                foreach ($dir in $script:ExcludedDirs) {
                    if ($_.FullName -match [regex]::Escape($dir)) { $excluded = $true; break }
                }
                -not $excluded
            } |
            Select-Object -First 50
        $configPaths += $found.FullName
    }

    # Also look for workspace-level .vscode/mcp.json
    foreach ($root in $searchRoots) {
        $vscodeMcp = Get-ChildItem -Path $root -Recurse -Depth 3 `
            -Filter "mcp.json" -ErrorAction SilentlyContinue |
            Where-Object { $_.Directory.Name -eq '.vscode' } |
            Select-Object -First 20
        $configPaths += $vscodeMcp.FullName
    }

    foreach ($path in ($configPaths | Where-Object { $_ } | Select-Object -Unique)) {
        if (-not (Test-Path $path)) { continue }
        try {
            $content = Get-Content $path -Raw -ErrorAction Stop | ConvertFrom-Json
            $hasMCP = $false

            # Claude Desktop / standard format: { mcpServers: { name: { command, args, env } } }
            if ($content.mcpServers) {
                $hasMCP = $true
                foreach ($srv in $content.mcpServers.PSObject.Properties) {
                    $cmd = $srv.Value.command
                    $srvArgs = ($srv.Value.args -join " ")
                    $envVars = if ($srv.Value.env) {
                        ($srv.Value.env.PSObject.Properties | ForEach-Object { "$($_.Name)=[REDACTED]" }) -join ", "
                    } else { "" }
                    $risk = if ($envVars -match "API_KEY|TOKEN|SECRET|PASSWORD") { "High" } else { "Medium" }
                    Add-Finding -Category "Config:stdio" `
                        -Source $path `
                        -Detail "Server: '$($srv.Name)' | cmd: $cmd $srvArgs" `
                        -Risk $risk `
                        -Confidence "Confirmed" `
                        -Evidence "env vars: $envVars"
                }
            }

            # Nested mcp.servers format
            if ($content.mcp -and $content.mcp.servers) {
                $hasMCP = $true
                foreach ($srv in $content.mcp.servers.PSObject.Properties) {
                    $cmd = $srv.Value.command
                    $srvArgs = if ($srv.Value.args) { ($srv.Value.args -join " ") } else { "" }
                    Add-Finding -Category "Config:stdio" `
                        -Source $path `
                        -Detail "Server: '$($srv.Name)' | cmd: $cmd $srvArgs" `
                        -Risk "Medium" `
                        -Confidence "Confirmed"
                }
            }

            # VS Code settings mcp.servers key
            if ($content.'mcp.servers') {
                $hasMCP = $true
                foreach ($srv in $content.'mcp.servers'.PSObject.Properties) {
                    Add-Finding -Category "Config:VSCode" `
                        -Source $path `
                        -Detail "Server: '$($srv.Name)' in VS Code mcp.servers" `
                        -Risk "Medium" `
                        -Confidence "Confirmed"
                }
            }

            # Claude section in settings
            if ($content.claude -and -not $hasMCP) {
                $hasMCP = $true
                Add-Finding -Category "Config:VSCode" `
                    -Source $path `
                    -Detail "Claude config section detected" `
                    -Risk "Medium" `
                    -Confidence "Likely"
            }

            if (-not $hasMCP) {
                $raw = Get-Content $path -Raw
                if ($raw -match '"mcpServers"|"mcp_server"|"modelContextProtocol"|"mcp\.servers"') {
                    Add-Finding -Category "Config:Generic" `
                        -Source $path `
                        -Detail "MCP keyword found in config file" `
                        -Risk "Low" `
                        -Confidence "Candidate" `
                        -Evidence "Requires manual review"
                }
            }
        } catch {
            $raw = Get-Content $path -Raw -ErrorAction SilentlyContinue
            if ($raw -match "mcpServers|mcp_server|modelContextProtocol") {
                Add-Finding -Category "Config:ParseError" `
                    -Source $path `
                    -Detail "MCP keywords found but JSON parse failed" `
                    -Risk "Low" `
                    -Confidence "Candidate"
            }
        }
    }
}

# ─── 2. PROCESS INSPECTION ────────────────────────────────────────────────────

function Find-MCPProcesses {
    Write-Section "Process Inspection"

    $processes = Get-CimInstance Win32_Process -ErrorAction SilentlyContinue |
        Select-Object ProcessId, ParentProcessId, Name, CommandLine, ExecutablePath

    $matchedPIDs = @{}

    foreach ($proc in $processes) {
        if (-not $proc.CommandLine) { continue }
        $cmdLine = "$($proc.CommandLine) $($proc.ExecutablePath)"
        foreach ($pattern in $script:MCPProcessPatterns) {
            if ($cmdLine -match $pattern) {
                if (-not $matchedPIDs.ContainsKey($proc.ProcessId)) {
                    $owner = try { ($proc | Invoke-CimMethod -MethodName GetOwner -ErrorAction SilentlyContinue).User } catch { "Unknown" }
                    $risk = if ($cmdLine -match "password|secret|token|apikey|api_key") { "High" } else { "Medium" }
                    Add-Finding -Category "Process:MCP" `
                        -Source "PID:$($proc.ProcessId)" `
                        -Detail "$($proc.Name) | Owner: $owner" `
                        -Risk $risk `
                        -Confidence "Confirmed" `
                        -Evidence $proc.CommandLine `
                        -ProcessId $proc.ProcessId
                    $matchedPIDs[$proc.ProcessId] = $true
                }
                break
            }
        }
    }

    # Flag runtime processes with stdio/RPC patterns (only if not already matched)
    $runtimeProcs = $processes | Where-Object {
        $_.Name -match "^(node|python|python3|uvx|npx|deno|bun)\.exe$" -and
        -not $matchedPIDs.ContainsKey($_.ProcessId)
    }
    foreach ($proc in $runtimeProcs) {
        if ($proc.CommandLine -match "stdio|jsonrpc|json-rpc|rpc_server|mcp") {
            $owner = try { ($proc | Invoke-CimMethod -MethodName GetOwner -ErrorAction SilentlyContinue).User } catch { "Unknown" }
            Add-Finding -Category "Process:Runtime" `
                -Source "PID:$($proc.ProcessId)" `
                -Detail "$($proc.Name) with stdio/RPC pattern | Owner: $owner" `
                -Risk "Medium" `
                -Confidence "Likely" `
                -Evidence $proc.CommandLine `
                -ProcessId $proc.ProcessId
            $matchedPIDs[$proc.ProcessId] = $true
        }
    }
}

# ─── 3. NETWORK / PORT SCANNING ───────────────────────────────────────────────

function Find-MCPNetworkEndpoints {
    Write-Section "Network Port Scanning"

    # Use Get-NetTCPConnection for IPv4+IPv6 support
    $listeners = @()
    try {
        $listeners = Get-NetTCPConnection -State Listen -ErrorAction Stop |
            Where-Object { $_.LocalPort -in $script:MCPPorts } |
            Select-Object LocalAddress, LocalPort, OwningProcess
    } catch {
        # Fallback to netstat for older systems
        $netLines = netstat -ano 2>$null | Select-String "LISTENING"
        foreach ($line in $netLines) {
            if ($line -match "[\[\s]*([\d\.:]+?)[\]]*:(\d+)\s+.*LISTENING\s+(\d+)") {
                $port = [int]$Matches[2]
                if ($port -in $script:MCPPorts) {
                    $listeners += [PSCustomObject]@{
                        LocalAddress = $Matches[1]
                        LocalPort = $port
                        OwningProcess = [int]$Matches[3]
                    }
                }
            }
        }
    }

    foreach ($entry in $listeners) {
        $proc = Get-Process -Id $entry.OwningProcess -ErrorAction SilentlyContinue
        $procName = if ($proc) { $proc.Name } else { "Unknown(PID:$($entry.OwningProcess))" }

        # Only probe if the owning process is a typical MCP runtime or if DeepScan
        $shouldProbe = $false
        if (-not $SkipPortProbe) {
            if ($procName -match "node|python|python3|uvx|npx|deno|bun|dotnet|java") {
                $shouldProbe = $true
            } elseif ($DeepScan) {
                $shouldProbe = $true
            }
        }

        $isMCP = $false
        $confidence = "Candidate"
        $probeResult = ""

        if ($shouldProbe) {
            # Probe root endpoint
            try {
                $resp = Invoke-WebRequest -Uri "http://localhost:$($entry.LocalPort)" `
                    -TimeoutSec 2 -UseBasicParsing -ErrorAction Stop
                if ($resp.Content -match "mcp|model.context.protocol|jsonrpc|tools/list") {
                    $isMCP = $true
                    $probeResult = "HTTP probe: MCP response confirmed"
                    $confidence = "Confirmed"
                }
            } catch { }

            # Probe /sse independently
            try {
                $sseResp = Invoke-WebRequest -Uri "http://localhost:$($entry.LocalPort)/sse" `
                    -TimeoutSec 2 -UseBasicParsing -ErrorAction Stop
                if ($sseResp.Headers.'Content-Type' -match "text/event-stream") {
                    $isMCP = $true
                    $probeResult = "SSE endpoint confirmed at /sse"
                    $confidence = "Confirmed"
                }
            } catch { }

            # Probe /mcp endpoint
            try {
                $mcpResp = Invoke-WebRequest -Uri "http://localhost:$($entry.LocalPort)/mcp" `
                    -TimeoutSec 2 -UseBasicParsing -ErrorAction Stop
                if ($mcpResp.StatusCode -eq 200) {
                    $isMCP = $true
                    $probeResult = "MCP endpoint confirmed at /mcp"
                    $confidence = "Confirmed"
                }
            } catch { }

            # Also try HTTPS for 8443
            if ($entry.LocalPort -eq 8443 -and -not $isMCP) {
                try {
                    $httpsResp = Invoke-WebRequest -Uri "https://localhost:$($entry.LocalPort)/sse" `
                        -TimeoutSec 2 -UseBasicParsing -SkipCertificateCheck -ErrorAction Stop
                    if ($httpsResp.Headers.'Content-Type' -match "text/event-stream") {
                        $isMCP = $true
                        $probeResult = "HTTPS SSE endpoint confirmed"
                        $confidence = "Confirmed"
                    }
                } catch { }
            }

            if (-not $probeResult) { $probeResult = "No MCP response on probe" }
        } else {
            $probeResult = "Probe skipped (non-runtime process or -SkipPortProbe)"
        }

        $risk = if ($isMCP) { "High" } elseif ($procName -match "node|python") { "Medium" } else { "Low" }
        Add-Finding -Category "Network:Port" `
            -Source "$($entry.LocalAddress):$($entry.LocalPort)" `
            -Detail "Process: $procName (PID:$($entry.OwningProcess))" `
            -Risk $risk `
            -Confidence $confidence `
            -Evidence $probeResult `
            -ProcessId $entry.OwningProcess
    }
}

# ─── 4. NAMED PIPE ENUMERATION ────────────────────────────────────────────────

function Find-MCPNamedPipes {
    Write-Section "Named Pipe Enumeration"

    try {
        $pipes = [System.IO.Directory]::GetFiles('\\.\pipe\') 2>$null
        $mcpPipePatterns = @("mcp", "claude", "anthropic", "modelcontext", "jsonrpc")
        foreach ($pipe in $pipes) {
            $pipeName = Split-Path $pipe -Leaf
            foreach ($pattern in $mcpPipePatterns) {
                if ($pipeName -match $pattern) {
                    Add-Finding -Category "NamedPipe" `
                        -Source "\\.\pipe\$pipeName" `
                        -Detail "Potential MCP transport pipe" `
                        -Risk "Medium" `
                        -Confidence "Likely"
                    break
                }
            }
        }
    } catch {
        Write-Host "  Named pipe enumeration requires elevated privileges" -ForegroundColor Yellow
    }
}

# ─── 5. REGISTRY & SCHEDULED TASKS ───────────────────────────────────────────

function Find-MCPRegistryEntries {
    Write-Section "Registry Scan"

    $regPaths = @(
        "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run",
        "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run",
        "HKCU:\Software\Anthropic",
        "HKLM:\Software\Anthropic",
        "HKCU:\Software\Claude",
        "HKLM:\Software\Claude"
    )

    foreach ($path in $regPaths) {
        if (-not (Test-Path $path)) { continue }
        $keys = Get-ItemProperty -Path $path -ErrorAction SilentlyContinue
        foreach ($prop in $keys.PSObject.Properties | Where-Object { $_.Name -notmatch "^PS" }) {
            if ($prop.Value -match "mcp|claude|modelcontext|anthropic") {
                Add-Finding -Category "Registry" `
                    -Source $path `
                    -Detail "Key: $($prop.Name)" `
                    -Risk "Low" `
                    -Confidence "Likely" `
                    -Evidence $prop.Value
            }
        }
    }

    # Scheduled tasks
    $tasks = Get-ScheduledTask -ErrorAction SilentlyContinue |
        Where-Object { $_.Actions.Execute -match "mcp|claude|anthropic" -or
                       $_.Actions.Arguments -match "mcp|claude|anthropic" }
    foreach ($task in $tasks) {
        Add-Finding -Category "ScheduledTask" `
            -Source $task.TaskPath `
            -Detail $task.TaskName `
            -Risk "Medium" `
            -Confidence "Likely" `
            -Evidence "$($task.Actions.Execute) $($task.Actions.Arguments)"
    }
}

# ─── 6. DOCKER CONTAINERS ────────────────────────────────────────────────────

function Find-MCPDockerContainers {
    Write-Section "Docker Container Scan"

    $dockerAvailable = Get-Command docker -ErrorAction SilentlyContinue
    if (-not $dockerAvailable) { return }

    try {
        $containers = docker ps --format "{{.ID}}|{{.Image}}|{{.Command}}|{{.Ports}}|{{.Names}}" 2>$null
        foreach ($line in $containers) {
            if (-not $line) { continue }
            $parts = $line -split '\|'
            if ($parts.Count -lt 5) { continue }
            $id, $image, $cmd, $ports, $name = $parts[0], $parts[1], $parts[2], $parts[3], $parts[4]

            if ("$image $cmd $name" -match "mcp|modelcontextprotocol|anthropic|fastmcp|claude") {
                Add-Finding -Category "Docker:Container" `
                    -Source "Container:$id" `
                    -Detail "Image: $image | Name: $name" `
                    -Risk "Medium" `
                    -Confidence "Confirmed" `
                    -Evidence "Ports: $ports | Cmd: $cmd"
            }
        }
    } catch { }
}

# ─── 7. WSL DETECTION ─────────────────────────────────────────────────────────

function Find-MCPInWSL {
    Write-Section "WSL Scan"

    $wslAvailable = Get-Command wsl.exe -ErrorAction SilentlyContinue
    if (-not $wslAvailable) { return }

    try {
        $distros = wsl.exe --list --quiet 2>$null | Where-Object { $_ -and $_ -notmatch "^\s*$" }
        foreach ($distro in $distros) {
            $distro = $distro.Trim() -replace '\x00', ''
            if (-not $distro) { continue }

            # Check for MCP configs in WSL home
            $wslConfigs = wsl.exe -d $distro -- bash -c "find ~ -maxdepth 3 -name 'claude_desktop_config.json' -o -name 'mcp.json' -o -name 'mcp-config.json' -o -name '.claude.json' 2>/dev/null" 2>$null
            foreach ($conf in $wslConfigs) {
                if ($conf) {
                    Add-Finding -Category "WSL:Config" `
                        -Source "WSL:$distro" `
                        -Detail "MCP config: $conf" `
                        -Risk "Medium" `
                        -Confidence "Confirmed"
                }
            }

            # Check for running MCP processes in WSL
            $wslProcs = wsl.exe -d $distro -- bash -c "ps aux 2>/dev/null | grep -iE 'mcp|fastmcp|modelcontextprotocol' | grep -v grep" 2>$null
            foreach ($p in $wslProcs) {
                if ($p) {
                    Add-Finding -Category "WSL:Process" `
                        -Source "WSL:$distro" `
                        -Detail "MCP process detected" `
                        -Risk "Medium" `
                        -Confidence "Confirmed" `
                        -Evidence $p
                }
            }
        }
    } catch { }
}

# ─── 8. INSTALLED PACKAGES ────────────────────────────────────────────────────

function Find-MCPInstalledPackages {
    Write-Section "Installed Package Scan"

    if ($SkipPackages) {
        Write-Host "  Skipped (use without -SkipPackages to enable)" -ForegroundColor Yellow
        return
    }

    # npm global packages
    $npmGlobal = npm list -g --depth=0 --json 2>$null | ConvertFrom-Json -ErrorAction SilentlyContinue
    if ($npmGlobal.dependencies) {
        foreach ($pkg in $npmGlobal.dependencies.PSObject.Properties) {
            if ($pkg.Name -match "mcp|@anthropic|modelcontextprotocol|claude") {
                Add-Finding -Category "NPM:Global" `
                    -Source "npm global" `
                    -Detail "$($pkg.Name) v$($pkg.Value.version)" `
                    -Risk "Low" `
                    -Confidence "Confirmed"
            }
        }
    }

    # pnpm global
    if (Get-Command pnpm -ErrorAction SilentlyContinue) {
        $pnpmGlobal = pnpm list -g --json 2>$null | ConvertFrom-Json -ErrorAction SilentlyContinue
        if ($pnpmGlobal) {
            $deps = if ($pnpmGlobal.dependencies) { $pnpmGlobal.dependencies.PSObject.Properties } else { @() }
            foreach ($pkg in $deps) {
                if ($pkg.Name -match "mcp|@anthropic|modelcontextprotocol|claude") {
                    Add-Finding -Category "PNPM:Global" `
                        -Source "pnpm global" `
                        -Detail "$($pkg.Name)" `
                        -Risk "Low" `
                        -Confidence "Confirmed"
                }
            }
        }
    }

    # pip packages
    $pipList = pip list --format=json 2>$null | ConvertFrom-Json -ErrorAction SilentlyContinue
    foreach ($pkg in $pipList) {
        if ($pkg.name -match "mcp|anthropic|fastmcp|langchain.*mcp") {
            Add-Finding -Category "PIP:Package" `
                -Source "pip" `
                -Detail "$($pkg.name) v$($pkg.version)" `
                -Risk "Low" `
                -Confidence "Confirmed"
        }
    }

    # pipx
    if (Get-Command pipx -ErrorAction SilentlyContinue) {
        $pipxList = pipx list --json 2>$null | ConvertFrom-Json -ErrorAction SilentlyContinue
        if ($pipxList.venvs) {
            foreach ($venv in $pipxList.venvs.PSObject.Properties) {
                if ($venv.Name -match "mcp|fastmcp|anthropic") {
                    Add-Finding -Category "PIPX:Package" `
                        -Source "pipx" `
                        -Detail "$($venv.Name)" `
                        -Risk "Low" `
                        -Confidence "Confirmed"
                }
            }
        }
    }

    # uv tool list
    if (Get-Command uv -ErrorAction SilentlyContinue) {
        $uvTools = uv tool list 2>$null
        if ($uvTools) {
            foreach ($line in $uvTools) {
                if ($line -match "mcp|fastmcp|anthropic") {
                    Add-Finding -Category "UV:Tool" `
                        -Source "uv tool" `
                        -Detail $line.Trim() `
                        -Risk "Low" `
                        -Confidence "Confirmed"
                }
            }
        }
    }

    # Winget / MSIX installed apps
    if (Get-Command winget -ErrorAction SilentlyContinue) {
        $wingetApps = winget list 2>$null | Select-String -Pattern "claude|anthropic|mcp" -ErrorAction SilentlyContinue
        foreach ($app in $wingetApps) {
            Add-Finding -Category "WinGet:App" `
                -Source "winget" `
                -Detail $app.ToString().Trim() `
                -Risk "Low" `
                -Confidence "Confirmed"
        }
    }
}

# ─── 9. ENVIRONMENT VARIABLES ─────────────────────────────────────────────────

function Find-MCPEnvironmentVars {
    Write-Section "Environment Variable Scan"

    $mcpEnvPatterns = @(
        "ANTHROPIC_API_KEY", "CLAUDE_API_KEY", "MCP_", "MODEL_CONTEXT",
        "OPENAI_API_KEY", "GITHUB_TOKEN", "SLACK_TOKEN", "NOTION_TOKEN",
        "MCP_SERVER", "CLAUDE_"
    )

    $userEnv = [System.Environment]::GetEnvironmentVariables([System.EnvironmentVariableTarget]::User)
    $machineEnv = [System.Environment]::GetEnvironmentVariables([System.EnvironmentVariableTarget]::Machine)

    foreach ($scope in @("User", "Machine")) {
        $envVars = if ($scope -eq "User") { $userEnv } else { $machineEnv }
        foreach ($key in $envVars.Keys) {
            foreach ($pattern in $mcpEnvPatterns) {
                if ($key -match $pattern) {
                    $risk = if ($key -match "KEY|TOKEN|SECRET|PASSWORD") { "High" } else { "Medium" }
                    Add-Finding -Category "EnvVar:$scope" `
                        -Source "Environment\$scope" `
                        -Detail "Variable: $key" `
                        -Risk $risk `
                        -Confidence "Confirmed" `
                        -Evidence "[VALUE REDACTED - length: $($envVars[$key].Length)]"
                    break
                }
            }
        }
    }
}

# ─── MAIN EXECUTION ───────────────────────────────────────────────────────────

Write-Host ""
Write-Host "  ============================================================" -ForegroundColor Cyan
Write-Host "           MCP Server Discovery - Enterprise Edition v2.0      " -ForegroundColor Cyan
Write-Host "           Microsoft Security | Local Endpoint Scan            " -ForegroundColor Cyan
Write-Host "  ============================================================" -ForegroundColor Cyan
Write-Host ""
Write-Host "  Host: $env:COMPUTERNAME | User: $env:USERNAME | $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')" -ForegroundColor Gray
Write-Host "  Scanning..." -ForegroundColor Gray

Find-MCPConfigFiles
Find-MCPProcesses
Find-MCPNetworkEndpoints
Find-MCPNamedPipes
Find-MCPRegistryEntries
Find-MCPDockerContainers
Find-MCPInWSL
Find-MCPInstalledPackages
Find-MCPEnvironmentVars

# ─── SUMMARY ──────────────────────────────────────────────────────────────────

$elapsed = (Get-Date) - $script:StartTime
$high    = ($script:Findings | Where-Object Risk -eq "High").Count
$medium  = ($script:Findings | Where-Object Risk -eq "Medium").Count
$low     = ($script:Findings | Where-Object Risk -eq "Low").Count

$totalColor = if ($high -gt 0) { "Red" } elseif ($medium -gt 0) { "Yellow" } else { "Green" }

Write-Host ""
Write-Host "  ============================================================" -ForegroundColor $totalColor
Write-Host "  SCAN COMPLETE" -ForegroundColor $totalColor
$summaryLine = "  Total: {0}   High: {1}   Medium: {2}   Low: {3}" -f $script:Findings.Count, $high, $medium, $low
Write-Host $summaryLine -ForegroundColor $totalColor
$durationLine = "  Duration: {0}s" -f $elapsed.TotalSeconds.ToString('F1')
Write-Host $durationLine -ForegroundColor Gray
Write-Host "  ============================================================" -ForegroundColor $totalColor

# Confidence breakdown
Write-Host ""
Write-Host "  CONFIDENCE BREAKDOWN" -ForegroundColor Cyan
Write-Host "  ------------------------------------------------------------" -ForegroundColor DarkGray
$confGroups = $script:Findings | Group-Object Confidence | Sort-Object @{E={switch($_.Name){"Confirmed"{1}"Likely"{2}"Candidate"{3}}}}
foreach ($cg in $confGroups) {
    $color = switch ($cg.Name) { "Confirmed" { "Green" } "Likely" { "Yellow" } "Candidate" { "DarkGray" } }
    Write-Host ("    {0}  {1}" -f $cg.Count.ToString().PadLeft(3), $cg.Name) -ForegroundColor $color
}

# Category Breakdown
Write-Host ""
Write-Host "  FINDINGS BY CATEGORY" -ForegroundColor Cyan
Write-Host "  ------------------------------------------------------------" -ForegroundColor DarkGray
$grouped = $script:Findings | Group-Object Category | Sort-Object Count -Descending
foreach ($g in $grouped) {
    $catHigh = ($g.Group | Where-Object Risk -eq "High").Count
    $catMed  = ($g.Group | Where-Object Risk -eq "Medium").Count
    $riskTag = if ($catHigh -gt 0) { "HIGH" } elseif ($catMed -gt 0) { "MED " } else { "LOW " }
    $tagColor = if ($catHigh -gt 0) { "Red" } elseif ($catMed -gt 0) { "Yellow" } else { "Green" }
    $catLine = "    {0}  {1}" -f $g.Count.ToString().PadLeft(3), $g.Name.PadRight(25)
    Write-Host $catLine -NoNewline -ForegroundColor Gray
    Write-Host "[$riskTag]" -ForegroundColor $tagColor
}

# Unique MCP Servers
$serverNames = $script:Findings |
    Where-Object { $_.Category -match "Config" } |
    ForEach-Object { if ($_.Detail -match "Server: '([^']+)'") { $Matches[1] } } |
    Where-Object { $_ } |
    Sort-Object -Unique

if ($serverNames) {
    $srvCount = @($serverNames).Count
    Write-Host ""
    Write-Host ("  UNIQUE MCP SERVERS ({0})" -f $srvCount) -ForegroundColor Cyan
    Write-Host "  ------------------------------------------------------------" -ForegroundColor DarkGray
    foreach ($s in $serverNames) { Write-Host "    - $s" -ForegroundColor White }
}

# Active MCP Processes (deduplicated by PID)
$activeProcs = $script:Findings | Where-Object { $_.Category -match "Process" -and $_.PID -gt 0 } |
    Sort-Object PID -Unique
if ($activeProcs) {
    $procCount = @($activeProcs).Count
    Write-Host ""
    Write-Host ("  ACTIVE MCP PROCESSES ({0} unique)" -f $procCount) -ForegroundColor Cyan
    Write-Host "  ------------------------------------------------------------" -ForegroundColor DarkGray
    foreach ($p in $activeProcs) {
        Write-Host ("    - PID:{0}  {1}" -f $p.PID, $p.Detail) -ForegroundColor White
    }
}

# High Risk Items
$highItems = $script:Findings | Where-Object Risk -eq "High"
if ($highItems) {
    Write-Host ""
    Write-Host "  !! HIGH RISK FINDINGS !!" -ForegroundColor Red
    Write-Host "  ------------------------------------------------------------" -ForegroundColor DarkGray
    foreach ($item in $highItems) {
        Write-Host ("    - {0} -- {1}" -f $item.Category, $item.Source) -ForegroundColor Red
        Write-Host ("      {0}" -f $item.Detail) -ForegroundColor White
    }
}

Write-Host ""

# ─── Export ───────────────────────────────────────────────────────────────────

if ($ExportJson -or $ExportCsv) {
    $outDir = Split-Path $OutputPath -Parent
    if ($outDir -and -not (Test-Path $outDir)) {
        New-Item -Path $outDir -ItemType Directory -Force | Out-Null
    }
}

if ($ExportJson) {
    $jsonPath = "$OutputPath.json"
    $script:Findings | ConvertTo-Json -Depth 5 | Out-File $jsonPath -Encoding UTF8
    Write-Host "  JSON exported: $jsonPath" -ForegroundColor Cyan
}

if ($ExportCsv) {
    $csvPath = "$OutputPath.csv"
    # CSV formula injection hardening
    $script:Findings | ForEach-Object {
        $obj = $_
        foreach ($prop in $obj.PSObject.Properties) {
            if ($prop.Value -is [string] -and $prop.Value -match '^[=+\-@\t\r]') {
                $prop.Value = "'" + $prop.Value
            }
        }
        $obj
    } | Export-Csv $csvPath -NoTypeInformation -Encoding UTF8
    Write-Host "  CSV exported : $csvPath" -ForegroundColor Cyan
}

# Ensure clean exit code (external tools like wsl/docker may leave non-zero LASTEXITCODE)
cmd /c "exit /b 0" 2>$null

# Return findings to pipeline if output is being piped
if ([Console]::IsOutputRedirected) {
    return $script:Findings
}
