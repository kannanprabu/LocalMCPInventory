# Claude CLI Wrapper - Calls Anthropic API
# Usage: claude "Your prompt here"
# Requires: ANTHROPIC_API_KEY environment variable

param(
    [Parameter(ValueFromRemainingArguments=$true)]
    [string[]]$Arguments
)

if (-not $Arguments -or $Arguments.Count -eq 0) {
    Write-Host "Claude CLI Wrapper" -ForegroundColor Cyan
    Write-Host "Usage: claude 'Your prompt here'" -ForegroundColor Yellow
    Write-Host "Example: claude 'What is PowerShell?'" -ForegroundColor Yellow
    Write-Host ""
    Write-Host "Setup: Set your ANTHROPIC_API_KEY environment variable first" -ForegroundColor Gray
    exit 1
}

$prompt = $Arguments -join ' '
$apiKey = $env:ANTHROPIC_API_KEY

if (-not $apiKey) {
    Write-Host "ERROR: ANTHROPIC_API_KEY environment variable not set" -ForegroundColor Red
    Write-Host ""
    Write-Host "Set it with:" -ForegroundColor Yellow
    Write-Host '  [Environment]::SetEnvironmentVariable("ANTHROPIC_API_KEY", "sk-...", "User")' -ForegroundColor Gray
    Write-Host "Then restart PowerShell" -ForegroundColor Gray
    exit 1
}

Write-Host "Claude: " -ForegroundColor Cyan -NoNewline
Write-Host "$prompt" -ForegroundColor Gray
Write-Host "---" -ForegroundColor Gray

try {
    $headers = @{
        "x-api-key" = $apiKey
        "anthropic-version" = "2023-06-01"
        "content-type" = "application/json"
    }

    $body = @{
        model = "claude-3-5-sonnet-20241022"
        max_tokens = 1024
        messages = @(
            @{
                role = "user"
                content = $prompt
            }
        )
    } | ConvertTo-Json

    $response = Invoke-WebRequest `
        -Uri "https://api.anthropic.com/v1/messages" `
        -Method Post `
        -Headers $headers `
        -Body $body `
        -ErrorAction Stop

    $result = $response.Content | ConvertFrom-Json
    $responseText = $result.content[0].text

    Write-Host $responseText -ForegroundColor White
    Write-Host ""
    Write-Host "---" -ForegroundColor Gray
    Write-Host "Tokens used: Input=$($result.usage.input_tokens), Output=$($result.usage.output_tokens)" -ForegroundColor DarkGray
}
catch {
    Write-Host "ERROR: Failed to call Claude API" -ForegroundColor Red
    Write-Host "$($_.Exception.Message)" -ForegroundColor Red
    exit 1
}
