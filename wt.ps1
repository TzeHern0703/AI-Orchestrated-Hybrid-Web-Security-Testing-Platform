# Run Watchtower in Docker with the local Ollama model (settings in .env).
#   .\wt.ps1 -Target https://your-site.example            # tool checklist shown
#   .\wt.ps1 -Target https://your-site.example -Headless  # every installed tool, no checklist
#   .\wt.ps1 -Target https://your-site.example -Source https://github.com/owner/repo  # black-box + white-box
#   .\wt.ps1 -Report report.pdf                           # PDF of the most recent run
# Only scan targets you own or have written permission to test.
param(
  [string]$Target,
  [string]$Source,
  [switch]$Headless,
  [string]$Report
)
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

if ($Report) {
  docker compose run --rm agentic-pentest python -m watchtower.main --report $Report
  return
}
if (-not $Target) { Write-Host 'Give a target: .\wt.ps1 -Target <url|domain|ip>'; return }

$cmd = @('python', '-m', 'watchtower.main', '-t', $Target)
if ($Source) { $cmd += @('--source', $Source) }
if ($Headless) { $cmd += '--skip-ask-tools' }
docker compose run --rm agentic-pentest @cmd
