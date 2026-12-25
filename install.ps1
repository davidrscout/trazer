$ErrorActionPreference = "Stop"

$dest = Join-Path $env:USERPROFILE ".claude\skills\trazer"
$parent = Split-Path -Parent $dest
if (-not (Test-Path $parent)) {
    New-Item -ItemType Directory -Force -Path $parent | Out-Null
}

if (Test-Path $dest) {
    Write-Host "Updating existing installation at $dest..."
    Remove-Item -Recurse -Force $dest
}

$src = (Get-Location).Path
New-Item -ItemType Directory -Force -Path $dest | Out-Null
robocopy $src $dest /E /XD .git __pycache__ /XF *.db *.db-wal *.db-shm *.pyc /NFL /NDL /NJH /NJS /NC /NS | Out-Null

Write-Host "Trazer installed to $dest"
Write-Host "Restart your AI agent (Claude Code / OpenCode) to load the skill."
