$ErrorActionPreference = "Stop"

$src = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $src) { $src = (Get-Location).Path }

$dest = Join-Path $env:USERPROFILE ".config\opencode\skills\trazer"
$parent = Split-Path -Parent $dest
if (-not (Test-Path $parent)) {
    New-Item -ItemType Directory -Force -Path $parent | Out-Null
}

if (Test-Path $dest) {
    Remove-Item -Recurse -Force $dest
}
New-Item -ItemType Directory -Force -Path $dest | Out-Null
robocopy $src $dest /E /XD .git __pycache__ /XF *.db *.db-wal *.db-shm *.pyc /NFL /NDL /NJH /NJS /NC /NS | Out-Null

$cmdDir = Join-Path $env:USERPROFILE ".config\opencode\commands"
$cmdSrc = Join-Path $src "resources\opencode\trazer.md"
if ((Test-Path (Join-Path $env:USERPROFILE ".config\opencode")) -and (Test-Path $cmdSrc)) {
    if (-not (Test-Path $cmdDir)) {
        New-Item -ItemType Directory -Force -Path $cmdDir | Out-Null
    }
    Copy-Item -Path $cmdSrc -Destination (Join-Path $cmdDir "trazer.md") -Force
    Write-Host "OpenCode command /trazer installed to $cmdDir\trazer.md"
}

Write-Host "Trazer installed to OpenCode: $dest"
Write-Host "Restart OpenCode to load the updated skill."
