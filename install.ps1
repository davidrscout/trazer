$ErrorActionPreference = "Stop"

$src = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $src) { $src = (Get-Location).Path }

$dest = Join-Path $env:USERPROFILE ".config\opencode\skills\trazer"
$parent = Split-Path -Parent $dest
if (-not (Test-Path $parent)) {
    New-Item -ItemType Directory -Force -Path $parent | Out-Null
}

# Archive legacy red-team-max installation if present so OpenCode loads only Trazer
$archiveRoot = Join-Path $env:USERPROFILE ".config\opencode\skills-archivo"
foreach ($legacyDir in @(
    (Join-Path $env:USERPROFILE ".config\opencode\skills\red-team-max"),
    (Join-Path $env:USERPROFILE ".config\opencode\skill\red-team-max")
)) {
    if (Test-Path $legacyDir) {
        if (-not (Test-Path $archiveRoot)) {
            New-Item -ItemType Directory -Force -Path $archiveRoot | Out-Null
        }
        $leaf = Split-Path -Leaf (Split-Path -Parent $legacyDir)
        $archDest = Join-Path $archiveRoot ("red-team-max-" + $leaf)
        if (Test-Path $archDest) { Remove-Item -Recurse -Force $archDest }
        Move-Item -Path $legacyDir -Destination $archDest -Force
        Write-Host "Archived legacy skill $legacyDir -> $archDest"
    }
}

if (Test-Path $dest) {
    Remove-Item -Recurse -Force $dest
}
New-Item -ItemType Directory -Force -Path $dest | Out-Null
robocopy $src $dest /E /XD .git __pycache__ /XF *.db *.db-wal *.db-shm *.pyc /NFL /NDL /NJH /NJS /NC /NS | Out-Null

Write-Host "Trazer installed to OpenCode: $dest"
Write-Host "Restart OpenCode to load the updated skill."
