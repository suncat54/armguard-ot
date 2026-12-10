$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
Push-Location -LiteralPath $projectRoot
try {
    python -m armguard demo
    if ($LASTEXITCODE -ne 0) { throw 'ArmGuard demo failed.' }
} finally {
    Pop-Location
}
