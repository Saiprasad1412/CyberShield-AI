$ErrorActionPreference = "Stop"
Set-Location -LiteralPath $PSScriptRoot
$python = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
if (!(Test-Path -LiteralPath $python)) { throw "Create the D-drive virtual environment first; see README." }
$cache = Join-Path $PSScriptRoot ".test-cache"
New-Item -ItemType Directory -Force -Path $cache,(Join-Path $cache "tmp") | Out-Null
$env:PYTHONDONTWRITEBYTECODE = "1"
$env:MPLCONFIGDIR = $cache
$env:TEMP = Join-Path $cache "tmp"
$env:TMP = $env:TEMP
$env:FLASK_SECRET_KEY = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
$env:CYBERSHIELD_DEMO = "1"
$env:CYBERSHIELD_LOCAL_CAPTURE = "0"
$env:CYBERSHIELD_HISTORY_DB = Join-Path $cache "scan-history.db"
$env:CYBERSHIELD_ACCOUNT_DB = Join-Path $cache "accounts.db"
$env:RENDER = "false"
Write-Host "CyberShield AI local preview: http://127.0.0.1:4290/"
Write-Host "Browser diagnostics need no driver. Press Ctrl+C to stop the preview."
& $python -B -m flask --app app run --host 127.0.0.1 --port 4290