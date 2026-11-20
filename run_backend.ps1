$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
if (!(Test-Path .venv)) { python -m venv .venv }
& .\.venv\Scripts\python.exe -m pip install -r requirements.txt
$env:ALGOSAFE_COLLECTOR_TOKEN = 'local-demo-token-change-before-sharing'
$env:ALGOSAFE_DEMO_TENANT = 'tenant-demo-a'
& .\.venv\Scripts\python.exe -m uvicorn backend.app:app --host 127.0.0.1 --port 8000
