$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
$env:ALGOSAFE_API_URL = 'http://127.0.0.1:8000'
$env:ALGOSAFE_COLLECTOR_TOKEN = 'local-demo-token-change-before-sharing'
$env:ALGOSAFE_DEMO_TENANT = 'tenant-demo-a'
& .\.venv\Scripts\python.exe -m collector.collector --scenario secret-demo --count 1
