param(
  [Parameter(Mandatory=$true)][string]$BinaryPath,
  [Parameter(Mandatory=$true)][string]$ConfigPath
)
$ErrorActionPreference = 'Stop'
$installDir = Join-Path $env:ProgramFiles 'SSLGuard'
$dataDir = Join-Path $env:ProgramData 'SSLGuard\Agent'
New-Item -ItemType Directory -Force -Path $installDir,$dataDir | Out-Null
Copy-Item -LiteralPath $BinaryPath -Destination (Join-Path $installDir 'sslguard-agent.exe') -Force
if (-not (Test-Path -LiteralPath $ConfigPath)) { throw "Agent config not found: $ConfigPath" }
Copy-Item -LiteralPath $ConfigPath -Destination (Join-Path $dataDir 'agent.json') -Force
$exe = Join-Path $installDir 'sslguard-agent.exe'
$config = Join-Path $dataDir 'agent.json'
& sc.exe create SSLGuardAgent binPath= "`"$exe`" run --config `"$config`"" start= auto | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Failed to create SSLGuardAgent service. Check whether it already exists.' }
& sc.exe start SSLGuardAgent | Out-Null
Write-Host 'SSLGuard Agent service installed and started.'
