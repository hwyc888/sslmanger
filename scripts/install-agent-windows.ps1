param(
  [Parameter(Mandatory=$true)][string]$BinaryPath,
  [string]$ConfigPath
)
$ErrorActionPreference = 'Stop'
$serviceName = 'SSLGuardAgent'
$installDir = Join-Path $env:ProgramFiles 'SSLGuard'
$dataDir = Join-Path $env:ProgramData 'SSLGuard\Agent'
$targetConfig = Join-Path $dataDir 'agent.json'

$currentPrincipal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $currentPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw 'Run this installer from an elevated PowerShell session.'
}
if (-not (Test-Path -LiteralPath $BinaryPath -PathType Leaf)) {
  throw "Agent binary not found: $BinaryPath"
}
$updaterSource = Join-Path (Split-Path -Parent $BinaryPath) 'sslguard-agent-updater.exe'
if (-not (Test-Path -LiteralPath $updaterSource -PathType Leaf)) {
  throw "Agent updater helper not found: $updaterSource"
}
if ($ConfigPath) {
  if (-not (Test-Path -LiteralPath $ConfigPath -PathType Leaf)) { throw "Agent config not found: $ConfigPath" }
} elseif (-not (Test-Path -LiteralPath $targetConfig -PathType Leaf)) {
  throw "Agent config not found. Supply -ConfigPath for first installation; upgrades can preserve the existing $targetConfig."
}

New-Item -ItemType Directory -Force -Path $installDir,$dataDir | Out-Null
$existingService = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
$wasRunning = $null -ne $existingService -and $existingService.Status -eq 'Running'
if ($wasRunning) {
  Stop-Service -Name $serviceName -Force
  (Get-Service -Name $serviceName).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
}

$targetBinary = Join-Path $installDir 'sslguard-agent.exe'
$tempBinary = Join-Path $installDir 'sslguard-agent.exe.new'
Copy-Item -LiteralPath $BinaryPath -Destination $tempBinary -Force
Move-Item -LiteralPath $tempBinary -Destination $targetBinary -Force
$targetUpdater = Join-Path $installDir 'sslguard-agent-updater.exe'
$tempUpdater = Join-Path $installDir 'sslguard-agent-updater.exe.new'
Copy-Item -LiteralPath $updaterSource -Destination $tempUpdater -Force
Move-Item -LiteralPath $tempUpdater -Destination $targetUpdater -Force
if ($ConfigPath) {
  if (-not [System.StringComparer]::OrdinalIgnoreCase.Equals([System.IO.Path]::GetFullPath($ConfigPath), [System.IO.Path]::GetFullPath($targetConfig))) {
    Copy-Item -LiteralPath $ConfigPath -Destination $targetConfig -Force
  }
}

# The service runs as LocalSystem. Keep the enrolled mTLS identity and config
# readable only by SYSTEM and local Administrators.
& icacls.exe $dataDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' /T /C | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Failed to protect the Agent identity directory ACL.' }

$binPath = '"{0}" run --config "{1}"' -f $targetBinary, $targetConfig
if ($null -eq $existingService) {
  & sc.exe create $serviceName binPath= $binPath start= auto obj= LocalSystem | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'Failed to create SSLGuardAgent service.' }
  $shouldStart = $true
} else {
  & sc.exe config $serviceName binPath= $binPath obj= LocalSystem | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'Failed to update SSLGuardAgent service configuration.' }
  $shouldStart = $wasRunning
}

$rollbackCommand = '"{0}" rollback' -f $targetUpdater
& sc.exe failure $serviceName reset= 60 actions= run/1000 | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Failed to configure Agent updater recovery action.' }
& sc.exe failureflag $serviceName 1 | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Failed to enable Agent updater recovery for service failures.' }
& sc.exe failurecommand $serviceName $rollbackCommand | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Failed to configure Agent updater rollback command.' }

if ($shouldStart) {
  Start-Service -Name $serviceName
  (Get-Service -Name $serviceName).WaitForStatus('Running', [TimeSpan]::FromSeconds(30))
  Write-Host 'SSLGuard Agent service installed/upgraded and running.'
} else {
  Write-Host 'SSLGuard Agent binary upgraded; the existing stopped service state was preserved.'
}
