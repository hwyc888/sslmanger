param(
  [switch]$PurgeData
)
$ErrorActionPreference = 'Stop'
$serviceName = 'SSLGuardAgent'
$installDir = Join-Path $env:ProgramFiles 'SSLGuard'
$dataDir = Join-Path $env:ProgramData 'SSLGuard\Agent'

$currentPrincipal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $currentPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw 'Run this uninstaller from an elevated PowerShell session.'
}

$existingService = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
if ($null -ne $existingService) {
  if ($existingService.Status -ne 'Stopped') {
    Stop-Service -Name $serviceName -Force
    (Get-Service -Name $serviceName).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
  }
  & sc.exe delete $serviceName | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'Failed to delete SSLGuardAgent service.' }
}

if (Test-Path -LiteralPath $installDir) {
  Remove-Item -LiteralPath $installDir -Recurse -Force
}
if ($PurgeData -and (Test-Path -LiteralPath $dataDir)) {
  Remove-Item -LiteralPath $dataDir -Recurse -Force
  Write-Host 'Agent identity and configuration data were purged.'
} else {
  Write-Host "Agent identity and configuration data were preserved in $dataDir."
}
Write-Host 'SSLGuardAgent service and Program Files binaries removed.'
Write-Host 'Certificates in LocalMachine\My were preserved; they may be shared with other services.'
