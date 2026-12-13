param(
  [switch]$PurgeData,
  [string]$DataDir
)
$ErrorActionPreference = 'Stop'
$serviceName = 'SSLGuardServer'
$installDir = Join-Path $env:ProgramFiles 'SSLGuard\Server'
$defaultDataDir = Join-Path $env:ProgramData 'SSLGuard\Server'

$currentPrincipal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $currentPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw 'Run this uninstaller from an elevated PowerShell session.'
}

$existingService = Get-CimInstance Win32_Service -Filter "Name='$serviceName'" -ErrorAction SilentlyContinue
$effectiveDataDir = if ($DataDir) { [System.IO.Path]::GetFullPath($DataDir) } else { $defaultDataDir }
if ($null -ne $existingService -and -not $DataDir) {
  if ($existingService.PathName -match '--data-dir(?:=|\s+)(?:"(?<quoted>[^"]+)"|(?<plain>\S+))') {
    if ($Matches['quoted']) { $effectiveDataDir = $Matches['quoted'] } else { $effectiveDataDir = $Matches['plain'] }
  }
}
$serviceState = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
if ($null -ne $serviceState) {
  if ($serviceState.Status -ne 'Stopped') {
    Stop-Service -Name $serviceName -Force
    (Get-Service -Name $serviceName).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
  }
  & sc.exe delete $serviceName | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'Failed to delete SSLGuardServer service.' }
}

if (Test-Path -LiteralPath $installDir) {
  Remove-Item -LiteralPath $installDir -Recurse -Force
}
if ($PurgeData -and (Test-Path -LiteralPath $effectiveDataDir)) {
  $protectedDataRoot = [System.IO.Path]::GetFullPath((Join-Path $env:ProgramData 'SSLGuard')).TrimEnd('\') + '\'
  $effectiveDataDir = [System.IO.Path]::GetFullPath($effectiveDataDir).TrimEnd('\')
  if (-not $effectiveDataDir.StartsWith($protectedDataRoot, [System.StringComparison]::OrdinalIgnoreCase)) {
    throw "Server data purge is limited to paths under $protectedDataRoot."
  }
  & takeown.exe /F $effectiveDataDir /R /A /D Y
  if ($LASTEXITCODE -ne 0) { throw 'Failed to take ownership of the server data directory for explicit purge.' }
  & icacls.exe $effectiveDataDir /reset /T /C
  if ($LASTEXITCODE -ne 0) { throw 'Failed to reset inherited ACLs for explicit purge.' }
  & icacls.exe $effectiveDataDir /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' /T /C
  if ($LASTEXITCODE -ne 0) { throw 'Failed to grant Administrators access for explicit purge.' }
  Remove-Item -LiteralPath $effectiveDataDir -Recurse -Force
  Write-Host "Server data was purged from $effectiveDataDir."
} else {
  Write-Host "Server data, Vault, Agent CA, database, and admin token were preserved in $effectiveDataDir."
}
Write-Host 'SSLGuardServer service and Program Files binaries removed.'
