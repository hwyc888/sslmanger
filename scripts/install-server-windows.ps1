param(
  [Parameter(Mandatory=$true)][string]$BinaryPath,
  [string]$Listen,
  [string]$DataDir,
  [string]$ServerNames,
  [int]$Http01Port,
  [string]$TlsCert,
  [string]$TlsKey,
  [bool]$AllowPrivateProbes = $false
)
$ErrorActionPreference = 'Stop'
$serviceName = 'SSLGuardServer'
$installDir = Join-Path $env:ProgramFiles 'SSLGuard\Server'
$defaultDataDir = Join-Path $env:ProgramData 'SSLGuard\Server'
$targetBinary = Join-Path $installDir 'sslguard-server.exe'

$currentPrincipal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $currentPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw 'Run this installer from an elevated PowerShell session.'
}
if (-not (Test-Path -LiteralPath $BinaryPath -PathType Leaf)) {
  throw "Server binary not found: $BinaryPath"
}
if ([bool]$TlsCert -ne [bool]$TlsKey) {
  throw 'Specify both -TlsCert and -TlsKey, or neither.'
}
if ($PSBoundParameters.ContainsKey('Http01Port') -and ($Http01Port -lt 1 -or $Http01Port -gt 65535)) {
  throw '-Http01Port must be between 1 and 65535.'
}
if ($TlsCert -and (-not (Test-Path -LiteralPath $TlsCert -PathType Leaf) -or -not (Test-Path -LiteralPath $TlsKey -PathType Leaf))) {
  throw 'TLS certificate and key files must both exist.'
}

$existingService = Get-CimInstance Win32_Service -Filter "Name='$serviceName'" -ErrorAction SilentlyContinue
$existingArgs = ''
$wasRunning = $false
$effectiveDataDir = $defaultDataDir
if ($null -ne $existingService) {
  $serviceState = Get-Service -Name $serviceName
  $wasRunning = $serviceState.Status -eq 'Running'
  if ($existingService.PathName -notmatch '^\s*"(?<exe>[^"]+)"\s*(?<args>.*)$') {
    throw 'Existing service command line is not in the expected quoted format; inspect it before upgrading.'
  }
  $existingArgs = $Matches['args']
  if ($existingArgs -match '--data-dir(?:=|\s+)(?:"(?<quoted>[^"]+)"|(?<plain>\S+))') {
    if ($Matches['quoted']) { $effectiveDataDir = $Matches['quoted'] } else { $effectiveDataDir = $Matches['plain'] }
  }
}

$configOverride = @('Listen','DataDir','ServerNames','Http01Port','TlsCert','TlsKey','AllowPrivateProbes') |
  Where-Object { $PSBoundParameters.ContainsKey($_) } |
  Select-Object -First 1
if ($null -ne $configOverride -or $null -eq $existingService) {
  if ($PSBoundParameters.ContainsKey('DataDir')) { $effectiveDataDir = [System.IO.Path]::GetFullPath($DataDir) }
  $effectiveListen = if ($Listen) { $Listen } else { '0.0.0.0:8443' }
  $effectiveNames = if ($PSBoundParameters.ContainsKey('ServerNames')) { $ServerNames } else { '' }
  $effectivePort = if ($PSBoundParameters.ContainsKey('Http01Port')) { $Http01Port } else { 80 }
  $arguments = @(
    '--listen=' + $effectiveListen,
    '--data-dir="' + $effectiveDataDir + '"',
    '--server-names=' + $effectiveNames,
    '--http-01-port=' + $effectivePort,
    '--allow-private-probes=' + ([string]$AllowPrivateProbes).ToLowerInvariant()
  )
  if ($TlsCert) {
    $arguments += '--tls-cert="' + [System.IO.Path]::GetFullPath($TlsCert) + '"'
    $arguments += '--tls-key="' + [System.IO.Path]::GetFullPath($TlsKey) + '"'
  }
  $serviceArguments = $arguments -join ' '
} else {
  $serviceArguments = $existingArgs
  # Migrate the old default listener; clear names only when they also match the old default.
  if ($serviceArguments -match '(?<!\S)--listen=127\.0\.0\.1:8443(?=\s|$)') {
    $serviceArguments = $serviceArguments -replace '(?<!\S)--listen=127\.0\.0\.1:8443(?=\s|$)', '--listen=0.0.0.0:8443'
    $serviceArguments = $serviceArguments -replace '(?<!\S)--server-names=localhost,127\.0\.0\.1(?=\s|$)', '--server-names='
  }
}

$protectedDataRoot = [System.IO.Path]::GetFullPath((Join-Path $env:ProgramData 'SSLGuard')).TrimEnd('\') + '\'
$effectiveDataDir = [System.IO.Path]::GetFullPath($effectiveDataDir).TrimEnd('\')
if (-not $effectiveDataDir.StartsWith($protectedDataRoot, [System.StringComparison]::OrdinalIgnoreCase)) {
  throw "Server data must be stored under $protectedDataRoot to prevent broad ACL changes."
}

$preflight = Start-Process -FilePath $BinaryPath -ArgumentList ('--check-config ' + $serviceArguments) -Wait -PassThru -NoNewWindow
if ($preflight.ExitCode -ne 0) {
  throw "SSLGuard Server configuration preflight failed with exit code $($preflight.ExitCode)."
}

New-Item -ItemType Directory -Force -Path $installDir,$effectiveDataDir | Out-Null
if ($wasRunning) {
  Stop-Service -Name $serviceName -Force
  (Get-Service -Name $serviceName).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
}

$tempBinary = Join-Path $installDir 'sslguard-server.exe.new'
Copy-Item -LiteralPath $BinaryPath -Destination $tempBinary -Force
Move-Item -LiteralPath $tempBinary -Destination $targetBinary -Force

# Apply the restrictive ACL on first installation only. Upgrades must preserve
# existing data-file ACLs and ownership instead of recursively rewriting them.
if ($null -eq $existingService) {
  & icacls.exe $effectiveDataDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' /T /C | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'Failed to protect the server data directory ACL.' }
}

$binPath = '"{0}" {1}' -f $targetBinary, $serviceArguments
if ($null -eq $existingService) {
  & sc.exe create $serviceName binPath= $binPath start= auto obj= LocalSystem | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'Failed to create SSLGuardServer service.' }
} else {
  & sc.exe config $serviceName binPath= $binPath obj= LocalSystem start= auto | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'Failed to update SSLGuardServer service configuration.' }
}
& sc.exe description $serviceName 'SSLGuard TLS certificate management control center' | Out-Null
& sc.exe failure $serviceName reset= 86400 actions= restart/5000/restart/15000/restart/30000 | Out-Null

if ($null -eq $existingService -or $wasRunning) {
  Start-Service -Name $serviceName
  (Get-Service -Name $serviceName).WaitForStatus('Running', [TimeSpan]::FromSeconds(30))
  Write-Host 'SSLGuard Server service installed/upgraded and running.'
} else {
  Write-Host 'SSLGuard Server binary upgraded; the existing stopped service state was preserved.'
}
Write-Host "Service: $serviceName (LocalSystem)"
Write-Host "Data: $effectiveDataDir"
Write-Host 'The bootstrap administrator token is created in admin.token on first start.'
