param(
  [Parameter(Mandatory=$true)][string]$BinaryPath
)
$ErrorActionPreference = 'Stop'
$serviceName = 'SSLGuardServer'
$installScript = Join-Path $PSScriptRoot 'install-server-windows.ps1'
$uninstallScript = Join-Path $PSScriptRoot 'uninstall-server-windows.ps1'
$runId = if ($env:GITHUB_RUN_ID) { $env:GITHUB_RUN_ID } else { [Guid]::NewGuid().ToString('N') }
$dataDir = Join-Path $env:ProgramData ("SSLGuard\Server-CI-" + $runId)
$listenPort = 18443
$http01Port = 18080
$marker = Join-Path $dataDir 'upgrade-preservation-marker.txt'

function Wait-ServiceState([string]$Name, [string]$State, [int]$TimeoutSeconds = 30) {
  $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
  do {
    $service = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if ($null -ne $service -and $service.Status.ToString() -eq $State) { return }
    Start-Sleep -Seconds 1
  } while ((Get-Date) -lt $deadline)
  $actual = if ($null -eq $service) { 'missing' } else { $service.Status.ToString() }
  throw "Service $Name did not reach $State; current state: $actual"
}

function Wait-ServiceRemoved([string]$Name, [int]$TimeoutSeconds = 30) {
  $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
  do {
    $service = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if ($null -eq $service) { return }
    Start-Sleep -Seconds 1
  } while ((Get-Date) -lt $deadline)
  throw "Service $Name still exists after uninstall."
}

function Test-ServerHealth([int]$Port) {
  $uri = "https://127.0.0.1:$Port/healthz"
  $deadline = (Get-Date).AddSeconds(30)
  do {
    try {
      $response = Invoke-WebRequest -Uri $uri -SkipCertificateCheck -TimeoutSec 5
      if ($response.StatusCode -eq 200 -and $response.Content -match '"status":"ok"') { return }
    } catch {
      Start-Sleep -Seconds 1
    }
  } while ((Get-Date) -lt $deadline)
  throw "SSLGuard Server health endpoint did not become ready at $uri."
}

if (-not (Test-Path -LiteralPath $BinaryPath -PathType Leaf)) {
  throw "Server binary not found: $BinaryPath"
}
if (Get-Service -Name $serviceName -ErrorAction SilentlyContinue) {
  throw "$serviceName already exists on this runner; refusing to alter an unrelated service."
}

try {
  & $installScript -BinaryPath $BinaryPath -Listen "127.0.0.1:$listenPort" -DataDir $dataDir -ServerNames 'localhost,127.0.0.1' -Http01Port $http01Port
  Wait-ServiceState $serviceName 'Running'
  Test-ServerHealth $listenPort

  $service = Get-CimInstance Win32_Service -Filter "Name='$serviceName'"
  if ($service.StartMode -ne 'Auto') {
    throw "Service start mode is $($service.StartMode), expected Auto."
  }
  $originalPathName = $service.PathName
  New-Item -ItemType File -Path $marker -Value 'preserve-this-data' -Force | Out-Null

  # Re-run the installer without configuration arguments to exercise an in-place upgrade.
  try {
    & $installScript -BinaryPath $BinaryPath
  } catch {
    Write-Host 'Windows service upgrade diagnostics:'
    Get-Service -Name $serviceName -ErrorAction SilentlyContinue | Format-List *
    Get-CimInstance Win32_Service -Filter "Name='$serviceName'" | Format-List State,StartMode,ExitCode,ServiceSpecificExitCode,PathName
    & sc.exe queryex $serviceName
    $targetBinary = Join-Path $env:ProgramFiles 'SSLGuard\Server\sslguard-server.exe'
    $probeArgs = '--listen=127.0.0.1:' + $listenPort + ' --data-dir="' + $dataDir + '" --server-names=localhost,127.0.0.1 --http-01-port=' + $http01Port + ' --allow-private-probes=false'
    $stdout = Join-Path $env:TEMP 'sslguard-server-restart.stdout.log'
    $stderr = Join-Path $env:TEMP 'sslguard-server-restart.stderr.log'
    $probe = Start-Process -FilePath $targetBinary -ArgumentList $probeArgs -PassThru -NoNewWindow -RedirectStandardOutput $stdout -RedirectStandardError $stderr
    Start-Sleep -Seconds 3
    if ($probe.HasExited) {
      Write-Host "Interactive startup exit code: $($probe.ExitCode)"
      if (Test-Path $stdout) { Get-Content $stdout }
      if (Test-Path $stderr) { Get-Content $stderr }
    } else {
      Stop-Process -Id $probe.Id -Force
      Write-Host 'Interactive startup succeeded; the SCM service failure is isolated to service hosting.'
    }
    Get-NetTCPConnection -LocalPort $listenPort -ErrorAction SilentlyContinue | Format-Table -AutoSize
    Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Service Control Manager'; StartTime = (Get-Date).AddMinutes(-5) } -MaxEvents 20 -ErrorAction SilentlyContinue | Format-List TimeCreated,Id,LevelDisplayName,Message
    throw
  }
  Wait-ServiceState $serviceName 'Running'
  Test-ServerHealth $listenPort
  $upgraded = Get-CimInstance Win32_Service -Filter "Name='$serviceName'"
  if ($upgraded.PathName -ne $originalPathName) {
    throw 'Upgrade changed the existing Windows service command line.'
  }
  if (-not (Test-Path -LiteralPath $marker)) {
    throw 'Upgrade did not preserve existing server data.'
  }

  Stop-Service -Name $serviceName -Force
  Wait-ServiceState $serviceName 'Stopped'
  Start-Service -Name $serviceName
  Wait-ServiceState $serviceName 'Running'
  Test-ServerHealth $listenPort

  # Default uninstall must remove the service but preserve the Vault/data directory.
  & $uninstallScript
  Wait-ServiceRemoved $serviceName
  if (-not (Test-Path -LiteralPath $marker)) {
    throw 'Default uninstall removed server data.'
  }

  # Purge is explicit and must remove only the selected SSLGuard data directory.
  & $uninstallScript -PurgeData -DataDir $dataDir
  if (Test-Path -LiteralPath $dataDir) {
    throw 'Explicit purge did not remove the server data directory.'
  }
  Write-Host 'Windows Server SCM install, health, stop/start, upgrade preservation, uninstall, and purge acceptance passed.'
} finally {
  $service = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
  if ($null -ne $service) {
    if ($service.Status -ne 'Stopped') {
      Stop-Service -Name $serviceName -Force -ErrorAction SilentlyContinue
      try { Wait-ServiceState $serviceName 'Stopped' } catch { }
    }
    & sc.exe delete $serviceName | Out-Null
  }
  if (Test-Path -LiteralPath $dataDir) {
    & $uninstallScript -PurgeData -DataDir $dataDir
  }
}
) {
      $stdout = Join-Path $env:TEMP 'sslguard-server-restart.stdout.log'
      $stderr = Join-Path $env:TEMP 'sslguard-server-restart.stderr.log'
      $probe = Start-Process -FilePath $Matches['exe'] -ArgumentList $Matches['args'] -PassThru -NoNewWindow -RedirectStandardOutput $stdout -RedirectStandardError $stderr
      Start-Sleep -Seconds 3
      if ($probe.HasExited) {
        Write-Host "Interactive startup exit code: $($probe.ExitCode)"
        if (Test-Path $stdout) { Get-Content $stdout }
        if (Test-Path $stderr) { Get-Content $stderr }
      } else {
        Stop-Process -Id $probe.Id -Force
        Write-Host 'Interactive startup succeeded; the SCM service failure is isolated to service hosting.'
      }
    }
    Get-NetTCPConnection -LocalPort $listenPort -ErrorAction SilentlyContinue | Format-Table -AutoSize
    Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Service Control Manager'; StartTime = (Get-Date).AddMinutes(-5) } -MaxEvents 20 -ErrorAction SilentlyContinue | Format-List TimeCreated,Id,LevelDisplayName,Message
    throw
  }
  Wait-ServiceState $serviceName 'Running'
  Test-ServerHealth $listenPort
  $upgraded = Get-CimInstance Win32_Service -Filter "Name='$serviceName'"
  if ($upgraded.PathName -ne $originalPathName) {
    throw 'Upgrade changed the existing Windows service command line.'
  }
  if (-not (Test-Path -LiteralPath $marker)) {
    throw 'Upgrade did not preserve existing server data.'
  }

  Stop-Service -Name $serviceName -Force
  Wait-ServiceState $serviceName 'Stopped'
  Start-Service -Name $serviceName
  Wait-ServiceState $serviceName 'Running'
  Test-ServerHealth $listenPort

  # Default uninstall must remove the service but preserve the Vault/data directory.
  & $uninstallScript
  Wait-ServiceRemoved $serviceName
  if (-not (Test-Path -LiteralPath $marker)) {
    throw 'Default uninstall removed server data.'
  }

  # Purge is explicit and must remove only the selected SSLGuard data directory.
  & $uninstallScript -PurgeData -DataDir $dataDir
  if (Test-Path -LiteralPath $dataDir) {
    throw 'Explicit purge did not remove the server data directory.'
  }
  Write-Host 'Windows Server SCM install, health, stop/start, upgrade preservation, uninstall, and purge acceptance passed.'
} finally {
  $service = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
  if ($null -ne $service) {
    if ($service.Status -ne 'Stopped') {
      Stop-Service -Name $serviceName -Force -ErrorAction SilentlyContinue
      try { Wait-ServiceState $serviceName 'Stopped' } catch { }
    }
    & sc.exe delete $serviceName | Out-Null
  }
  if (Test-Path -LiteralPath $dataDir) {
    & $uninstallScript -PurgeData -DataDir $dataDir
  }
}
