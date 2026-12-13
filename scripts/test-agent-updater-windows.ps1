param(
  [Parameter(Mandatory=$true)][string]$AgentBinaryPath,
  [Parameter(Mandatory=$true)][string]$PreviousAgentBinaryPath,
  [Parameter(Mandatory=$true)][string]$UpdaterBinaryPath
)
$ErrorActionPreference = 'Stop'
$serviceName = 'SSLGuardAgent'
$runId = if ($env:GITHUB_RUN_ID) { $env:GITHUB_RUN_ID } else { [Guid]::NewGuid().ToString('N') }
$testRoot = Join-Path $env:ProgramData ("SSLGuard\Agent-Updater-CI-" + $runId)
$dataDir = Join-Path $testRoot 'SSLGuard\Agent'
$updatesDir = Join-Path $dataDir 'updates'
$installDir = Join-Path $testRoot 'ProgramFiles\SSLGuard'
$agentPath = Join-Path $installDir 'sslguard-agent.exe'
$updaterPath = Join-Path $installDir 'sslguard-agent-updater.exe'
$configPath = Join-Path $dataDir 'agent.json'
$oldVersion = '0.6.0'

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

foreach ($path in @($AgentBinaryPath, $PreviousAgentBinaryPath, $UpdaterBinaryPath)) {
  if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
    throw "Required Agent updater test binary not found: $path"
  }
}
if (Get-Service -Name $serviceName -ErrorAction SilentlyContinue) {
  throw "$serviceName already exists on this runner; refusing to alter an unrelated service."
}

$originalProgramData = $env:PROGRAMDATA
try {
  $env:PROGRAMDATA = $testRoot
  New-Item -ItemType Directory -Force -Path $dataDir,$updatesDir,$installDir | Out-Null
  Copy-Item -LiteralPath $AgentBinaryPath -Destination $agentPath
  Copy-Item -LiteralPath $UpdaterBinaryPath -Destination $updaterPath

  $rsa = [System.Security.Cryptography.RSA]::Create(2048)
  $request = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
    'CN=sslguard-agent-updater-ci',
    $rsa,
    [System.Security.Cryptography.HashAlgorithmName]::SHA256,
    [System.Security.Cryptography.RSASignaturePadding]::Pkcs1
  )
  $certificate = $request.CreateSelfSigned((Get-Date).AddMinutes(-5), (Get-Date).AddDays(1))
  $utf8 = [System.Text.UTF8Encoding]::new($false)
  [System.IO.File]::WriteAllText((Join-Path $dataDir 'agent.crt'), $certificate.ExportCertificatePem(), $utf8)
  [System.IO.File]::WriteAllText((Join-Path $dataDir 'agent.key'), $rsa.ExportPkcs8PrivateKeyPem(), $utf8)
  $certificate.Dispose()
  $rsa.Dispose()

  $config = @{
    serverUrl = 'https://127.0.0.1:1'
    agentId = 'agent-updater-ci'
    name = 'Agent updater CI'
    certFile = (Join-Path $dataDir 'agent.crt')
    keyFile = (Join-Path $dataDir 'agent.key')
  } | ConvertTo-Json -Compress
  [System.IO.File]::WriteAllText($configPath, $config, $utf8)
  $probeStdout = Join-Path $testRoot 'agent-probe.stdout.log'
  $probeStderr = Join-Path $testRoot 'agent-probe.stderr.log'
  $probeArgs = 'run --config "' + $configPath + '"'
  $probe = Start-Process -FilePath $agentPath -ArgumentList $probeArgs -PassThru -NoNewWindow -RedirectStandardOutput $probeStdout -RedirectStandardError $probeStderr
  Start-Sleep -Seconds 3
  if ($probe.HasExited) {
    if (Test-Path $probeStdout) { Get-Content $probeStdout }
    if (Test-Path $probeStderr) { Get-Content $probeStderr }
    throw "Agent exited during interactive configuration preflight with code $($probe.ExitCode)."
  }
  Stop-Process -Id $probe.Id -Force

  $binPath = '"{0}" run --config "{1}"' -f $agentPath, $configPath
  & sc.exe create $serviceName binPath= $binPath start= demand obj= LocalSystem | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'Failed to create the test Agent service.' }
  Start-Service -Name $serviceName
  Wait-ServiceState $serviceName 'Running'

  Copy-Item -LiteralPath $PreviousAgentBinaryPath -Destination (Join-Path $updatesDir 'previous-agent.exe')
  [System.IO.File]::WriteAllText(
    (Join-Path $updatesDir 'state.json'),
    '{"version":"0.8.0","attempts":1}',
    $utf8
  )

  $rollbackScript = Join-Path $testRoot 'scm-rollback.cmd'
  @"
@echo off
"$updaterPath" rollback --data-dir "$dataDir" > "$testRoot\scm-rollback.log" 2>&1
echo ExitCode=%ERRORLEVEL%>> "$testRoot\scm-rollback.log"
exit /b %ERRORLEVEL%
"@ | Set-Content -LiteralPath $rollbackScript -Encoding ASCII
  $windowsCommandProcessor = Join-Path $env:SystemRoot 'System32\cmd.exe'
  $failureCommand = '"{0}" /c "{1}"' -f $windowsCommandProcessor, $rollbackScript
  & sc.exe failure $serviceName reset= 60 command= $failureCommand actions= run/1000 | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'Failed to configure Agent SCM failure actions and rollback command.' }
  & sc.exe failureflag $serviceName 1 | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'Failed to enable Agent SCM failure recovery for service exits.' }
  $configuredFailureActions = (& sc.exe qfailure $serviceName | Out-String)
  Write-Host $configuredFailureActions
  if ($configuredFailureActions -notmatch [regex]::Escape($rollbackScript)) {
    throw "SCM rollback command was not configured as expected: $configuredFailureActions"
  }

  $serviceProcess = Get-CimInstance Win32_Service -Filter "Name='$serviceName'"
  if ($null -eq $serviceProcess -or $serviceProcess.ProcessId -eq 0) {
    throw 'Agent service has no running process to exercise SCM failure recovery.'
  }
  $originalProcessId = [uint32]$serviceProcess.ProcessId
  Stop-Process -Id $originalProcessId -Force
  $restartDeadline = (Get-Date).AddSeconds(60)
  do {
    Start-Sleep -Milliseconds 250
    $currentServiceProcess = Get-CimInstance Win32_Service -Filter "Name='$serviceName'"
    if ($null -ne $currentServiceProcess -and [uint32]$currentServiceProcess.ProcessId -ne $originalProcessId) {
      break
    }
  } while ((Get-Date) -lt $restartDeadline)
  if ($null -eq $currentServiceProcess -or [uint32]$currentServiceProcess.ProcessId -eq $originalProcessId) {
    throw 'Agent service process did not exit and restart after forced termination.'
  }
  Wait-ServiceState $serviceName 'Running' 60
  $rollbackLog = Join-Path $testRoot 'scm-rollback.log'
  if (-not (Test-Path -LiteralPath $rollbackLog)) {
    & sc.exe queryex $serviceName
    Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Service Control Manager'; StartTime = (Get-Date).AddMinutes(-5) } -MaxEvents 20 -ErrorAction SilentlyContinue | Format-List TimeCreated,Id,LevelDisplayName,Message
    throw 'SCM did not execute the configured Agent rollback command.'
  }
  Get-Content -LiteralPath $rollbackLog | ForEach-Object { Write-Host $_ }
  $versionOutput = (& $agentPath version | Out-String).Trim()
  if ($versionOutput -notmatch "SSLGuard Agent $oldVersion") {
    throw "Rollback did not restore Agent $oldVersion. Actual output: $versionOutput"
  }
  if (-not (Test-Path -LiteralPath $configPath)) {
    throw 'Rollback did not preserve Agent identity/configuration data.'
  }
  foreach ($stalePath in @(
    (Join-Path $updatesDir 'state.json'),
    (Join-Path $updatesDir 'previous-agent.exe')
  )) {
    if (Test-Path -LiteralPath $stalePath) {
      throw "Rollback left stale update state: $stalePath"
    }
  }
  Write-Host 'Windows Agent updater SCM rollback, previous binary restoration, and identity preservation passed.'

  # Exercise the detached watchdog fallback after an interrupted replacement.
  Stop-Service -Name $serviceName -Force
  Wait-ServiceState $serviceName 'Stopped'
  Copy-Item -LiteralPath $AgentBinaryPath -Destination $agentPath -Force
  $watchdogCurrentVersion = (& $agentPath version | Out-String).Trim()
  if ($watchdogCurrentVersion -notmatch 'SSLGuard Agent 0.7.0') {
    throw "Watchdog test did not stage the expected new Agent binary. Actual output: $watchdogCurrentVersion"
  }
  Copy-Item -LiteralPath $PreviousAgentBinaryPath -Destination (Join-Path $updatesDir 'previous-agent.exe') -Force
  [System.IO.File]::WriteAllText(
    (Join-Path $updatesDir 'state.json'),
    '{"version":"0.8.0","attempts":1}',
    $utf8
  )
  [System.IO.File]::WriteAllText(
    (Join-Path $updatesDir 'pending.json'),
    '{}',
    $utf8
  )

  $watchdogStdout = Join-Path $testRoot 'watchdog.stdout.log'
  $watchdogStderr = Join-Path $testRoot 'watchdog.stderr.log'
  $watchdog = Start-Process -FilePath $updaterPath -ArgumentList @('watchdog', '--data-dir', $dataDir) -PassThru -RedirectStandardOutput $watchdogStdout -RedirectStandardError $watchdogStderr
  try {
    Wait-Process -Id $watchdog.Id -Timeout 240
  } catch {
    Stop-Process -Id $watchdog.Id -Force -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $watchdogStdout) { Get-Content -LiteralPath $watchdogStdout }
    if (Test-Path -LiteralPath $watchdogStderr) { Get-Content -LiteralPath $watchdogStderr }
    throw 'Agent updater watchdog did not complete its rollback within 240 seconds.'
  }
  $watchdog.Refresh()
  if ($watchdog.ExitCode -ne 0) {
    if (Test-Path -LiteralPath $watchdogStdout) { Get-Content -LiteralPath $watchdogStdout }
    if (Test-Path -LiteralPath $watchdogStderr) { Get-Content -LiteralPath $watchdogStderr }
    throw "Agent updater watchdog exited with code $($watchdog.ExitCode)."
  }

  Wait-ServiceState $serviceName 'Running' 60
  $watchdogVersionOutput = (& $agentPath version | Out-String).Trim()
  if ($watchdogVersionOutput -notmatch "SSLGuard Agent $oldVersion") {
    throw "Watchdog did not restore Agent $oldVersion. Actual output: $watchdogVersionOutput"
  }
  if (-not (Test-Path -LiteralPath $configPath)) {
    throw 'Watchdog rollback did not preserve Agent identity/configuration data.'
  }
  foreach ($stalePath in @(
    (Join-Path $updatesDir 'state.json'),
    (Join-Path $updatesDir 'previous-agent.exe'),
    (Join-Path $updatesDir 'pending.json'),
    (Join-Path $updatesDir 'sslguard-agent.new.exe')
  )) {
    if (Test-Path -LiteralPath $stalePath) {
      throw "Watchdog rollback left stale update state: $stalePath"
    }
  }
  Write-Host 'Windows Agent updater watchdog timeout rollback, previous binary restoration, and identity preservation passed.'
} finally {
  $service = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
  if ($null -ne $service) {
    if ($service.Status -ne 'Stopped') {
      Stop-Service -Name $serviceName -Force -ErrorAction SilentlyContinue
      try { Wait-ServiceState $serviceName 'Stopped' } catch { }
    }
    & sc.exe delete $serviceName | Out-Null
  }
  $env:PROGRAMDATA = $originalProgramData
  if (Test-Path -LiteralPath $testRoot) {
    $updaterProcesses = Get-CimInstance Win32_Process -Filter "Name='sslguard-agent-updater.exe'" -ErrorAction SilentlyContinue |
      Where-Object { $_.ExecutablePath -eq $updaterPath }
    foreach ($process in $updaterProcesses) {
      try { Wait-Process -Id $process.ProcessId -Timeout 15 -ErrorAction Stop } catch { }
      if (Get-Process -Id $process.ProcessId -ErrorAction SilentlyContinue) {
        Stop-Process -Id $process.ProcessId -Force -ErrorAction SilentlyContinue
      }
    }
    $removed = $false
    for ($attempt = 0; $attempt -lt 10; $attempt++) {
      try {
        Remove-Item -LiteralPath $testRoot -Recurse -Force -ErrorAction Stop
        $removed = $true
        break
      } catch {
        Start-Sleep -Seconds 1
      }
    }
    if (-not $removed -and (Test-Path -LiteralPath $testRoot)) {
      throw "Failed to remove isolated Agent updater test directory: $testRoot"
    }
  }
}
