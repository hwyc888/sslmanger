param(
  [Parameter(Mandatory=$true)][string]$AgentBinaryPath,
  [Parameter(Mandatory=$true)][string]$PreviousAgentBinaryPath,
  [Parameter(Mandatory=$true)][string]$UpdaterBinaryPath
)
$ErrorActionPreference = 'Stop'
$serviceName = 'SSLGuardAgent'
$runId = if ($env:GITHUB_RUN_ID) { $env:GITHUB_RUN_ID } else { [Guid]::NewGuid().ToString('N') }
$testRoot = Join-Path $env:TEMP ("sslguard-agent-updater-" + $runId)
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

  $rollbackScript = Join-Path $testRoot 'scm-rollback.ps1'
  @'
param([string]$UpdaterPath, [string]$ProgramDataPath)
$ErrorActionPreference = 'Stop'
$env:PROGRAMDATA = $ProgramDataPath
& $UpdaterPath rollback
exit $LASTEXITCODE
'@ | Set-Content -LiteralPath $rollbackScript -Encoding UTF8
  $failureCommand = 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File "{0}" -UpdaterPath "{1}" -ProgramDataPath "{2}"' -f $rollbackScript, $updaterPath, $testRoot
  & sc.exe failure $serviceName reset= 60 actions= run/1000 | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'Failed to configure Agent SCM failure actions.' }
  & sc.exe failureflag $serviceName 1 | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'Failed to enable Agent SCM failure recovery for service exits.' }
  $failureCommandOutput = & sc.exe failurecommand $serviceName ('"{0}"' -f $failureCommand) 2>&1
  $failureCommandExitCode = $LASTEXITCODE
  if ($failureCommandExitCode -ne 0) {
    $failureCommandOutput | ForEach-Object { Write-Host $_ }
    throw "Failed to configure Agent SCM rollback command (exit $failureCommandExitCode): $failureCommand"
  }
  $configuredFailureCommand = (& sc.exe qfailurecommand $serviceName | Out-String)
  if ($configuredFailureCommand -notmatch [regex]::Escape($rollbackScript)) {
    throw "SCM rollback command was not configured as expected: $configuredFailureCommand"
  }

  $serviceProcess = Get-CimInstance Win32_Service -Filter "Name='$serviceName'"
  if ($null -eq $serviceProcess -or $serviceProcess.ProcessId -eq 0) {
    throw 'Agent service has no running process to exercise SCM failure recovery.'
  }
  Stop-Process -Id $serviceProcess.ProcessId -Force
  Wait-ServiceState $serviceName 'Running' 60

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
    Remove-Item -LiteralPath $testRoot -Recurse -Force
  }
}
