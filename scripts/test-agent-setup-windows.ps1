param(
  [Parameter(Mandatory=$true)][string]$SetupBinaryPath,
  [Parameter(Mandatory=$true)][string]$UninstallerBinaryPath,
  [Parameter(Mandatory=$true)][string]$AgentBinaryPath,
  [Parameter(Mandatory=$true)][string]$UpdaterBinaryPath
)
$ErrorActionPreference = 'Stop'
$serviceName = 'SSLGuardAgent'
$runId = if ($env:GITHUB_RUN_ID) { $env:GITHUB_RUN_ID } else { [Guid]::NewGuid().ToString('N') }
$testRoot = Join-Path $env:ProgramData ("SSLGuard-Agent-Installer-CI-" + $runId)
$programFilesRoot = Join-Path $testRoot 'ProgramFiles'
$programDataRoot = Join-Path $testRoot 'ProgramData'
$installDir = Join-Path $programFilesRoot 'SSLGuard'
$dataDir = Join-Path $programDataRoot 'SSLGuard\Agent'
$configPath = Join-Path $dataDir 'agent.json'
$serviceLogPath = Join-Path $dataDir 'agent-service.log'

function Show-ServiceDiagnostics {
  Write-Host "----- SSLGuardAgent SCM diagnostics -----"
  & sc.exe queryex $serviceName
  & sc.exe qc $serviceName
  $service = Get-CimInstance Win32_Service -Filter "Name='$serviceName'" -ErrorAction SilentlyContinue
  if ($null -ne $service) {
    $service | Format-List Name,State,StartMode,StartName,ExitCode,ServiceSpecificExitCode,ProcessId,PathName
  }
  Write-Host "----- SSLGuard updater helper processes -----"
  Get-CimInstance Win32_Process -Filter "Name='sslguard-agent-updater.exe'" -ErrorAction SilentlyContinue |
    Select-Object ProcessId,ExecutablePath,CommandLine |
    Format-List
  Write-Host "----- Isolated install/data ACLs -----"
  if (Test-Path -LiteralPath $installDir) { & icacls.exe $installDir }
  if (Test-Path -LiteralPath $dataDir) { & icacls.exe $dataDir }
  foreach ($protectedFile in @($configPath, (Join-Path $dataDir 'agent.crt'), (Join-Path $dataDir 'agent.key'))) {
    if (Test-Path -LiteralPath $protectedFile) { & icacls.exe $protectedFile }
  }
  if (Test-Path -LiteralPath $serviceLogPath) {
    Write-Host "----- SSLGuard Agent service error log -----"
    Get-Content -LiteralPath $serviceLogPath -Tail 80
  }
  $since = (Get-Date).AddMinutes(-5)
  foreach ($logName in @('System','Application')) {
    Write-Host "----- Recent $logName events -----"
    Get-WinEvent -FilterHashtable @{ LogName = $logName; StartTime = $since } -MaxEvents 30 -ErrorAction SilentlyContinue |
      Where-Object {
        $_.ProviderName -match 'Service Control Manager|Application Error|Windows Error Reporting|.NET Runtime|SSLGuardAgent' -or
        $_.Message -match 'SSLGuardAgent|SSLGuard Agent|sslguard-agent'
      } |
      Select-Object -First 12 TimeCreated,ProviderName,Id,LevelDisplayName,Message,
        @{Name='EventData';Expression={($_.Properties | ForEach-Object { [string]$_.Value }) -join ' | '}} |
      Format-List
  }
}

function Wait-ServiceState([string]$State, [int]$TimeoutSeconds = 45) {
  $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
  do {
    $service = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
    if ($null -ne $service -and $service.Status.ToString() -eq $State) { return }
    Start-Sleep -Milliseconds 500
  } while ((Get-Date) -lt $deadline)
  $actual = if ($null -eq $service) { 'missing' } else { $service.Status.ToString() }
  Show-ServiceDiagnostics
  throw "Service $serviceName did not reach $State; current state: $actual"
}

function Wait-ServiceRemoved([int]$TimeoutSeconds = 30) {
  $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
  do {
    $service = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
    if ($null -eq $service) { return }
    Start-Sleep -Milliseconds 500
  } while ((Get-Date) -lt $deadline)
  throw "Service $serviceName still exists after native uninstall."
}

function Invoke-NativeSetup([string[]]$Arguments = @(), [switch]$Uninstaller) {
  $start = [System.Diagnostics.ProcessStartInfo]::new()
  $binary = if ($Uninstaller) { $UninstallerBinaryPath } else { $SetupBinaryPath }
  $start.FileName = [System.IO.Path]::GetFullPath($binary)
  $start.WorkingDirectory = [System.IO.Path]::GetDirectoryName([System.IO.Path]::GetFullPath($binary))
  $start.UseShellExecute = $false
  $start.RedirectStandardInput = $true
  $start.RedirectStandardOutput = $true
  $start.RedirectStandardError = $true
  $nativeArguments = @('--acceptance-root', $testRoot) + $Arguments
  foreach ($argument in $nativeArguments) { [void]$start.ArgumentList.Add($argument) }
  $process = [System.Diagnostics.Process]::Start($start)
  $process.StandardInput.WriteLine('')
  $process.StandardInput.Close()
  $stdout = $process.StandardOutput.ReadToEnd()
  $stderr = $process.StandardError.ReadToEnd()
  $process.WaitForExit()
  if ($stdout) { Write-Host $stdout }
  if ($stderr) { Write-Host $stderr }
  if ($process.ExitCode -ne 0) {
    if (Get-Service -Name $serviceName -ErrorAction SilentlyContinue) {
      Show-ServiceDiagnostics
    }
    throw "Native setup command failed with exit code $($process.ExitCode): $($Arguments -join ' ')"
  }
}

foreach ($path in @($SetupBinaryPath, $UninstallerBinaryPath, $AgentBinaryPath, $UpdaterBinaryPath)) {
  if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Required binary not found: $path" }
}
if (Get-Service -Name $serviceName -ErrorAction SilentlyContinue) {
  throw "$serviceName already exists; refusing to alter an unrelated service."
}
if (Test-Path -LiteralPath $installDir) { throw "Refusing to overwrite $installDir" }
if (Test-Path -LiteralPath $dataDir) { throw "Refusing to overwrite $dataDir" }

try {
  New-Item -ItemType Directory -Force -Path $dataDir | Out-Null
  $rsa = [System.Security.Cryptography.RSA]::Create(2048)
  $request = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
    'CN=sslguard-agent-installer-ci', $rsa,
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
    agentId = 'agent-installer-ci'
    name = 'Agent installer CI'
    certFile = (Join-Path $dataDir 'agent.crt')
    keyFile = (Join-Path $dataDir 'agent.key')
  } | ConvertTo-Json -Compress
  [System.IO.File]::WriteAllText($configPath, $config, $utf8)
  [System.IO.File]::WriteAllText((Join-Path $dataDir 'preserve.marker'), 'preserve-agent-identity', $utf8)

  # Validate the test identity/configuration before asking SCM to run it.
  $preflightStdout = Join-Path $testRoot 'agent-preflight.stdout.log'
  $preflightStderr = Join-Path $testRoot 'agent-preflight.stderr.log'
  $preflightArgs = 'run --config "' + $configPath + '"'
  $preflight = Start-Process -FilePath $AgentBinaryPath -ArgumentList $preflightArgs -PassThru -NoNewWindow -RedirectStandardOutput $preflightStdout -RedirectStandardError $preflightStderr
  Start-Sleep -Seconds 3
  if ($preflight.HasExited) {
    if (Test-Path $preflightStdout) { Get-Content $preflightStdout }
    if (Test-Path $preflightStderr) { Get-Content $preflightStderr }
    throw "Agent configuration preflight exited with code $($preflight.ExitCode)."
  }
  Stop-Process -Id $preflight.Id -Force

  Invoke-NativeSetup
  Wait-ServiceState 'Running'
  foreach ($protectedPath in @($configPath, (Join-Path $dataDir 'agent.key'))) {
    $aclOutput = (& icacls.exe $protectedPath | Out-String)
    Write-Host $aclOutput
    if ($aclOutput -notmatch 'NT AUTHORITY\\SYSTEM:' -or $aclOutput -notmatch 'BUILTIN\\Administrators:') {
      throw "Agent identity file is not readable by LocalSystem and Administrators: $protectedPath"
    }
  }
  $installedService = Get-CimInstance Win32_Service -Filter "Name='$serviceName'"
  $serviceCommand = [string]$installedService.PathName
  $agentPathMatch = [regex]::Match($serviceCommand, '^(?:"([^"]+)"|(\S+))')
  if (-not $agentPathMatch.Success) {
    throw "Windows service command line does not contain an Agent executable path: $serviceCommand"
  }
  $installedAgentPath = if ($agentPathMatch.Groups[1].Success) {
    $agentPathMatch.Groups[1].Value
  } else {
    $agentPathMatch.Groups[2].Value
  }
  $expectedAgentPath = Join-Path $installDir 'sslguard-agent.exe'
  Write-Host "Agent executable registered with SCM: $installedAgentPath"
  if (-not [System.StringComparer]::OrdinalIgnoreCase.Equals(
      [System.IO.Path]::GetFullPath($installedAgentPath),
      [System.IO.Path]::GetFullPath($expectedAgentPath))) {
    throw "Native install escaped the isolated acceptance root. Expected $expectedAgentPath, got $installedAgentPath"
  }
  if (-not (Test-Path -LiteralPath $installedAgentPath -PathType Leaf)) {
    throw "Native install registered an Agent executable that does not exist: $installedAgentPath"
  }

  # Repeated install must retain identity and keep an already-running service running.
  Invoke-NativeSetup
  Wait-ServiceState 'Running'
  if ((Get-Content -Raw -LiteralPath (Join-Path $dataDir 'preserve.marker')) -ne 'preserve-agent-identity') {
    throw 'Repeated install changed existing Agent data.'
  }

  # Reinstalling a deliberately stopped service must preserve its stopped state.
  Stop-Service -Name $serviceName -Force
  Wait-ServiceState 'Stopped'
  Invoke-NativeSetup
  Wait-ServiceState 'Stopped'
  Start-Service -Name $serviceName
  Wait-ServiceState 'Running'

  # Native uninstall preserves identity by default; purge requires an explicit flag.
  Invoke-NativeSetup -Uninstaller
  Wait-ServiceRemoved
  if (Test-Path -LiteralPath $installDir) { throw 'Native uninstall left Program Files binaries.' }
  if (-not (Test-Path -LiteralPath $configPath) -or -not (Test-Path -LiteralPath (Join-Path $dataDir 'preserve.marker'))) {
    throw 'Default native uninstall did not preserve Agent identity and data.'
  }

  Invoke-NativeSetup
  Wait-ServiceState 'Running'
  Invoke-NativeSetup -Arguments @('--purge-data') -Uninstaller
  Wait-ServiceRemoved
  if (Test-Path -LiteralPath $installDir) { throw 'Purge uninstall left Program Files binaries.' }
  if (Test-Path -LiteralPath $dataDir) { throw 'Explicit purge did not remove Agent identity data.' }

  Write-Host 'Windows native Agent installer acceptance passed: first install, repeat install, stopped-state preservation, safe uninstall, and explicit data purge.'
} finally {
  $service = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
  if ($null -ne $service) {
    if ($service.Status -ne 'Stopped') { Stop-Service -Name $serviceName -Force -ErrorAction SilentlyContinue }
    & sc.exe delete $serviceName | Out-Null
    Start-Sleep -Seconds 2
  }
  if (Test-Path -LiteralPath $testRoot) {
    Remove-Item -LiteralPath $testRoot -Recurse -Force -ErrorAction SilentlyContinue
  }
}
