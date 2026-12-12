param(
  [Parameter(Mandatory=$true)][string]$BinaryPath,
  [Parameter(Mandatory=$true)][string]$ConfigPath
)
$ErrorActionPreference = 'Stop'
$installDir = Join-Path $env:ProgramFiles 'SSLGuard'
$dataDir = Join-Path $env:ProgramData 'SSLGuard\Agent'
New-Item -ItemType Directory -Force -Path $installDir,$dataDir | Out-Null
Copy-Item -LiteralPath $BinaryPath -Destination (Join-Path $installDir 'sslguard-agent.exe') -Force
$targetConfig = Join-Path $dataDir 'agent.json'
if (-not (Test-Path -LiteralPath $ConfigPath)) { throw "Agent config not found: $ConfigPath" }
if (-not [System.StringComparer]::OrdinalIgnoreCase.Equals([System.IO.Path]::GetFullPath($ConfigPath), [System.IO.Path]::GetFullPath($targetConfig))) {
  Copy-Item -LiteralPath $ConfigPath -Destination $targetConfig -Force
}
# The Windows service runs as LocalSystem. Grant only SYSTEM and local Administrators
# explicit access to the enrolled mTLS identity and configuration files.
& icacls.exe $dataDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' /T /C | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Failed to protect the Agent identity directory ACL.' }
$exe = Join-Path $installDir 'sslguard-agent.exe'
$config = $targetConfig
& sc.exe create SSLGuardAgent binPath= "`"$exe`" run --config `"$config`"" start= auto obj= LocalSystem | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Failed to create SSLGuardAgent service. Check whether it already exists.' }
& sc.exe start SSLGuardAgent | Out-Null
Write-Host 'SSLGuard Agent service installed and started.'
