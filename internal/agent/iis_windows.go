//go:build windows

package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

const iisPowerShellScript = `
$ErrorActionPreference = 'Stop'
[Console]::InputEncoding = [System.Text.UTF8Encoding]::new($false)
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$payload = [Console]::In.ReadToEnd() | ConvertFrom-Json
$assembly = Join-Path $env:windir 'System32\inetsrv\Microsoft.Web.Administration.dll'
if (-not (Test-Path -LiteralPath $assembly)) { throw 'IIS administration assembly was not found; install IIS Management Tools.' }
Add-Type -Path $assembly

function Find-SSLGuardBinding($site, $hostName, $port) {
    $foundBindings = @()
    foreach ($candidate in $site.Bindings) {
        if ($candidate.Protocol -ne 'https') { continue }
        $match = [regex]::Match($candidate.BindingInformation, '^(.*):([0-9]{1,5}):([^:]*)$')
        if (-not $match.Success) { continue }
        if ([int]$match.Groups[2].Value -eq [int]$port -and
            [string]::Equals($match.Groups[3].Value, [string]$hostName, [System.StringComparison]::OrdinalIgnoreCase)) {
            $foundBindings += $candidate
        }
    }
    if ($foundBindings.Count -ne 1) {
        throw ('Expected exactly one existing HTTPS binding for site "' + $site.Name + '", host "' + $hostName + '" and port ' + $port + '; found ' + $foundBindings.Count + '. Create or disambiguate the IIS binding first.')
    }
    return $foundBindings[0]
}

$manager = New-Object Microsoft.Web.Administration.ServerManager
try {
    $site = $manager.Sites | Where-Object { $_.Name -ceq [string]$payload.siteName } | Select-Object -First 1
    if ($null -eq $site) { throw ('IIS site not found: ' + $payload.siteName) }
    $binding = Find-SSLGuardBinding $site $payload.serverName $payload.httpsPort

    if ($payload.operation -eq 'deploy') {
        $previousFlags = [int]$binding.SslFlags
        if (($previousFlags -band 2) -ne 0) { throw 'IIS Centralized Certificate Store bindings are not supported; use the LocalMachine certificate store.' }
        $pfxBytes = [Convert]::FromBase64String([string]$payload.pfx)
        $flags = [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::MachineKeySet -bor [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::PersistKeySet
        $collection = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2Collection
        $collection.Import($pfxBytes, [string]$payload.password, $flags)
        $leaf = $null
        foreach ($candidate in $collection) { if ($candidate.HasPrivateKey) { $leaf = $candidate; break } }
        if ($null -eq $leaf) { throw 'The supplied PFX did not contain a private key.' }

        $store = New-Object System.Security.Cryptography.X509Certificates.X509Store('My', 'LocalMachine')
        $store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
        try {
            $existing = $store.Certificates.Find([System.Security.Cryptography.X509Certificates.X509FindType]::FindByThumbprint, $leaf.Thumbprint, $false)
            $hasPrivateKey = $false
            foreach ($item in $existing) { if ($item.HasPrivateKey) { $hasPrivateKey = $true; break } }
            if (-not $hasPrivateKey) { $store.Add($leaf) }
        } finally { $store.Close() }

        $previousHash = ''
        if ($binding.CertificateHash -and $binding.CertificateHash.Length -gt 0) {
            $previousHash = [BitConverter]::ToString($binding.CertificateHash).Replace('-', '')
        }
        $previousStore = [string]$binding.CertificateStoreName
        $binding.SslFlags = [Microsoft.Web.Administration.SslFlags]($previousFlags -bor 1)
        $method = $binding.Methods['AddSslCertificate']
        if ($null -eq $method) { throw 'IIS AddSslCertificate operation is unavailable.' }
        $instance = $method.CreateInstance()
        $instance.Input.SetAttributeValue('certificateHash', $leaf.Thumbprint)
        $instance.Input.SetAttributeValue('certificateStoreName', 'My')
        # AddSslCertificate commits the binding and HTTP.sys SSL mapping itself.
        $instance.Execute()

        $result = @{
            siteName = [string]$site.Name
            serverName = [string]$payload.serverName
            httpsPort = [int]$payload.httpsPort
            bindingInformation = [string]$binding.BindingInformation
            previousCertificateHash = $previousHash
            previousCertificateStore = $previousStore
            previousSslFlags = $previousFlags
            previousHadCertificate = [bool]($previousHash -ne '')
            thumbprint = [string]$leaf.Thumbprint
        }
        [Console]::Out.WriteLine(($result | ConvertTo-Json -Compress))
    } elseif ($payload.operation -eq 'rollback') {
        $binding.SslFlags = [Microsoft.Web.Administration.SslFlags][int]$payload.previousSslFlags
        if ([string]$payload.previousCertificateHash -ne '') {
            $method = $binding.Methods['AddSslCertificate']
            if ($null -eq $method) { throw 'IIS AddSslCertificate operation is unavailable during rollback.' }
            $instance = $method.CreateInstance()
            $instance.Input.SetAttributeValue('certificateHash', [string]$payload.previousCertificateHash)
            $instance.Input.SetAttributeValue('certificateStoreName', [string]$payload.previousCertificateStore)
            $instance.Execute()
        } else {
            $method = $binding.Methods['RemoveSslCertificate']
            if ($null -eq $method) { throw 'IIS RemoveSslCertificate operation is unavailable during rollback.' }
            $instance = $method.CreateInstance()
            $instance.Execute()
        }
        [Console]::Out.WriteLine('{"status":"rolled_back"}')
    } else {
        throw 'Unsupported SSLGuard IIS operation.'
    }
} finally {
    $manager.Dispose()
}
`

type iisPowerShellRequest struct {
	Operation string `json:"operation"`
	SiteName string `json:"siteName"`
	ServerName string `json:"serverName"`
	HTTPSPort int `json:"httpsPort"`
	PFX []byte `json:"pfx,omitempty"`
	Password string `json:"password,omitempty"`
	PreviousCertificateHash string `json:"previousCertificateHash,omitempty"`
	PreviousCertificateStore string `json:"previousCertificateStore,omitempty"`
	PreviousSSLFlags int `json:"previousSslFlags,omitempty"`
}

func deployIIS(ctx context.Context, payload iisDeployPayload, bundle certificateBundle) (json.RawMessage, error) {
	return deployIISWithOps(ctx, payload, bundle, iisDeploymentOps{
		deploy: func(ctx context.Context, command iisDeploymentCommand) (iisDeploymentSnapshot, error) {
			request := iisPowerShellRequest{Operation: "deploy", SiteName: command.SiteName, ServerName: command.ServerName, HTTPSPort: command.HTTPSPort, PFX: command.PFX, Password: command.Password}
			var snapshot iisDeploymentSnapshot
			if err := runIISPowerShell(ctx, request, &snapshot); err != nil { return snapshot, err }
			return snapshot, nil
		},
		rollback: func(ctx context.Context, snapshot iisDeploymentSnapshot) error {
			request := iisPowerShellRequest{
				Operation: "rollback", SiteName: snapshot.SiteName, ServerName: snapshot.ServerName, HTTPSPort: snapshot.HTTPSPort,
				PreviousCertificateHash: snapshot.PreviousCertificateHash, PreviousCertificateStore: snapshot.PreviousCertificateStore,
				PreviousSSLFlags: snapshot.PreviousSSLFlags,
			}
			return runIISPowerShell(ctx, request, nil)
		},
		verify: verifyIISTLS,
	})
}

func runIISPowerShell(ctx context.Context, request iisPowerShellRequest, output any) error {
	input, err := json.Marshal(request)
	if err != nil { return err }
	command := exec.CommandContext(ctx, "powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", iisPowerShellScript)
	command.Stdin = bytes.NewReader(input)
	var stdout, stderr bytes.Buffer
	command.Stdout, command.Stderr = &stdout, &stderr
	if err := command.Run(); err != nil {
		message := strings.TrimSpace(stderr.String())
		if len(message) > 2048 { message = message[:2048] }
		if message == "" { return fmt.Errorf("PowerShell IIS operation failed: %w", err) }
		return fmt.Errorf("PowerShell IIS operation failed: %s: %w", message, err)
	}
	if output == nil { return nil }
	if stdout.Len() == 0 || stdout.Len() > 64*1024 { return errors.New("PowerShell IIS operation returned an invalid response") }
	if err := json.Unmarshal(stdout.Bytes(), output); err != nil { return fmt.Errorf("decode PowerShell IIS response: %w", err) }
	return nil
}
