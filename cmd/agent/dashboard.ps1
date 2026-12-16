$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
[Windows.Forms.Application]::EnableVisualStyles()
$form = [Windows.Forms.Form]::new()
$form.Text = 'SSLGuard Agent  v' + $env:SSLGUARD_VERSION
$form.Font = [Drawing.Font]::new('Microsoft YaHei UI', 10)
$form.BackColor = 'White'
$form.ForeColor = '#203344'
$form.ClientSize = [Drawing.Size]::new(560, 428)
$form.StartPosition = 'CenterScreen'
$form.FormBorderStyle = 'FixedDialog'
$form.MaximizeBox = $false
$form.Icon = [Drawing.SystemIcons]::Shield

function Add-Field($kind, $label, $x, $y, $width) {
    $control = New-Object ('Windows.Forms.' + $kind)
    $control.SetBounds($x, $y, $width, 34)
    $control.Text = $label
    if ($kind -eq 'Label') { $control.TextAlign = 'MiddleLeft' }
    if ($kind -eq 'Button') {
        $control.FlatStyle = 'Flat'
        $control.FlatAppearance.BorderColor = '#CAD5DE'
    }
    $form.Controls.Add($control)
    return $control
}

$title = Add-Field Label 'SSLGuard Agent' 28 20 300
$title.Font = [Drawing.Font]::new('Segoe UI', 17, [Drawing.FontStyle]::Bold)
$status = Add-Field Label '' 330 22 200
$status.TextAlign = 'MiddleRight'
$heading = Add-Field Label '节点注册' 30 68 500
$heading.ForeColor = '#52677A'
$null = Add-Field Label '中心地址' 30 114 115
$server = Add-Field TextBox 'https://' 150 118 378
$null = Add-Field Label '节点名称' 30 162 115
$node = Add-Field TextBox $env:COMPUTERNAME 150 166 378
$tokenLabel = Add-Field Label '一次性令牌' 30 210 115
$token = Add-Field TextBox '' 150 214 378
$token.UseSystemPasswordChar = $true
$caLabel = Add-Field Label 'CA 证书（可选）' 30 258 120
$ca = Add-Field TextBox '' 150 262 290
$browse = Add-Field Button '浏览' 448 258 80
$note = Add-Field Label '使用自签名证书时，请选择已核验的 agent-ca.crt。' 30 303 500
$note.ForeColor = '#52677A'
$install = Add-Field Button '注册并安装' 373 358 155
$start = Add-Field Button '启动' 208 358 100
$restart = Add-Field Button '重启' 318 358 100
$stop = Add-Field Button '停止' 428 358 100
foreach ($button in @($install, $start)) {
    $button.BackColor = '#00796B'
    $button.ForeColor = 'White'
    $button.FlatAppearance.BorderSize = 0
}
$config = Join-Path $env:ProgramData 'SSLGuard\Agent\agent.json'
$setup = Join-Path $env:SSLGUARD_PACKAGE 'SSLGuard-Agent-Setup.exe'
$serviceName = 'SSLGuardAgent'
$timer = [Windows.Forms.Timer]::new()
$timer.Interval = 2000
$script:pending = $null

function Update-Dashboard {
    $service = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
    $installed = $null -ne $service
    $registered = Test-Path -LiteralPath $config -PathType Leaf
    $locked = $registered -or $installed
    $start.Visible = $restart.Visible = $stop.Visible = $installed
    $install.Visible = !$installed
    $start.Enabled = $service.Status -eq 'Stopped'
    $stop.Enabled = $restart.Enabled = $service.Status -eq 'Running'
    $status.ForeColor = '#996014'
    $status.Text = switch ($service.Status) {
        'Running' { $status.ForeColor = '#00796B'; '服务运行中' }
        'Stopped' { '服务已停止' }
        default { if ($installed) { '服务状态变化中' } else { '服务未安装' } }
    }
    $server.ReadOnly = $node.ReadOnly = $locked
    $token.Visible = $tokenLabel.Visible = $browse.Visible = !$locked
    $ca.ReadOnly = $locked
    if ($locked) {
        $heading.Text = '本机节点'
        $ca.Width = 378
        $install.Text = '继续安装服务'
        $note.Text = '中心连接状态请在管理后台查看最近心跳。'
        if ($registered) {
            $identity = Get-Content -LiteralPath $config -Encoding UTF8 -Raw | ConvertFrom-Json
            $server.Text = $identity.serverUrl
            $node.Text = $identity.name
            $ca.Text = $identity.serverCaFile
        } else {
            $note.Text = '未找到默认配置，请检查服务使用的配置路径。'
        }
    } else {
        $heading.Text = '节点注册'
        $ca.Width = 290
        $install.Text = '注册并安装'
        $note.Text = '使用自签名证书时，请选择已核验的 agent-ca.crt。'
    }
}

$browse.Add_Click({
    $dialog = [Windows.Forms.OpenFileDialog]::new()
    $dialog.Filter = 'CA 证书|*.crt;*.pem;*.cer|所有文件|*.*'
    if ($dialog.ShowDialog($form) -eq 'OK') { $ca.Text = $dialog.FileName }
    $dialog.Dispose()
})

function Invoke-AgentOperation($action) {
    $timer.Stop()
    $form.Enabled = $false
    $form.UseWaitCursor = $true
    $status.Text = '正在处理…'
    $form.Refresh()
    try {
        & $action
    } catch {
        [void][Windows.Forms.MessageBox]::Show($form, $_.Exception.Message, '操作未完成', 'OK', 'Warning')
    } finally {
        if (!$script:pending) {
            $form.Enabled = $true
            $form.UseWaitCursor = $false
            Update-Dashboard
        }
        $timer.Start()
    }
}
$start.Add_Click({ Invoke-AgentOperation { Start-Service -Name $serviceName } })
$restart.Add_Click({ Invoke-AgentOperation { Restart-Service -Name $serviceName } })
$stop.Add_Click({ Invoke-AgentOperation { Stop-Service -Name $serviceName } })
$install.Add_Click({
    Invoke-AgentOperation {
        if (!(Test-Path -LiteralPath $setup -PathType Leaf)) {
            throw '请完整解压 Windows 安装包，确认同目录包含新版安装器和更新程序。'
        }
        $request = @{ Server=$server.Text; Name=$node.Text; Token=$token.Text; CA=$ca.Text }
        if (!$server.ReadOnly -and (!$token.Text.Trim() -or !$node.Text.Trim())) {
            throw '请填写节点名称和一次性令牌。'
        }
        $token.Clear()
        $process = [Diagnostics.Process]::new()
        $info = $process.StartInfo
        $info.FileName = $setup
        $info.Arguments = '--gui-install'
        $info.UseShellExecute = $false
        $info.CreateNoWindow = $true
        $info.RedirectStandardInput = $true
        $info.RedirectStandardOutput = $true
        $info.StandardOutputEncoding = [Text.Encoding]::UTF8
        $bytes = [Text.Encoding]::UTF8.GetBytes(($request | ConvertTo-Json -Compress))
        [void]$process.Start()
        $script:outputTask = $process.StandardOutput.ReadToEndAsync()
        $script:pending = $process
        try { $process.StandardInput.BaseStream.Write($bytes, 0, $bytes.Length) }
        finally { $process.StandardInput.Close() }
    }
})
$timer.Add_Tick({
    if ($script:pending) {
        if (!$script:pending.HasExited) { return }
        $code = $script:pending.ExitCode
        $script:pending.Dispose()
        $script:pending = $null
        $form.Enabled = $true
        $form.UseWaitCursor = $false
        if ($code -ne 0) {
            [void][Windows.Forms.MessageBox]::Show($form, $script:outputTask.Result, '安装未完成', 'OK', 'Warning')
        }
    }
    try { Update-Dashboard } catch { $note.Text = $_.Exception.Message }
})
$form.Add_Shown({ $timer.Start() })
try {
    Update-Dashboard
    [void]$form.ShowDialog()
} catch {
    [void][Windows.Forms.MessageBox]::Show($_.Exception.Message, 'SSLGuard Agent')
} finally {
    $timer.Dispose()
    $form.Dispose()
}
