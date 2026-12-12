import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react'

type Domain = { id: string; hostname: string; port: number; sni: string; status: string; lastProbeAt?: string; lastError?: string }
type Certificate = { id: string; domainId: string; hostname: string; issuer: string; subject: string; fingerprintSha256: string; dnsNames: string[]; notBefore: string; notAfter: string; chainValid: boolean; chainError?: string }
type ManagedCertificate = { id: string; domains: string[]; ca: string; email: string; challenge: string; dnsProvider?: string; issuer: string; subject: string; serialNumber: string; fingerprintSha256: string; notBefore: string; notAfter: string; status: string; lastIssuedAt: string }
type ManagedCertificateVersion = { id: string; certificateId: string; version: number; domains: string[]; ca: string; issuer: string; subject: string; serialNumber: string; fingerprintSha256: string; notBefore: string; notAfter: string; status: string; replacedAt: string }
type Agent = { id: string; name: string; os: string; arch: string; status: string; lastSeen: string; version: string }
type AgentTask = { id: string; agentId: string; kind: string; status: string; attempts: number; maxAttempts: number; error?: string; createdAt: string; updatedAt: string; completedAt?: string }
type RenewalPolicy = { certificateId: string; enabled: boolean; renewBeforeDays: number; autoDeploy: boolean; agentId?: string; serverName?: string; verifyAddress?: string; verifyPort?: number; consecutiveFailures: number; nextAttemptAt?: string; lastAttemptAt?: string; lastSuccessAt?: string; lastError?: string }
type NotificationSettings = { enabled: boolean; smtpHost: string; smtpPort: number; smtpUsername: string; smtpFrom: string; smtpRecipients: string[]; smtpPasswordConfigured: boolean; webhookUrl: string; webhookTokenConfigured: boolean; updatedAt: string }
type NotificationEvent = { id: string; certificateId: string; eventType: string; status: string; attempts: number; createdAt: string; sentAt?: string; lastError?: string }

const api = async <T,>(path: string, init: RequestInit = {}): Promise<T> => {
  const token = sessionStorage.getItem('sslguard-token') || ''
  const headers = new Headers(init.headers)
  if (init.body && !headers.has('Content-Type')) headers.set('Content-Type', 'application/json')
  headers.set('Authorization', `Bearer ${token}`)
  const response = await fetch(path, { ...init, headers })
  const body = await response.json().catch(() => ({}))
  if (!response.ok) throw new Error(body?.error?.message || response.statusText)
  return body as T
}

function daysLeft(value: string) { return Math.ceil((new Date(value).getTime() - Date.now()) / 86400000) }
function date(value?: string) { return value ? new Date(value).toLocaleString() : '—' }

export default function App() {
  const [token, setToken] = useState(sessionStorage.getItem('sslguard-token') || '')
  const [authenticated, setAuthenticated] = useState(Boolean(sessionStorage.getItem('sslguard-token')))
  const [domains, setDomains] = useState<Domain[]>([])
  const [certificates, setCertificates] = useState<Certificate[]>([])
  const [managedCertificates, setManagedCertificates] = useState<ManagedCertificate[]>([])
  const [agents, setAgents] = useState<Agent[]>([])
  const [agentTasks, setAgentTasks] = useState<AgentTask[]>([])
  const [nginxAgentId, setNginxAgentId] = useState('')
  const [nginxCertificateId, setNginxCertificateId] = useState('')
  const [nginxServerName, setNginxServerName] = useState('')
  const [nginxVerifyAddress, setNginxVerifyAddress] = useState('127.0.0.1')
  const [nginxVerifyPort, setNginxVerifyPort] = useState('443')
  const [nginxLoading, setNginxLoading] = useState(false)
  const [hostname, setHostname] = useState('')
  const [port, setPort] = useState('443')
  const [acmeDomains, setAcmeDomains] = useState('')
  const [acmeEmail, setAcmeEmail] = useState('')
  const [acmeCA, setAcmeCA] = useState('letsencrypt')
  const [acmeChallenge, setAcmeChallenge] = useState('http-01')
  const [cloudflareToken, setCloudflareToken] = useState('')
  const [acmeEABKid, setAcmeEABKid] = useState('')
  const [acmeEABHMAC, setAcmeEABHMAC] = useState('')
  const [pfxDomains, setPfxDomains] = useState('')
  const [pfxPassword, setPfxPassword] = useState('')
  const [pfxFile, setPfxFile] = useState<File | null>(null)
  const [pfxInputKey, setPfxInputKey] = useState(0)
  const [pfxReplaceId, setPfxReplaceId] = useState('')
  const [pemDomains, setPemDomains] = useState('')
  const [pemReplaceId, setPemReplaceId] = useState('')
  const [pemCertificateFile, setPemCertificateFile] = useState<File | null>(null)
  const [pemPrivateKeyFile, setPemPrivateKeyFile] = useState<File | null>(null)
  const [pemIssuerFile, setPemIssuerFile] = useState<File | null>(null)
  const [pemInputKey, setPemInputKey] = useState(0)
  const [historyCertificateId, setHistoryCertificateId] = useState('')
  const [certificateVersions, setCertificateVersions] = useState<ManagedCertificateVersion[]>([])
  const [historyLoading, setHistoryLoading] = useState(false)
  const [renewalPolicies, setRenewalPolicies] = useState<RenewalPolicy[]>([])
  const [policyCertificateId, setPolicyCertificateId] = useState('')
  const [policyEnabled, setPolicyEnabled] = useState(false)
  const [policyRenewBeforeDays, setPolicyRenewBeforeDays] = useState('30')
  const [policyAutoDeploy, setPolicyAutoDeploy] = useState(false)
  const [policyAgentId, setPolicyAgentId] = useState('')
  const [policyServerName, setPolicyServerName] = useState('')
  const [policyVerifyAddress, setPolicyVerifyAddress] = useState('127.0.0.1')
  const [policyVerifyPort, setPolicyVerifyPort] = useState('443')
  const [policySaving, setPolicySaving] = useState(false)
  const [notificationSettings, setNotificationSettings] = useState<NotificationSettings | null>(null)
  const [notificationEvents, setNotificationEvents] = useState<NotificationEvent[]>([])
  const [notifyEnabled, setNotifyEnabled] = useState(false)
  const [smtpHost, setSmtpHost] = useState('')
  const [smtpPort, setSmtpPort] = useState('587')
  const [smtpUsername, setSmtpUsername] = useState('')
  const [smtpPassword, setSmtpPassword] = useState('')
  const [smtpFrom, setSmtpFrom] = useState('')
  const [smtpRecipients, setSmtpRecipients] = useState('')
  const [webhookUrl, setWebhookUrl] = useState('')
  const [webhookToken, setWebhookToken] = useState('')
  const [notificationSaving, setNotificationSaving] = useState(false)
  const [notificationTesting, setNotificationTesting] = useState(false)
  const [loading, setLoading] = useState(false)
  const [acmeLoading, setAcmeLoading] = useState(false)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const refresh = useCallback(async () => {
    if (!authenticated) return
    try {
      const [d, c, m, a, t, p, n, events] = await Promise.all([
        api<{ items: Domain[] }>('/api/v1/domains'),
        api<{ items: Certificate[] }>('/api/v1/certificates'),
        api<{ items: ManagedCertificate[] }>('/api/v1/managed-certificates'),
        api<{ items: Agent[] }>('/api/v1/agents'),
        api<{ items: AgentTask[] }>('/api/v1/agent-tasks'),
        api<{ items: RenewalPolicy[] }>('/api/v1/renewal-policies'),
        api<NotificationSettings>('/api/v1/notifications/settings'),
        api<{ items: NotificationEvent[] }>('/api/v1/notifications/events'),
      ])
      setDomains(d.items); setCertificates(c.items); setManagedCertificates(m.items); setAgents(a.items); setAgentTasks(t.items)
      setRenewalPolicies(p.items); setNotificationSettings(n); setNotificationEvents(events.items); setError('')
    } catch (e) { setError(e instanceof Error ? e.message : 'Request failed') }
  }, [authenticated])

  useEffect(() => { void refresh(); const timer = window.setInterval(() => void refresh(), 15000); return () => window.clearInterval(timer) }, [refresh])

  useEffect(() => {
    if (!notificationSettings) return
    setNotifyEnabled(notificationSettings.enabled)
    setSmtpHost(notificationSettings.smtpHost || '')
    setSmtpPort(String(notificationSettings.smtpPort || 587))
    setSmtpUsername(notificationSettings.smtpUsername || '')
    setSmtpFrom(notificationSettings.smtpFrom || '')
    setSmtpRecipients((notificationSettings.smtpRecipients || []).join(', '))
    setWebhookUrl(notificationSettings.webhookUrl || '')
  }, [notificationSettings?.updatedAt])

  const latestByDomain = useMemo(() => {
    const map = new Map<string, Certificate>()
    for (const cert of certificates) if (!map.has(cert.domainId)) map.set(cert.domainId, cert)
    return map
  }, [certificates])
  const expiryDates = [...certificates.map(c => c.notAfter), ...managedCertificates.map(c => c.notAfter)]
  const expiring = expiryDates.filter(d => daysLeft(d) <= 30).length
  const expired = expiryDates.filter(d => daysLeft(d) <= 0).length
  const expiryAlerts = managedCertificates
    .map(cert => ({ cert, days: daysLeft(cert.notAfter) }))
    .filter(item => item.days <= 30)
    .sort((a, b) => a.days - b.days)

  async function login() {
    sessionStorage.setItem('sslguard-token', token.trim()); setAuthenticated(true)
  }
  function logout() { sessionStorage.removeItem('sslguard-token'); setAuthenticated(false); setDomains([]); setCertificates([]); setManagedCertificates([]); setAgents([]); setAgentTasks([]) }
  async function addDomain(e: FormEvent) {
    e.preventDefault(); setLoading(true); setError(''); setNotice('')
    try {
      const result = await api<{ jobId: string }>('/api/v1/domains', { method: 'POST', body: JSON.stringify({ hostname, port: Number(port) }) })
      setHostname(''); setNotice(`域名已添加，巡检任务 ${result.jobId} 已创建。`); await refresh()
    } catch (e) { setError(e instanceof Error ? e.message : '添加失败') }
    finally { setLoading(false) }
  }
  async function issueCertificate(e: FormEvent) {
    e.preventDefault(); setAcmeLoading(true); setError(''); setNotice('')
    const names = acmeDomains.split(/[\s,;]+/).map(v => v.trim()).filter(Boolean)
    try {
      const result = await api<{ jobId: string }>('/api/v1/acme/issue', { method: 'POST', body: JSON.stringify({
        domains: names, email: acmeEmail.trim(), ca: acmeCA, challenge: acmeChallenge,
        ...(acmeChallenge === 'dns-01' ? { dnsProvider: 'cloudflare', dnsApiToken: cloudflareToken } : {}),
        ...(acmeEABKid && acmeEABHMAC ? { eabKid: acmeEABKid, eabHmacKey: acmeEABHMAC } : {}),
      }) })
      setCloudflareToken(''); setAcmeEABKid(''); setAcmeEABHMAC(''); setNotice(`证书申请任务 ${result.jobId} 已创建。可在任务状态中查看结果。`); await refresh()
    } catch (e) { setError(e instanceof Error ? e.message : '证书申请失败') }
    finally { setAcmeLoading(false) }
  }
  async function importPFX(e: FormEvent) {
    e.preventDefault(); setError(''); setNotice('')
    if (!pfxFile) { setError('请选择 PFX 文件'); return }
    setLoading(true)
    try {
      const bytes = new Uint8Array(await pfxFile.arrayBuffer())
      let binary = ''
      for (let i = 0; i < bytes.length; i += 0x8000) binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000))
      const pfxBase64 = btoa(binary)
      const names = pfxDomains.split(/[\s,;]+/).map(v => v.trim()).filter(Boolean)
      const result = await api<ManagedCertificate>('/api/v1/managed-certificates/import', {
        method: 'POST',
        body: JSON.stringify({ domains: names, pfxBase64, pfxPassword, replaceId: pfxReplaceId || undefined }),
      })
      setNotice(pfxReplaceId ? '商业证书已更新，旧版本已保留在证书历史中。' : 'PFX 证书 ' + result.id + ' 已导入并托管。')
      setPfxDomains(''); setPfxPassword(''); setPfxFile(null); setPfxReplaceId(''); setPfxInputKey(v => v + 1)
      await refresh()
    } catch (e) { setError(e instanceof Error ? e.message : 'PFX 导入失败') }
    finally { setLoading(false) }
  }

  async function importPEM(e: FormEvent) {
    e.preventDefault(); setError(''); setNotice('')
    if (!pemCertificateFile || !pemPrivateKeyFile) { setError('请选择证书文件和私钥文件'); return }
    if (pemCertificateFile.size > 1024 * 1024 || pemPrivateKeyFile.size > 1024 * 1024 || (pemIssuerFile && pemIssuerFile.size > 1024 * 1024)) {
      setError('每个 PEM 文件不能超过 1 MiB'); return
    }
    setLoading(true)
    try {
      const [certificatePem, privateKeyPem, issuerPem] = await Promise.all([
        pemCertificateFile.text(),
        pemPrivateKeyFile.text(),
        pemIssuerFile ? pemIssuerFile.text() : Promise.resolve(''),
      ])
      const names = pemDomains.split(/[\s,;]+/).map(v => v.trim()).filter(Boolean)
      const result = await api<ManagedCertificate>('/api/v1/managed-certificates/import', {
        method: 'POST',
        body: JSON.stringify({
          domains: names,
          certificatePem,
          privateKeyPem,
          issuerPem: issuerPem || undefined,
          replaceId: pemReplaceId || undefined,
        }),
      })
      setNotice(pemReplaceId ? 'PEM 商业证书已更新，旧版本已保留在证书历史中。' : 'PEM 证书 ' + result.id + ' 已导入并托管。')
      setPemDomains(''); setPemReplaceId(''); setPemCertificateFile(null); setPemPrivateKeyFile(null); setPemIssuerFile(null); setPemInputKey(v => v + 1)
      await refresh()
    } catch (e) { setError(e instanceof Error ? e.message : 'PEM 导入失败') }
    finally { setLoading(false) }
  }

  async function openCertificateHistory(id: string) {
    setHistoryCertificateId(id); setCertificateVersions([]); setHistoryLoading(true)
    try {
      const result = await api<{ items: ManagedCertificateVersion[] }>('/api/v1/managed-certificates/' + id + '/versions')
      setCertificateVersions(result.items)
    } catch (e) { setError(e instanceof Error ? e.message : '读取证书历史失败') }
    finally { setHistoryLoading(false) }
  }

  function selectRenewalCertificate(id: string) {
    setPolicyCertificateId(id)
    const policy = renewalPolicies.find(item => item.certificateId === id)
    const cert = managedCertificates.find(item => item.id === id)
    setPolicyEnabled(policy?.enabled || false)
    setPolicyRenewBeforeDays(String(policy?.renewBeforeDays || 30))
    setPolicyAutoDeploy(policy?.autoDeploy || false)
    setPolicyAgentId(policy?.agentId || '')
    setPolicyServerName(policy?.serverName || cert?.domains.find(name => !name.startsWith('*.')) || '')
    setPolicyVerifyAddress(policy?.verifyAddress || '127.0.0.1')
    setPolicyVerifyPort(String(policy?.verifyPort || 443))
  }

  async function saveRenewalPolicy(e: FormEvent) {
    e.preventDefault(); setPolicySaving(true); setError(''); setNotice('')
    try {
      const result = await api<RenewalPolicy>('/api/v1/managed-certificates/' + policyCertificateId + '/renewal-policy', {
        method: 'PUT',
        body: JSON.stringify({
          enabled: policyEnabled,
          renewBeforeDays: Number(policyRenewBeforeDays),
          autoDeploy: policyAutoDeploy,
          agentId: policyAutoDeploy ? policyAgentId : '',
          serverName: policyAutoDeploy ? policyServerName.trim() : '',
          verifyAddress: policyAutoDeploy ? policyVerifyAddress.trim() : '',
          verifyPort: policyAutoDeploy ? Number(policyVerifyPort) : 443,
        }),
      })
      setRenewalPolicies(items => [...items.filter(item => item.certificateId !== result.certificateId), result])
      setNotice(policyEnabled ? (policyAutoDeploy ? '自动续期和续期后 Nginx 自动部署策略已保存。' : '自动续期策略已启用。') : '自动续期策略已关闭。')
    } catch (e) { setError(e instanceof Error ? e.message : '保存续期策略失败') }
    finally { setPolicySaving(false) }
  }

  async function saveNotificationSettings(e: FormEvent) {
    e.preventDefault(); setNotificationSaving(true); setError(''); setNotice('')
    try {
      const result = await api<NotificationSettings>('/api/v1/notifications/settings', {
        method: 'PUT',
        body: JSON.stringify({
          enabled: notifyEnabled,
          smtpHost: smtpHost.trim(),
          smtpPort: Number(smtpPort) || 0,
          smtpUsername: smtpUsername.trim(),
          smtpPassword,
          smtpFrom: smtpFrom.trim(),
          smtpRecipients: smtpRecipients.split(/[,;\\s]+/).map(value => value.trim()).filter(Boolean),
          webhookUrl: webhookUrl.trim(),
          webhookToken,
        }),
      })
      setNotificationSettings(result); setSmtpPassword(''); setWebhookToken('')
      setNotice('通知配置已加密保存。')
      await refresh()
    } catch (e) { setError(e instanceof Error ? e.message : '保存通知配置失败') }
    finally { setNotificationSaving(false) }
  }

  async function testNotification() {
    setNotificationTesting(true); setError(''); setNotice('')
    try {
      await api<{ status: string }>('/api/v1/notifications/test', { method: 'POST', body: '{}' })
      setNotice('测试通知发送成功，请检查邮箱或 Webhook 接收端。')
      await refresh()
    } catch (e) { setError(e instanceof Error ? e.message : '测试通知发送失败') }
    finally { setNotificationTesting(false) }
  }

  async function createEnrollmentToken() {
    try {
      const result = await api<{ token: string; expiresAt: string }>('/api/v1/agent/enrollment-tokens', { method: 'POST', body: '{}' })
      setNotice(`一次性注册令牌（15 分钟有效）：${result.token}`)
    } catch (e) { setError(e instanceof Error ? e.message : '创建令牌失败') }
  }
  async function probe(id: string) {
    try { const result = await api<{ jobId: string }>(`/api/v1/domains/${id}/probe`, { method: 'POST', body: '{}' }); setNotice(`已创建巡检任务 ${result.jobId}`); await refresh() }
    catch (e) { setError(e instanceof Error ? e.message : '巡检失败') }
  }

  async function queueAgentPing(id: string) {
    try {
      const result = await api<{ task: AgentTask }>('/api/v1/agents/' + id + '/tasks', { method: 'POST', body: JSON.stringify({ kind: 'agent.ping' }) })
      setNotice('已向 Agent ' + id.slice(0, 8) + ' 下发连通性测试任务 ' + result.task.id + '。')
      await refresh()
    } catch (e) { setError(e instanceof Error ? e.message : '下发 Agent 任务失败') }
  }

  async function deployNginxToAgent(e: FormEvent) {
    e.preventDefault()
    setNginxLoading(true); setError(''); setNotice('')
    try {
      const result = await api<{ task: AgentTask }>('/api/v1/agents/' + nginxAgentId + '/deployments/nginx', {
        method: 'POST',
        body: JSON.stringify({
          certificateId: nginxCertificateId,
          serverName: nginxServerName.trim(),
          verifyAddress: nginxVerifyAddress.trim(),
          verifyPort: Number(nginxVerifyPort),
        }),
      })
      setNotice('Nginx 部署任务已创建：' + result.task.id + '。Agent 将先备份证书，再执行配置检查、Reload 和 TLS 指纹核验。')
      await refresh()
    } catch (e) { setError(e instanceof Error ? e.message : '创建 Nginx 部署任务失败') }
    finally { setNginxLoading(false) }
  }

  async function renewManaged(id: string) {
    try { const result = await api<{ jobId: string }>(`/api/v1/managed-certificates/${id}/renew`, { method: 'POST', body: '{}' }); setNotice(`续期任务 ${result.jobId} 已创建。`); await refresh() }
    catch (e) { setError(e instanceof Error ? e.message : '续期失败') }
  }
  async function downloadManaged(id: string) {
    try {
      const response = await fetch(`/api/v1/managed-certificates/${id}/download`, { headers: { Authorization: `Bearer ${sessionStorage.getItem('sslguard-token') || ''}` } })
      if (!response.ok) {
        const body = await response.json().catch(() => ({}))
        throw new Error(body?.error?.message || response.statusText)
      }
      const blob = await response.blob()
      const url = URL.createObjectURL(blob)
      const anchor = document.createElement('a')
      anchor.href = url; anchor.download = `sslguard-${id}.zip`; anchor.click()
      URL.revokeObjectURL(url)
    } catch (e) { setError(e instanceof Error ? e.message : '下载失败') }
  }

  if (!authenticated) return <main className="login-shell"><section className="login-card"><div className="brand-mark">SG</div><p className="eyebrow">CERTIFICATE OPERATIONS</p><h1>SSLGuard</h1><p className="muted">SSL/TLS 证书集中监控与自动化管理</p><label>管理员访问令牌</label><input type="password" value={token} onChange={e => setToken(e.target.value)} placeholder="输入首次启动时生成的 admin token" onKeyDown={e => e.key === 'Enter' && void login()} /><button className="primary full" onClick={() => void login()} disabled={!token.trim()}>进入控制台</button><p className="hint">令牌仅保存在当前浏览器会话中。请勿将令牌分享给他人。</p></section></main>

  return <div className="app-shell">
    <aside className="sidebar"><div className="brand"><div className="brand-mark">SG</div><div><strong>SSLGuard</strong><small>Certificate Manager</small></div></div><nav><span className="nav-label">管理中心</span><a className="active" href="#">▦　控制台总览</a><a href="#managed-certificates">◇　证书管理</a><a href="#renewal-settings">↻　自动续期</a><a href="#notification-settings">◉　告警通知</a><a href="#notification-events">≡　通知记录</a><a>▣　服务器管理</a><a>⌘　Agent 管理</a><a>⇧　部署任务</a><span className="nav-label spaced">系统管理</span><a>⚙　服务商配置</a></nav><div className="sidebar-bottom"><span className="online-dot"/> 控制中心已连接</div></aside>
    <main className="main-content"><header className="topbar"><div><p className="eyebrow">OVERVIEW</p><h1>证书管理总览</h1></div><div className="top-actions"><span className="server-state"><i/>系统运行中</span><button className="ghost" onClick={logout}>退出</button></div></header>
      {error && <div className="alert error">{error}</div>}{notice && <div className="alert success">{notice}</div>}
      <section className="stats-grid"><Stat label="管理域名" value={domains.length} hint="已登记的监控目标"/><Stat label="已发现证书" value={certificates.length + managedCertificates.length} hint="公开探测 + 托管证书"/><Stat label="30 天内到期" value={expiring} hint="需要关注" tone="warning"/><Stat label="已过期" value={expired} hint="需要紧急处理" tone="danger"/></section>
      <section className="panel cert-panel"><div className="panel-head"><div><p className="eyebrow">CERTIFICATE EXPIRY ALERTS</p><h2>托管证书到期预警</h2></div><span className="muted">提前 30 / 15 / 7 / 3 / 1 天关注</span></div><div className="table-wrap"><table><thead><tr><th>域名</th><th>剩余时间</th><th>到期时间</th><th>处理建议</th></tr></thead><tbody>{expiryAlerts.map(({cert,days}) => <tr key={cert.id}><td><strong>{cert.domains.join(', ')}</strong></td><td><Status value={days<=0?'expired':'pending'}/><span className={days<=7?'warning-text':''}>{days<=0?'已过期':days+' 天'}</span></td><td>{date(cert.notAfter)}</td><td>{cert.ca==='manual'?'请向商业 CA 续购 / 重新签发后导入更新':'检查 ACME 续期状态'}</td></tr>)}{expiryAlerts.length===0&&<tr><td colSpan={4} className="empty">目前没有 30 天内到期的托管证书。</td></tr>}</tbody></table></div></section>
      <section id="renewal-settings" className="panel acme-panel"><div className="panel-head"><div><p className="eyebrow">AUTOMATED RENEWAL · PHASE 5</p><h2>自动续期策略</h2></div><span className="muted">仅对 ACME 托管证书开放</span></div><form onSubmit={saveRenewalPolicy} className="acme-form">
        <label>选择证书<select value={policyCertificateId} onChange={e => selectRenewalCertificate(e.target.value)} required><option value="">选择需要设置的 ACME 证书</option>{managedCertificates.filter(cert => cert.ca !== 'manual' && cert.status === 'active').map(cert => <option key={cert.id} value={cert.id}>{cert.domains.join(', ')} · {cert.ca}</option>)}</select></label>
        <label>续期提前天数<input type="number" min="1" max="90" value={policyRenewBeforeDays} onChange={e => setPolicyRenewBeforeDays(e.target.value)} required/><small>默认提前 30 天触发；失败后按 1 小时、6 小时、12 小时、24 小时退避重试。</small></label>
        <label className="wide-field"><span><input type="checkbox" checked={policyEnabled} onChange={e => { setPolicyEnabled(e.target.checked); if (!e.target.checked) setPolicyAutoDeploy(false) }}/> 启用自动续期</span><small>默认关闭，必须由管理员明确启用。手动导入的商业证书不会自动续期。</small></label>
        <label className="wide-field"><span><input type="checkbox" checked={policyAutoDeploy} onChange={e => setPolicyAutoDeploy(e.target.checked)} disabled={!policyEnabled}/> 续期成功后自动部署到 Nginx</span><small>需要一台已注册的 Linux Agent，部署失败不会回滚已签发的新证书；Agent 仍会独立执行配置检查和 TLS 指纹验证。</small></label>
        {policyAutoDeploy && <><label>Linux Agent<select value={policyAgentId} onChange={e => setPolicyAgentId(e.target.value)} required><option value="">选择部署节点</option>{agents.filter(agent => agent.os.toLowerCase() === 'linux').map(agent => <option key={agent.id} value={agent.id}>{agent.name} · {agent.status}</option>)}</select></label><label>部署域名 / SNI<input value={policyServerName} onChange={e => setPolicyServerName(e.target.value)} placeholder="www.example.com" required/></label><label>TLS 验证地址<input value={policyVerifyAddress} onChange={e => setPolicyVerifyAddress(e.target.value)} placeholder="127.0.0.1" required/></label><label>TLS 验证端口<input type="number" min="1" max="65535" value={policyVerifyPort} onChange={e => setPolicyVerifyPort(e.target.value)} required/></label></>}
        <div className="acme-actions"><button className="primary" disabled={policySaving || !policyCertificateId}>{policySaving ? '保存中…' : '保存自动续期策略'}</button><span className="hint">{renewalPolicies.find(item => item.certificateId === policyCertificateId)?.lastSuccessAt ? '上次续期成功：' + date(renewalPolicies.find(item => item.certificateId === policyCertificateId)?.lastSuccessAt) : '尚无自动续期成功记录。'}</span></div>
      </form></section>
      <section className="panel add-panel"><div><p className="eyebrow">NEW TARGET</p><h2>添加监控域名</h2><p className="muted">输入域名后，系统将自动探测公开 TLS 证书。</p></div><form onSubmit={addDomain} className="add-form"><input value={hostname} onChange={e => setHostname(e.target.value)} placeholder="例如 www.example.com" required/><input className="port-input" type="number" min="1" max="65535" value={port} onChange={e => setPort(e.target.value)} required/><button className="primary" disabled={loading}>{loading ? '提交中…' : '+ 添加域名'}</button></form><p className="hint wide">公开证书探测不需要私钥；探测私有网络需显式启用 --allow-private-probes。</p></section>
      <section className="panel acme-panel"><div className="panel-head"><div><p className="eyebrow">ACME ISSUANCE</p><h2>申请 / 托管新证书</h2></div><span className="muted">Let's Encrypt · ZeroSSL · 其他 ACME CA</span></div><form onSubmit={issueCertificate} className="acme-form">
        <label>证书域名<input value={acmeDomains} onChange={e => setAcmeDomains(e.target.value)} placeholder="example.com, www.example.com, *.example.com" required/></label>
        <label>联系邮箱<input type="email" value={acmeEmail} onChange={e => setAcmeEmail(e.target.value)} placeholder="admin@example.com" required/></label>
        <label>证书颁发机构<select value={acmeCA} onChange={e => setAcmeCA(e.target.value)}><option value="letsencrypt">Let's Encrypt（生产）</option><option value="letsencrypt-staging">Let's Encrypt（测试）</option><option value="zerossl">ZeroSSL</option><option value="googletrust">Google Trust Services</option><option value="googletrust-staging">Google Trust（测试）</option><option value="actalis">Actalis</option><option value="globalsign">GlobalSign</option><option value="digicert">DigiCert ACME</option><option value="sectigo">Sectigo DV</option><option value="sectigoov">Sectigo OV</option><option value="sectigoev">Sectigo EV</option><option value="sslcomrsa">SSL.com RSA</option><option value="sslcomecc">SSL.com ECC</option><option value="freessl">FreeSSL</option><option value="litessl">LiteSSL</option><option value="peeringhub">PeeringHub</option></select></label>
        <label>域名验证方式<select value={acmeChallenge} onChange={e => setAcmeChallenge(e.target.value)}><option value="http-01">HTTP-01（需要公网 80 端口）</option><option value="dns-01">DNS-01（Cloudflare）</option></select></label>
        {acmeChallenge === 'dns-01' && <label className="wide-field">Cloudflare DNS API Token<input type="password" value={cloudflareToken} onChange={e => setCloudflareToken(e.target.value)} placeholder="需要 Zone:Read + DNS:Edit 最小权限" required/><small>Token 将加密保存在控制中心；不会在 API 响应中回显。</small></label>}
        {!['letsencrypt','letsencrypt-staging','zerossl'].includes(acmeCA) && <><label>External Account Binding KID<input value={acmeEABKid} onChange={e => setAcmeEABKid(e.target.value)} placeholder="CA 提供的 EAB KID（如需要）"/></label><label>External Account Binding HMAC Key<input type="password" value={acmeEABHMAC} onChange={e => setAcmeEABHMAC(e.target.value)} placeholder="CA 提供的 EAB HMAC Key（如需要）"/></label></>}
        <div className="acme-actions"><button className="primary" disabled={acmeLoading}>{acmeLoading ? '提交中…' : '申请并托管证书'}</button><span className="hint">通配符证书必须使用 DNS-01。签发完成后可下载 PEM 证书包。</span></div>
      </form></section>
      <section className="panel acme-panel"><div className="panel-head"><div><p className="eyebrow">IMPORT CERTIFICATE</p><h2>导入现有 PFX / P12 证书</h2></div><span className="muted">商业 CA / 其他系统导出的证书包</span></div><form onSubmit={importPFX} className="acme-form">
        <label>证书域名<input value={pfxDomains} onChange={e => setPfxDomains(e.target.value)} placeholder="example.com, www.example.com" required/></label>
        <label>更新已有证书（可选）<select value={pfxReplaceId} onChange={e => { const id = e.target.value; setPfxReplaceId(id); const cert = managedCertificates.find(item => item.id === id); if (cert) setPfxDomains(cert.domains.join(', ')) }}><option value="">作为新证书导入</option>{managedCertificates.map(cert => <option key={cert.id} value={cert.id}>{cert.domains.join(', ')} · {cert.ca}</option>)}</select></label>
        <label>PFX / P12 文件<input key={pfxInputKey} type="file" accept=".pfx,.p12,application/x-pkcs12" onChange={e => setPfxFile(e.target.files?.[0] || null)} required/></label>
        <label>导出密码<input type="password" value={pfxPassword} onChange={e => setPfxPassword(e.target.value)} placeholder="输入 PFX 密码；无密码可留空"/></label>
        <div className="acme-actions"><button className="primary" disabled={loading || !pfxFile}>{loading ? "导入中…" : pfxReplaceId ? "更新并保存历史版本" : "导入并托管 PFX"}</button><span className="hint">密码仅用于本次导入。更新时必须与原证书域名集合一致，旧版本自动归档。</span></div>
      </form></section>
      <section className="panel acme-panel"><div className="panel-head"><div><p className="eyebrow">PEM IMPORT</p><h2>导入 PEM / CRT / KEY 证书</h2></div><span className="muted">适用于 DigiCert / Sectigo / GlobalSign 等商业证书</span></div><form onSubmit={importPEM} className="acme-form">
        <label>证书域名<input value={pemDomains} onChange={e => setPemDomains(e.target.value)} placeholder="example.com, www.example.com" required/></label>
        <label>更新已有证书（可选）<select value={pemReplaceId} onChange={e => { const id = e.target.value; setPemReplaceId(id); const cert = managedCertificates.find(item => item.id === id); if (cert) setPemDomains(cert.domains.join(', ')) }}><option value="">作为新证书导入</option>{managedCertificates.map(cert => <option key={cert.id} value={cert.id}>{cert.domains.join(', ')} · {cert.ca}</option>)}</select></label>
        <label>证书文件（CRT / CER / PEM / Fullchain）<input key={pemInputKey} type="file" accept=".crt,.cer,.pem,application/x-pem-file" onChange={e => setPemCertificateFile(e.target.files?.[0] || null)} required/></label>
        <label>私钥文件（KEY / PEM）<input key={pemInputKey + 1000} type="file" accept=".key,.pem" onChange={e => setPemPrivateKeyFile(e.target.files?.[0] || null)} required/></label>
        <label>中间证书链（可选）<input key={pemInputKey + 2000} type="file" accept=".crt,.cer,.pem" onChange={e => setPemIssuerFile(e.target.files?.[0] || null)}/></label>
        <div className="acme-actions"><button className="primary" disabled={loading || !pemCertificateFile || !pemPrivateKeyFile}>{loading ? "导入中…" : pemReplaceId ? "更新并保存历史版本" : "导入并托管 PEM"}</button><span className="hint">支持 Fullchain + 私钥；可选单独上传 CA 链。私钥通过 HTTPS 传输后使用 Vault 加密保存。</span></div>
      </form></section>
            <section className="panel acme-panel"><div className="panel-head"><div><p className="eyebrow">NGINX DEPLOYMENT · PHASE 4</p><h2>部署证书到 Nginx</h2></div><span className="muted">Linux Agent · 自动备份与回滚</span></div><form onSubmit={deployNginxToAgent} className="acme-form">
        <label>Linux Agent<select value={nginxAgentId} onChange={e => setNginxAgentId(e.target.value)} required><option value="">选择部署目标</option>{agents.filter(a => a.os.toLowerCase() === 'linux').map(a => <option key={a.id} value={a.id}>{a.name} · {a.status}</option>)}</select></label>
        <label>托管证书<select value={nginxCertificateId} onChange={e => { const id = e.target.value; setNginxCertificateId(id); const cert = managedCertificates.find(item => item.id === id); setNginxServerName(cert?.domains.find(name => !name.startsWith('*.')) || '') }} required><option value="">选择有效证书</option>{managedCertificates.filter(c => c.status === 'active').map(c => <option key={c.id} value={c.id}>{c.domains.join(', ')} · {date(c.notAfter)}</option>)}</select></label>
        <label>部署域名 / SNI<input value={nginxServerName} onChange={e => setNginxServerName(e.target.value)} placeholder="example.com" required/><small>必须由所选证书覆盖；通配符证书请填写实际主机名。</small></label>
        <label>TLS 验证地址<input value={nginxVerifyAddress} onChange={e => setNginxVerifyAddress(e.target.value)} placeholder="127.0.0.1" required/><small>默认从 Nginx 所在服务器本机验证，可填写该节点的内网 IP。</small></label>
        <label>TLS 验证端口<input type="number" min="1" max="65535" value={nginxVerifyPort} onChange={e => setNginxVerifyPort(e.target.value)} required/></label>
        <div className="acme-actions"><button className="primary" disabled={nginxLoading || !agents.some(a => a.os.toLowerCase() === 'linux') || !managedCertificates.some(c => c.status === 'active')}>{nginxLoading ? '创建任务中…' : '创建 Nginx 部署任务'}</button><span className="hint">Agent 仅执行固定的 nginx -t 和 systemctl reload nginx，不支持远程 Shell。Nginx 虚拟主机须预先引用 SSLGuard 证书路径。</span></div>
      </form></section>
            <section className="content-grid"><div className="panel"><div className="panel-head"><div><p className="eyebrow">DOMAINS</p><h2>域名巡检</h2></div><button className="ghost" onClick={() => void refresh()}>刷新</button></div><div className="table-wrap"><table><thead><tr><th>域名</th><th>状态</th><th>证书有效期</th><th>操作</th></tr></thead><tbody>{domains.map(d => { const c=latestByDomain.get(d.id); const days=c?daysLeft(c.notAfter):null; return <tr key={d.id}><td><strong>{d.hostname}</strong><small>:{d.port}</small></td><td><Status value={d.status}/></td><td>{c ? <span className={days!==null&&days<=30?'warning-text':''}>{days!==null&&days<=0?'已过期':`剩余 ${days} 天`}</span> : '等待探测'}</td><td><button className="link-button" onClick={() => void probe(d.id)}>重新检测</button></td></tr> })}{domains.length===0&&<tr><td colSpan={4} className="empty">尚未添加域名</td></tr>}</tbody></table></div></div>
        <div className="panel"><div className="panel-head"><div><p className="eyebrow">AGENTS</p><h2>Agent 节点</h2></div><button className="ghost" onClick={() => void createEnrollmentToken()}>生成注册令牌</button></div><div className="agent-list">{agents.map(a=><div className="agent-row" key={a.id}><div className="agent-icon">{a.os.toLowerCase().includes('win')?'W':'L'}</div><div className="agent-info"><strong>{a.name}</strong><small>{a.os} · {a.arch}</small></div><Status value={a.status}/><button className="link-button" onClick={() => void queueAgentPing(a.id)}>连通性测试</button></div>)}{agents.length===0&&<div className="empty">暂无 Agent 注册。可在服务器安装 Agent 后进行注册。</div>}</div></div></section>
      <section className="panel cert-panel"><div className="panel-head"><div><p className="eyebrow">AGENT TASK QUEUE</p><h2>Agent 任务队列</h2></div><span className="muted">最近 {agentTasks.length} 项</span></div><div className="table-wrap"><table><thead><tr><th>Agent</th><th>任务类型</th><th>状态</th><th>尝试次数</th><th>更新时间</th><th>错误信息</th></tr></thead><tbody>{agentTasks.map(t => { const agent = agents.find(a => a.id === t.agentId); return <tr key={t.id}><td><strong>{agent?.name || t.agentId.slice(0, 8)}</strong></td><td>{t.kind}</td><td><Status value={t.status}/></td><td>{t.attempts}/{t.maxAttempts}</td><td>{date(t.updatedAt)}</td><td>{t.error || '—'}</td></tr> })}{agentTasks.length===0&&<tr><td colSpan={6} className="empty">暂无 Agent 任务。可在 Agent 节点中下发连通性测试。</td></tr>}</tbody></table></div></section>
      {historyCertificateId && <section className="panel cert-panel"><div className="panel-head"><div><p className="eyebrow">CERTIFICATE VERSION HISTORY</p><h2>证书历史版本</h2></div><button className="ghost" onClick={() => { setHistoryCertificateId(''); setCertificateVersions([]) }}>关闭</button></div>{historyLoading ? <div className="empty">正在读取历史版本…</div> : <div className="table-wrap"><table><thead><tr><th>版本</th><th>颁发者</th><th>SHA-256 指纹</th><th>原证书到期时间</th><th>归档时间</th></tr></thead><tbody>{certificateVersions.map(v => <tr key={v.id}><td><strong>V{v.version}</strong></td><td>{v.issuer}</td><td><code>{v.fingerprintSha256.slice(0,24)}…</code></td><td>{date(v.notAfter)}</td><td>{date(v.replacedAt)}</td></tr>)}{certificateVersions.length===0&&<tr><td colSpan={5} className="empty">该证书尚无历史版本；首次更新或 ACME 续期后会自动归档旧版本。</td></tr>}</tbody></table></div>}</section>}
      <section id="notification-settings" className="panel acme-panel"><div className="panel-head"><div><p className="eyebrow">NOTIFICATION CHANNELS</p><h2>邮件与 Webhook 告警</h2></div><span className="muted">SMTP 必须启用 STARTTLS</span></div><form onSubmit={saveNotificationSettings} className="acme-form">
        <label className="wide-field"><span><input type="checkbox" checked={notifyEnabled} onChange={e => setNotifyEnabled(e.target.checked)}/> 启用通知投递</span><small>通知配置和密码使用本地 Vault AES-256-GCM 加密保存。</small></label>
        <label>SMTP 主机<input value={smtpHost} onChange={e => setSmtpHost(e.target.value)} placeholder="smtp.example.com"/></label>
        <label>SMTP 端口<input type="number" min="1" max="65535" value={smtpPort} onChange={e => setSmtpPort(e.target.value)}/></label>
        <label>SMTP 用户名<input value={smtpUsername} onChange={e => setSmtpUsername(e.target.value)} placeholder="可选"/></label>
        <label>SMTP 密码<input type="password" value={smtpPassword} onChange={e => setSmtpPassword(e.target.value)} placeholder={notificationSettings?.smtpPasswordConfigured ? '已配置；留空保持不变' : 'SMTP 密码'}/></label>
        <label>发件人邮箱<input type="email" value={smtpFrom} onChange={e => setSmtpFrom(e.target.value)} placeholder="sslguard@example.com"/></label>
        <label>收件人邮箱<input value={smtpRecipients} onChange={e => setSmtpRecipients(e.target.value)} placeholder="admin@example.com, ops@example.com"/></label>
        <label className="wide-field">Webhook HTTPS 地址<input value={webhookUrl} onChange={e => setWebhookUrl(e.target.value)} placeholder="https://example.com/sslguard/webhook"/></label>
        <label className="wide-field">Webhook Bearer Token<input type="password" value={webhookToken} onChange={e => setWebhookToken(e.target.value)} placeholder={notificationSettings?.webhookTokenConfigured ? '已配置；留空保持不变' : '可选的接收端认证令牌'}/></label>
        <div className="acme-actions"><button className="primary" disabled={notificationSaving}>{notificationSaving ? '保存中…' : '保存通知配置'}</button><button type="button" className="ghost" disabled={notificationTesting || !notificationSettings?.enabled} onClick={() => void testNotification()}>{notificationTesting ? '测试中…' : '发送测试通知'}</button><span className="hint">到期提醒：30 / 15 / 7 / 3 / 1 天及已过期；续期成功、失败和自动部署任务创建结果也会通知。</span></div>
      </form></section>
      <section id="notification-events" className="panel cert-panel"><div className="panel-head"><div><p className="eyebrow">NOTIFICATION DELIVERY LOG</p><h2>通知投递记录</h2></div><span className="muted">最近 {notificationEvents.length} 条</span></div><div className="table-wrap"><table><thead><tr><th>事件</th><th>状态</th><th>尝试次数</th><th>创建时间</th><th>错误信息</th></tr></thead><tbody>{notificationEvents.map(event => <tr key={event.id}><td><strong>{event.eventType}</strong><small>{event.certificateId.slice(0,12)}</small></td><td><Status value={event.status}/></td><td>{event.attempts}/10</td><td>{date(event.createdAt)}</td><td>{event.lastError || '—'}</td></tr>)}{notificationEvents.length===0&&<tr><td colSpan={5} className="empty">暂无通知投递记录。启用通知后，系统会在到期或续期事件发生时创建记录。</td></tr>}</tbody></table></div></section>
      <section id="managed-certificates" className="panel cert-panel"><div className="panel-head"><div><p className="eyebrow">MANAGED CERTIFICATES</p><h2>托管证书</h2></div><span className="muted">共 {managedCertificates.length} 张</span></div><div className="table-wrap"><table><thead><tr><th>域名</th><th>CA / 验证</th><th>到期时间</th><th>状态</th><th>操作</th></tr></thead><tbody>{managedCertificates.map(c=>{const days=daysLeft(c.notAfter);return <tr key={c.id}><td><strong>{c.domains.join(', ')}</strong><small>{c.fingerprintSha256.slice(0,24)}…</small><small>{renewalPolicies.find(p => p.certificateId === c.id)?.enabled ? '自动续期已启用' : (c.ca === 'manual' ? '手动商业证书' : '自动续期未启用')}</small></td><td>{c.ca==='manual'?'手动导入':c.ca}<small>{c.issuer}{c.challenge?` · ${c.challenge}`:''}{c.dnsProvider?` · ${c.dnsProvider}`:''}</small></td><td><span className={days<=30?'warning-text':''}>{date(c.notAfter)}（{days<=0?'已过期':`剩余 ${days} 天`}）</span></td><td><Status value={c.status}/></td><td><button className="link-button" onClick={()=>void openCertificateHistory(c.id)}>历史</button><button className="link-button" onClick={()=>void renewManaged(c.id)}>续期</button><button className="link-button" onClick={()=>void downloadManaged(c.id)}>下载</button></td></tr>})}{managedCertificates.length===0&&<tr><td colSpan={5} className="empty">尚无托管证书。使用上方 ACME 表单申请，或通过 API 导入 PEM 证书。</td></tr>}</tbody></table></div></section>
      <section className="panel cert-panel"><div className="panel-head"><div><p className="eyebrow">DISCOVERED CERTIFICATES</p><h2>最近发现的公开证书</h2></div><span className="muted">共 {certificates.length} 条记录</span></div><div className="table-wrap"><table><thead><tr><th>域名</th><th>颁发者</th><th>到期时间</th><th>证书链</th><th>SHA-256 指纹</th></tr></thead><tbody>{certificates.slice(0,12).map(c=><tr key={c.id}><td><strong>{c.hostname}</strong><small>{c.subject}</small></td><td>{c.issuer}</td><td>{date(c.notAfter)}</td><td><Status value={c.chainValid?'valid':'invalid'}/></td><td><code>{c.fingerprintSha256.slice(0,20)}…</code></td></tr>)}{certificates.length===0&&<tr><td colSpan={5} className="empty">暂无证书数据。添加域名后自动开始探测。</td></tr>}</tbody></table></div></section>
      <footer>SSLGuard v0.6.0 · 自动续期调度 · 邮件 / Webhook 告警</footer>
    </main>
  </div>
}

function Stat({label,value,hint,tone='normal'}:{label:string;value:number;hint:string;tone?:string}) { return <div className={`stat-card ${tone}`}><span>{label}</span><strong>{value}</strong><small>{hint}</small></div> }
function Status({value}:{value:string}) { const good=['active','online','valid','succeeded','sent'].includes(value); const bad=['error','failed','invalid','offline','expired'].includes(value); return <span className={`status ${good?'good':bad?'bad':'pending'}`}><i/>{({active:'正常',online:'在线',valid:'完整',succeeded:'成功',sent:'已发送',sending:'发送中',error:'异常',failed:'失败',invalid:'无效',offline:'离线',pending:'等待',queued:'排队中',leased:'执行中',expired:'已过期'} as Record<string,string>)[value]||value}</span> }
