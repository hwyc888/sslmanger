import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react'

type Domain = { id: string; hostname: string; port: number; sni: string; status: string; lastProbeAt?: string; lastError?: string }
type Certificate = { id: string; domainId: string; hostname: string; issuer: string; subject: string; fingerprintSha256: string; dnsNames: string[]; notBefore: string; notAfter: string; chainValid: boolean; chainError?: string }
type ManagedCertificate = { id: string; domains: string[]; ca: string; email: string; challenge: string; dnsProvider?: string; issuer: string; subject: string; serialNumber: string; fingerprintSha256: string; notBefore: string; notAfter: string; status: string; lastIssuedAt: string }
type Agent = { id: string; name: string; os: string; arch: string; status: string; lastSeen: string; version: string }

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
  const [loading, setLoading] = useState(false)
  const [acmeLoading, setAcmeLoading] = useState(false)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [acmeDomains, setAcmeDomains] = useState('')
  const [acmeEmail, setAcmeEmail] = useState('')
  const [acmeChallenge, setAcmeChallenge] = useState('http-01')
  const [acmeDirectory, setAcmeDirectory] = useState('https://acme-staging-v02.api.letsencrypt.org/directory')
  const [dnsToken, setDnsToken] = useState('')
  const [eabKid, setEabKid] = useState('')
  const [eabHmac, setEabHmac] = useState('')
  const [issuing, setIssuing] = useState(false)
  const [issuedFiles, setIssuedFiles] = useState('')

  const refresh = useCallback(async () => {
    if (!authenticated) return
    try {
      const [d, c, m, a] = await Promise.all([
        api<{ items: Domain[] }>('/api/v1/domains'),
        api<{ items: Certificate[] }>('/api/v1/certificates'),
        api<{ items: ManagedCertificate[] }>('/api/v1/managed-certificates'),
        api<{ items: Agent[] }>('/api/v1/agents'),
      ])
      setDomains(d.items); setCertificates(c.items); setManagedCertificates(m.items); setAgents(a.items); setError('')
    } catch (e) { setError(e instanceof Error ? e.message : 'Request failed') }
  }, [authenticated])

  useEffect(() => { void refresh(); const timer = window.setInterval(() => void refresh(), 15000); return () => window.clearInterval(timer) }, [refresh])

  const latestByDomain = useMemo(() => {
    const map = new Map<string, Certificate>()
    for (const cert of certificates) if (!map.has(cert.domainId)) map.set(cert.domainId, cert)
    return map
  }, [certificates])
  const expiryDates = [...certificates.map(c => c.notAfter), ...managedCertificates.map(c => c.notAfter)]
  const expiring = expiryDates.filter(d => daysLeft(d) <= 30).length
  const expired = expiryDates.filter(d => daysLeft(d) <= 0).length

  async function login() {
    sessionStorage.setItem('sslguard-token', token.trim()); setAuthenticated(true)
  }
  function logout() { sessionStorage.removeItem('sslguard-token'); setAuthenticated(false); setDomains([]); setCertificates([]); setManagedCertificates([]); setAgents([]) }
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
      const result = await api<ManagedCertificate>('/api/v1/managed-certificates/import', { method: 'POST', body: JSON.stringify({ domains: names, pfxBase64, pfxPassword }) })
      setNotice(`PFX 证书 ${result.id} 已导入并托管。`); setPfxDomains(''); setPfxPassword(''); setPfxFile(null); setPfxInputKey(v => v + 1); await refresh()
    } catch (e) { setError(e instanceof Error ? e.message : 'PFX 导入失败') }
    finally { setLoading(false) }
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

  async function issueCertificate(e: FormEvent) {
    e.preventDefault(); setIssuing(true); setError(''); setNotice(''); setIssuedFiles('')
    try {
      const result = await api<{ certificate: { notAfter: string; certificateFile: string; privateKeyFile: string } }>('/api/v1/acme/obtain', {
        method: 'POST',
        body: JSON.stringify({
          domains: acmeDomains.split(/[;,\\s]+/).map(v => v.trim()).filter(Boolean),
          email: acmeEmail,
          caDirectory: acmeDirectory,
          challenge: acmeChallenge,
          dnsProvider: acmeChallenge === 'dns-01' ? 'cloudflare' : '',
          dnsToken: acmeChallenge === 'dns-01' ? dnsToken : '',
          eabKid,
          eabHmac,
        }),
      })
      setNotice(`证书签发成功，到期时间：${date(result.certificate.notAfter)}`)
      setIssuedFiles(`证书：${result.certificate.certificateFile}；私钥：${result.certificate.privateKeyFile}`)
      setDnsToken('')
    } catch (e) { setError(e instanceof Error ? e.message : '证书签发失败') }
    finally { setIssuing(false) }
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
    <aside className="sidebar"><div className="brand"><div className="brand-mark">SG</div><div><strong>SSLGuard</strong><small>Certificate Manager</small></div></div><nav><span className="nav-label">管理中心</span><a className="active">▦　控制台总览</a><a>◎　域名管理</a><a>◇　证书管理</a><a>▣　服务器管理</a><a>⌘　Agent 管理</a><a>↻　自动续期</a><a>⇧　部署任务</a><span className="nav-label spaced">系统管理</span><a>⚙　服务商配置</a><a>◉　告警通知</a><a>≡　操作审计</a></nav><div className="sidebar-bottom"><span className="online-dot"/> 控制中心已连接</div></aside>
    <main className="main-content"><header className="topbar"><div><p className="eyebrow">OVERVIEW</p><h1>证书管理总览</h1></div><div className="top-actions"><span className="server-state"><i/>系统运行中</span><button className="ghost" onClick={logout}>退出</button></div></header>
      {error && <div className="alert error">{error}</div>}{notice && <div className="alert success">{notice}</div>}
      <section className="stats-grid"><Stat label="管理域名" value={domains.length} hint="已登记的监控目标"/><Stat label="已发现证书" value={certificates.length + managedCertificates.length} hint="公开探测 + 托管证书"/><Stat label="30 天内到期" value={expiring} hint="需要关注" tone="warning"/><Stat label="已过期" value={expired} hint="需要紧急处理" tone="danger"/></section>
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
      <section className="panel acme-panel"><div className="panel-head"><div><p className="eyebrow">IMPORT CERTIFICATE</p><h2>导入现有 PFX / P12 证书</h2></div><span className="muted">Windows IIS / 其他系统导出的证书包</span></div><form onSubmit={importPFX} className="acme-form"><label>证书域名<input value={pfxDomains} onChange={e => setPfxDomains(e.target.value)} placeholder="example.com, www.example.com" required/></label><label>PFX / P12 文件<input key={pfxInputKey} type="file" accept=".pfx,.p12,application/x-pkcs12" onChange={e => setPfxFile(e.target.files?.[0] || null)} required/></label><label>导出密码<input type="password" value={pfxPassword} onChange={e => setPfxPassword(e.target.value)} placeholder="输入 PFX 密码；无密码可留空"/></label><div className="acme-actions"><button className="primary" disabled={loading || !pfxFile}>{loading ? "导入中…" : "导入并托管 PFX"}</button><span className="hint">PFX 密码仅用于当前导入请求，不会保存；导入后私钥使用本地 Vault 加密。</span></div></form></section>
      <section className="panel add-panel acme-panel"><div><p className="eyebrow">ACME ISSUANCE · PHASE 2</p><h2>申请 / 签发证书</h2><p className="muted">通过 ACME CA 签发新证书。当前支持 HTTP-01 和 Cloudflare DNS-01。</p></div><form onSubmit={issueCertificate} className="add-form acme-form"><input value={acmeDomains} onChange={e => setAcmeDomains(e.target.value)} placeholder="域名，多个用空格或逗号分隔；DNS-01 可用 *.example.com" required/><input value={acmeEmail} onChange={e => setAcmeEmail(e.target.value)} type="email" placeholder="ACME 联系邮箱" required/><select value={acmeChallenge} onChange={e => setAcmeChallenge(e.target.value)}><option value="http-01">HTTP-01（需要公网 TCP/80）</option><option value="dns-01">DNS-01（Cloudflare）</option></select><input value={acmeDirectory} onChange={e => setAcmeDirectory(e.target.value)} placeholder="ACME Directory URL（默认 Let's Encrypt Staging）" required/><input value={eabKid} onChange={e => setEabKid(e.target.value)} placeholder="EAB KID（可选，部分商业 CA 需要）"/><input type="password" value={eabHmac} onChange={e => setEabHmac(e.target.value)} placeholder="EAB HMAC Key（可选）"/>{acmeChallenge === 'dns-01' && <input type="password" value={dnsToken} onChange={e => setDnsToken(e.target.value)} placeholder="Cloudflare DNS API Token" required/>}<button className="primary" disabled={issuing}>{issuing ? '正在向 CA 申请…' : '申请证书'}</button></form><p className="hint wide">当前默认使用 Let's Encrypt Staging 测试环境。HTTP-01 需公网可访问 80 端口；DNS-01 Token 仅用于本次申请，不会返回给浏览器以外的日志或响应。证书与私钥保存在控制中心 data 目录，私钥文件权限为 600。自动续期和 Agent 部署将在后续阶段实现。</p>{issuedFiles && <p className="hint wide">{issuedFiles}</p>}</section>
      <section className="content-grid"><div className="panel"><div className="panel-head"><div><p className="eyebrow">DOMAINS</p><h2>域名巡检</h2></div><button className="ghost" onClick={() => void refresh()}>刷新</button></div><div className="table-wrap"><table><thead><tr><th>域名</th><th>状态</th><th>证书有效期</th><th>操作</th></tr></thead><tbody>{domains.map(d => { const c=latestByDomain.get(d.id); const days=c?daysLeft(c.notAfter):null; return <tr key={d.id}><td><strong>{d.hostname}</strong><small>:{d.port}</small></td><td><Status value={d.status}/></td><td>{c ? <span className={days!==null&&days<=30?'warning-text':''}>{days!==null&&days<=0?'已过期':`剩余 ${days} 天`}</span> : '等待探测'}</td><td><button className="link-button" onClick={() => void probe(d.id)}>重新检测</button></td></tr> })}{domains.length===0&&<tr><td colSpan={4} className="empty">尚未添加域名</td></tr>}</tbody></table></div></div>
        <div className="panel"><div className="panel-head"><div><p className="eyebrow">AGENTS</p><h2>Agent 节点</h2></div><button className="ghost" onClick={() => void createEnrollmentToken()}>生成注册令牌</button></div><div className="agent-list">{agents.map(a=><div className="agent-row" key={a.id}><div className="agent-icon">{a.os.toLowerCase().includes('win')?'W':'L'}</div><div className="agent-info"><strong>{a.name}</strong><small>{a.os} · {a.arch}</small></div><Status value={a.status}/></div>)}{agents.length===0&&<div className="empty">暂无 Agent 注册。可在服务器安装 Agent 后进行注册。</div>}</div></div></section>
      <section className="panel cert-panel"><div className="panel-head"><div><p className="eyebrow">MANAGED CERTIFICATES</p><h2>托管证书</h2></div><span className="muted">共 {managedCertificates.length} 张</span></div><div className="table-wrap"><table><thead><tr><th>域名</th><th>CA / 验证</th><th>到期时间</th><th>状态</th><th>操作</th></tr></thead><tbody>{managedCertificates.map(c=>{const days=daysLeft(c.notAfter);return <tr key={c.id}><td><strong>{c.domains.join(', ')}</strong><small>{c.fingerprintSha256.slice(0,24)}…</small></td><td>{c.ca}<small>{c.challenge}{c.dnsProvider?` · ${c.dnsProvider}`:''}</small></td><td><span className={days<=30?'warning-text':''}>{date(c.notAfter)}（{days<=0?'已过期':`剩余 ${days} 天`}）</span></td><td><Status value={c.status}/></td><td><button className="link-button" onClick={()=>void renewManaged(c.id)}>续期</button><button className="link-button" onClick={()=>void downloadManaged(c.id)}>下载</button></td></tr>})}{managedCertificates.length===0&&<tr><td colSpan={5} className="empty">尚无托管证书。使用上方 ACME 表单申请，或通过 API 导入 PEM 证书。</td></tr>}</tbody></table></div></section>
      <section className="panel cert-panel"><div className="panel-head"><div><p className="eyebrow">DISCOVERED CERTIFICATES</p><h2>最近发现的公开证书</h2></div><span className="muted">共 {certificates.length} 条记录</span></div><div className="table-wrap"><table><thead><tr><th>域名</th><th>颁发者</th><th>到期时间</th><th>证书链</th><th>SHA-256 指纹</th></tr></thead><tbody>{certificates.slice(0,12).map(c=><tr key={c.id}><td><strong>{c.hostname}</strong><small>{c.subject}</small></td><td>{c.issuer}</td><td>{date(c.notAfter)}</td><td><Status value={c.chainValid?'valid':'invalid'}/></td><td><code>{c.fingerprintSha256.slice(0,20)}…</code></td></tr>)}{certificates.length===0&&<tr><td colSpan={5} className="empty">暂无证书数据。添加域名后自动开始探测。</td></tr>}</tbody></table></div></section>
      <footer>SSLGuard v0.2.0 · ACME 签发与证书托管基础能力 · 服务器自动部署功能正在开发</footer>
    </main>
  </div>
}

function Stat({label,value,hint,tone='normal'}:{label:string;value:number;hint:string;tone?:string}) { return <div className={`stat-card ${tone}`}><span>{label}</span><strong>{value}</strong><small>{hint}</small></div> }
function Status({value}:{value:string}) { const good=['active','online','valid','succeeded'].includes(value); const bad=['error','failed','invalid','offline','expired'].includes(value); return <span className={`status ${good?'good':bad?'bad':'pending'}`}><i/>{({active:'正常',online:'在线',valid:'完整',succeeded:'成功',error:'异常',failed:'失败',invalid:'无效',offline:'离线',pending:'等待',queued:'排队中',expired:'已过期'} as Record<string,string>)[value]||value}</span> }
