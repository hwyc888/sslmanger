import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react'

type Domain = { id: string; hostname: string; port: number; sni: string; status: string; lastProbeAt?: string; lastError?: string }
type Certificate = { id: string; domainId: string; hostname: string; issuer: string; subject: string; fingerprintSha256: string; dnsNames: string[]; notBefore: string; notAfter: string; chainValid: boolean; chainError?: string }
type Agent = { id: string; name: string; os: string; arch: string; status: string; lastSeen: string; version: string }

const api = async <T,>(path: string, init: RequestInit = {}): Promise<T> => {
  const token = sessionStorage.getItem('sslguard-token') || ''
  const headers = new Headers(init.headers)
  headers.set('Content-Type', 'application/json')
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
  const [agents, setAgents] = useState<Agent[]>([])
  const [hostname, setHostname] = useState('')
  const [port, setPort] = useState('443')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')

  const refresh = useCallback(async () => {
    if (!authenticated) return
    try {
      const [d, c, a] = await Promise.all([
        api<{ items: Domain[] }>('/api/v1/domains'),
        api<{ items: Certificate[] }>('/api/v1/certificates'),
        api<{ items: Agent[] }>('/api/v1/agents'),
      ])
      setDomains(d.items); setCertificates(c.items); setAgents(a.items); setError('')
    } catch (e) { setError(e instanceof Error ? e.message : 'Request failed') }
  }, [authenticated])

  useEffect(() => { void refresh(); const timer = window.setInterval(() => void refresh(), 15000); return () => window.clearInterval(timer) }, [refresh])

  const latestByDomain = useMemo(() => {
    const map = new Map<string, Certificate>()
    for (const cert of certificates) if (!map.has(cert.domainId)) map.set(cert.domainId, cert)
    return map
  }, [certificates])
  const expiring = certificates.filter(c => daysLeft(c.notAfter) <= 30).length
  const expired = certificates.filter(c => daysLeft(c.notAfter) <= 0).length

  async function login() {
    sessionStorage.setItem('sslguard-token', token.trim()); setAuthenticated(true)
  }
  function logout() { sessionStorage.removeItem('sslguard-token'); setAuthenticated(false); setDomains([]); setCertificates([]); setAgents([]) }
  async function addDomain(e: FormEvent) {
    e.preventDefault(); setLoading(true); setError(''); setNotice('')
    try {
      const result = await api<{ jobId: string }>('/api/v1/domains', { method: 'POST', body: JSON.stringify({ hostname, port: Number(port) }) })
      setHostname(''); setNotice(`域名已添加，巡检任务 ${result.jobId} 已创建。`); await refresh()
    } catch (e) { setError(e instanceof Error ? e.message : '添加失败') }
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

  if (!authenticated) return <main className="login-shell"><section className="login-card"><div className="brand-mark">SG</div><p className="eyebrow">CERTIFICATE OPERATIONS</p><h1>SSLGuard</h1><p className="muted">SSL/TLS 证书集中监控与自动化管理</p><label>管理员访问令牌</label><input type="password" value={token} onChange={e => setToken(e.target.value)} placeholder="输入首次启动时生成的 admin token" onKeyDown={e => e.key === 'Enter' && void login()} /><button className="primary full" onClick={() => void login()} disabled={!token.trim()}>进入控制台</button><p className="hint">令牌仅保存在当前浏览器会话中。请勿将令牌分享给他人。</p></section></main>

  return <div className="app-shell">
    <aside className="sidebar"><div className="brand"><div className="brand-mark">SG</div><div><strong>SSLGuard</strong><small>Certificate Manager</small></div></div><nav><span className="nav-label">管理中心</span><a className="active">▦　控制台总览</a><a>◎　域名管理</a><a>◇　证书管理</a><a>▣　服务器管理</a><a>⌘　Agent 管理</a><a>↻　自动续期</a><a>⇧　部署任务</a><span className="nav-label spaced">系统管理</span><a>⚙　服务商配置</a><a>◉　告警通知</a><a>≡　操作审计</a></nav><div className="sidebar-bottom"><span className="online-dot"/> 控制中心已连接</div></aside>
    <main className="main-content"><header className="topbar"><div><p className="eyebrow">OVERVIEW</p><h1>证书管理总览</h1></div><div className="top-actions"><span className="server-state"><i/>系统运行中</span><button className="ghost" onClick={logout}>退出</button></div></header>
      {error && <div className="alert error">{error}</div>}{notice && <div className="alert success">{notice}</div>}
      <section className="stats-grid"><Stat label="管理域名" value={domains.length} hint="已登记的监控目标"/><Stat label="已发现证书" value={certificates.length} hint="公开 TLS 证书记录"/><Stat label="30 天内到期" value={expiring} hint="需要关注" tone="warning"/><Stat label="已过期" value={expired} hint="需要紧急处理" tone="danger"/></section>
      <section className="panel add-panel"><div><p className="eyebrow">NEW TARGET</p><h2>添加监控域名</h2><p className="muted">输入域名后，系统将自动探测公开 TLS 证书。</p></div><form onSubmit={addDomain} className="add-form"><input value={hostname} onChange={e => setHostname(e.target.value)} placeholder="例如 www.example.com" required/><input className="port-input" type="number" min="1" max="65535" value={port} onChange={e => setPort(e.target.value)} required/><button className="primary" disabled={loading}>{loading ? '提交中…' : '+ 添加域名'}</button></form><p className="hint wide">当前版本仅发现公开证书；签发、续期和 Agent 自动部署将在后续阶段启用。默认禁止探测私有 IP。</p></section>
      <section className="content-grid"><div className="panel"><div className="panel-head"><div><p className="eyebrow">DOMAINS</p><h2>域名巡检</h2></div><button className="ghost" onClick={() => void refresh()}>刷新</button></div><div className="table-wrap"><table><thead><tr><th>域名</th><th>状态</th><th>证书有效期</th><th>操作</th></tr></thead><tbody>{domains.map(d => { const c=latestByDomain.get(d.id); const days=c?daysLeft(c.notAfter):null; return <tr key={d.id}><td><strong>{d.hostname}</strong><small>:{d.port}</small></td><td><Status value={d.status}/></td><td>{c ? <span className={days!==null&&days<=30?'warning-text':''}>{days!==null&&days<=0?'已过期':`剩余 ${days} 天`}</span> : '等待探测'}</td><td><button className="link-button" onClick={() => void probe(d.id)}>重新检测</button></td></tr> })}{domains.length===0&&<tr><td colSpan={4} className="empty">尚未添加域名</td></tr>}</tbody></table></div></div>
        <div className="panel"><div className="panel-head"><div><p className="eyebrow">AGENTS</p><h2>Agent 节点</h2></div><button className="ghost" onClick={() => void createEnrollmentToken()}>生成注册令牌</button></div><div className="agent-list">{agents.map(a=><div className="agent-row" key={a.id}><div className="agent-icon">{a.os.toLowerCase().includes('win')?'W':'L'}</div><div className="agent-info"><strong>{a.name}</strong><small>{a.os} · {a.arch}</small></div><Status value={a.status}/></div>)}{agents.length===0&&<div className="empty">暂无 Agent 注册。可在服务器安装 Agent 后进行注册。</div>}</div></div></section>
      <section className="panel cert-panel"><div className="panel-head"><div><p className="eyebrow">CERTIFICATES</p><h2>最近发现的证书</h2></div><span className="muted">共 {certificates.length} 条记录</span></div><div className="table-wrap"><table><thead><tr><th>域名</th><th>颁发者</th><th>到期时间</th><th>证书链</th><th>SHA-256 指纹</th></tr></thead><tbody>{certificates.slice(0,12).map(c=><tr key={c.id}><td><strong>{c.hostname}</strong><small>{c.subject}</small></td><td>{c.issuer}</td><td>{date(c.notAfter)}</td><td><Status value={c.chainValid?'valid':'invalid'}/></td><td><code>{c.fingerprintSha256.slice(0,20)}…</code></td></tr>)}{certificates.length===0&&<tr><td colSpan={5} className="empty">暂无证书数据。添加域名后自动开始探测。</td></tr>}</tbody></table></div></section>
      <footer>SSLGuard v0.1.0 · Phase 1 foundation · 自动签发与部署能力尚未启用</footer>
    </main>
  </div>
}

function Stat({label,value,hint,tone='normal'}:{label:string;value:number;hint:string;tone?:string}) { return <div className={`stat-card ${tone}`}><span>{label}</span><strong>{value}</strong><small>{hint}</small></div> }
function Status({value}:{value:string}) { const good=['active','online','valid','succeeded'].includes(value); const bad=['error','failed','invalid','offline'].includes(value); return <span className={`status ${good?'good':bad?'bad':'pending'}`}><i/>{({active:'正常',online:'在线',valid:'完整',succeeded:'成功',error:'异常',failed:'失败',invalid:'无效',offline:'离线',pending:'等待',queued:'排队中'} as Record<string,string>)[value]||value}</span> }
