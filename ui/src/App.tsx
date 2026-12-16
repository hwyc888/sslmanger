import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react'

type Domain = { id: string; hostname: string; port: number; sni: string; groupId: string; status: string; lastProbeAt?: string; lastError?: string }
type DomainGroup = { id: string; name: string; description: string; domainCount: number; createdAt: string; updatedAt: string }
type DomainBatchEditDraft = { id: string; hostname: string; port: string; sni: string; groupId: string }
type DomainImportPreviewItem = { row: number; hostname: string; port: number; sni: string; valid: boolean; duplicate: boolean; error?: string }
type DomainImportPreview = { items: DomainImportPreviewItem[]; validCount: number; errorCount: number }
type Certificate = { id: string; domainId: string; hostname: string; issuer: string; subject: string; fingerprintSha256: string; dnsNames: string[]; notBefore: string; notAfter: string; chainValid: boolean; chainError?: string }
type ManagedCertificate = { id: string; domains: string[]; ca: string; email: string; challenge: string; dnsProvider?: string; issuer: string; subject: string; serialNumber: string; fingerprintSha256: string; notBefore: string; notAfter: string; status: string; lastIssuedAt: string }
type ManagedCertificateVersion = { id: string; certificateId: string; version: number; domains: string[]; ca: string; issuer: string; subject: string; serialNumber: string; fingerprintSha256: string; notBefore: string; notAfter: string; status: string; replacedAt: string }
type Agent = { id: string; name: string; os: string; arch: string; status: string; lastSeen: string; version: string }
type AgentTask = { id: string; agentId: string; kind: string; status: string; attempts: number; maxAttempts: number; error?: string; createdAt: string; updatedAt: string; completedAt?: string }
type DeploymentTask = AgentTask & { payload: { certificateId: string; serverName?: string; siteName?: string; httpsPort?: number }; result?: Record<string, unknown>; retryOf?: string; retriedBy?: string }
type DeploymentTarget = { kind: 'nginx' | 'iis'; agentId: string; siteName: string; serverName: string; httpsPort: number; verifyAddress: string; verifyPort: number }
type RenewalPolicy = { certificateId: string; enabled: boolean; renewBeforeDays: number; autoDeploy: boolean; deploymentTargets?: DeploymentTarget[]; agentId?: string; serverName?: string; verifyAddress?: string; verifyPort?: number; consecutiveFailures: number; nextAttemptAt?: string; lastAttemptAt?: string; lastSuccessAt?: string; lastError?: string }
type NotificationSettings = { enabled: boolean; smtpHost: string; smtpPort: number; smtpUsername: string; smtpFrom: string; smtpRecipients: string[]; smtpPasswordConfigured: boolean; webhookUrl: string; webhookTokenConfigured: boolean; updatedAt: string }
type NotificationEvent = { id: string; certificateId: string; eventType: string; status: string; attempts: number; createdAt: string; sentAt?: string; lastError?: string }
type AccessSession = { id: string; name: string; role: 'admin' | 'operator' | 'viewer'; scoped?: boolean }
type AccessToken = { id: string; name: string; role: 'operator' | 'viewer'; agentIds?: string[]; certificateIds?: string[]; domainIds?: string[]; scoped?: boolean; createdAt: string; expiresAt?: string; lastUsedAt?: string; revokedAt?: string }
type ApprovalRequest = { id: string; action: string; targetId?: string; resource: string; summary: string; requesterId: string; requesterName: string; status: 'pending' | 'processing' | 'approved' | 'rejected' | 'expired' | 'failed'; createdAt: string; expiresAt: string; reviewedBy?: string; reviewedAt?: string; reviewComment?: string; resultId?: string; error?: string }
type AuditEntry = { id: string; actor: string; action: string; resource: string; result: string; createdAt: string }
type DashboardPage = 'overview' | 'servers' | 'certificates' | 'renewal' | 'notifications' | 'notification-events' | 'approvals' | 'agents' | 'deployments' | 'access' | 'audit' | 'providers'

type NavigationIcon = 'dashboard' | 'certificate' | 'providers' | 'domains' | 'server' | 'automation' | 'deployments' | 'alerts' | 'history' | 'approval' | 'users' | 'audit' | 'more' | 'close'
type NavigationItem = { page: DashboardPage; label: string; icon: NavigationIcon }
type NavigationGroup = { label: string; items: NavigationItem[] }

type ACMEProvider = { code: string; name: string; product: string; directory: string; environment: 'production' | 'staging'; eab: 'none' | 'automatic' | 'server' }
type CustomACMEProvider = { id: string; name: string; directoryUrl: string; eabRequired: boolean; createdAt: string; updatedAt: string }
type ACMECheckResult = { directoryUrl: string; externalAccountRequired: boolean }
type DNSCredentialField = { key: string; label: string; placeholder: string; required?: boolean }
type DNSPermissionTestResult = { provider: string; domain: string; txtRecordCreated: boolean; txtRecordRemoved: boolean }
const dnsCredentialFields: Record<string, DNSCredentialField[]> = {
  cloudflare: [{ key: 'apiToken', label: 'Cloudflare API Token', placeholder: 'Zone:Read + DNS:Edit 最小权限', required: true }],
  alidns: [
    { key: 'accessKeyId', label: '阿里云 AccessKey ID', placeholder: 'AccessKey ID', required: true },
    { key: 'accessKeySecret', label: '阿里云 AccessKey Secret', placeholder: 'AccessKey Secret', required: true },
    { key: 'securityToken', label: 'STS Security Token（可选）', placeholder: '临时凭证可填写' },
    { key: 'regionId', label: 'Region ID（可选）', placeholder: 'cn-hangzhou' },
  ],
  tencentcloud: [
    { key: 'secretId', label: '腾讯云 SecretId', placeholder: 'SecretId', required: true },
    { key: 'secretKey', label: '腾讯云 SecretKey', placeholder: 'SecretKey', required: true },
    { key: 'sessionToken', label: 'Session Token（可选）', placeholder: '临时凭证可填写' },
    { key: 'region', label: '地域（可选）', placeholder: 'ap-guangzhou' },
  ],
  route53: [
    { key: 'accessKeyId', label: 'AWS Access Key ID', placeholder: 'Access Key ID', required: true },
    { key: 'secretAccessKey', label: 'AWS Secret Access Key', placeholder: 'Secret Access Key', required: true },
    { key: 'sessionToken', label: 'Session Token（可选）', placeholder: 'STS 临时凭证可填写' },
    { key: 'region', label: 'AWS Region', placeholder: 'us-east-1', required: true },
    { key: 'hostedZoneId', label: 'Hosted Zone ID（可选）', placeholder: 'Z0123456789ABC' },
    { key: 'assumeRoleArn', label: 'Assume Role ARN（可选）', placeholder: 'arn:aws:iam::123456789012:role/Route53DNS01' },
  ],
  digitalocean: [{ key: 'authToken', label: 'DigitalOcean API Token', placeholder: '具有 DNS 写入权限的 API Token', required: true }],
}

// Keep aligned with CA shortcodes in the pinned lego v5.3.1 dependency.
const acmeProviders: ACMEProvider[] = [
  { code: 'letsencrypt', name: "Let's Encrypt", product: 'DV · 生产', directory: 'https://acme-v02.api.letsencrypt.org/directory', environment: 'production', eab: 'none' },
  { code: 'letsencrypt-staging', name: "Let's Encrypt", product: '测试环境', directory: 'https://acme-staging-v02.api.letsencrypt.org/directory', environment: 'staging', eab: 'none' },
  { code: 'zerossl', name: 'ZeroSSL', product: 'DV · ACME', directory: 'https://acme.zerossl.com/v2/DV90', environment: 'production', eab: 'automatic' },
  { code: 'googletrust', name: 'Google Trust Services', product: 'DV · 生产', directory: 'https://dv.acme-v02.api.pki.goog/directory', environment: 'production', eab: 'server' },
  { code: 'googletrust-staging', name: 'Google Trust Services', product: '测试环境', directory: 'https://dv.acme-v02.test-api.pki.goog/directory', environment: 'staging', eab: 'server' },
  { code: 'actalis', name: 'Actalis', product: 'ACME', directory: 'https://acme-api.actalis.com/acme/directory', environment: 'production', eab: 'server' },
  { code: 'globalsign', name: 'GlobalSign', product: 'ACME', directory: 'https://emea.acme.atlas.globalsign.com/directory', environment: 'production', eab: 'server' },
  { code: 'digicert', name: 'DigiCert', product: 'ACME Automation', directory: 'https://one.digicert.com/mpki/api/v1/acme/v2/directory', environment: 'production', eab: 'server' },
  { code: 'sectigo', name: 'Sectigo', product: 'DV', directory: 'https://acme.sectigo.com/v2/DV', environment: 'production', eab: 'server' },
  { code: 'sectigoov', name: 'Sectigo', product: 'OV', directory: 'https://acme.sectigo.com/v2/OV', environment: 'production', eab: 'server' },
  { code: 'sectigoev', name: 'Sectigo', product: 'EV', directory: 'https://acme.sectigo.com/v2/EV', environment: 'production', eab: 'server' },
  { code: 'sslcomrsa', name: 'SSL.com', product: 'DV · RSA', directory: 'https://acme.ssl.com/sslcom-dv-rsa', environment: 'production', eab: 'server' },
  { code: 'sslcomecc', name: 'SSL.com', product: 'DV · ECC', directory: 'https://acme.ssl.com/sslcom-dv-ecc', environment: 'production', eab: 'server' },
  { code: 'freessl', name: 'FreeSSL', product: 'DV · ACME', directory: 'https://acmepro.freessl.cn/v2/DV', environment: 'production', eab: 'server' },
  { code: 'litessl', name: 'LiteSSL', product: 'ACME', directory: 'https://acme.litessl.com/acme/v2/directory', environment: 'production', eab: 'server' },
  { code: 'peeringhub', name: 'PeeringHub', product: 'ACME', directory: 'https://stica.peeringhub.io/acme', environment: 'production', eab: 'server' },
]
const pageMeta: Record<DashboardPage, { eyebrow: string; title: string }> = {
  overview: { eyebrow: 'OPERATIONS WORKSPACE', title: '运营工作台' },
  servers: { eyebrow: 'DOMAINS & SITES', title: '域名与站点' },
  certificates: { eyebrow: 'CERTIFICATE ASSETS', title: '证书资产' },
  renewal: { eyebrow: 'AUTOMATED RENEWAL', title: '自动续期' },
  notifications: { eyebrow: 'ALERT SETTINGS', title: '告警设置' },
  'notification-events': { eyebrow: 'NOTIFICATION HISTORY', title: '通知记录' },
  approvals: { eyebrow: 'APPROVAL WORKFLOW', title: '操作审批' },
  agents: { eyebrow: 'SERVER NODES', title: '服务器节点' },
  deployments: { eyebrow: 'DEPLOYMENT TASKS', title: '部署任务' },
  access: { eyebrow: 'USER & ACCESS CONTROL', title: '用户与权限' },
  audit: { eyebrow: 'AUDIT LOG', title: '审计日志' },
  providers: { eyebrow: 'CA & DNS PROVIDERS', title: 'CA / DNS 服务商' },
}

const api = async <T,>(path: string, init: RequestInit = {}): Promise<T> => {
  const token = sessionStorage.getItem('sslguard-token') || ''
  const headers = new Headers(init.headers)
  if (init.body && !(init.body instanceof FormData) && !headers.has('Content-Type')) headers.set('Content-Type', 'application/json')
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
  const [activePage, setActivePage] = useState<DashboardPage>('overview')
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false)
  const [mobileMoreOpen, setMobileMoreOpen] = useState(false)
  const [session, setSession] = useState<AccessSession | null>(null)
  const [accessTokens, setAccessTokens] = useState<AccessToken[]>([])
  const [approvals, setApprovals] = useState<ApprovalRequest[]>([])
  const [approvalBusyId, setApprovalBusyId] = useState('')
  const [auditLogs, setAuditLogs] = useState<AuditEntry[]>([])
  const [accessTokenName, setAccessTokenName] = useState('')
  const [accessTokenRole, setAccessTokenRole] = useState<'operator' | 'viewer'>('viewer')
  const [accessTokenExpiresInDays, setAccessTokenExpiresInDays] = useState('90')
  const [accessTokenAgentIds, setAccessTokenAgentIds] = useState<string[]>([])
  const [accessTokenCertificateIds, setAccessTokenCertificateIds] = useState<string[]>([])
  const [accessTokenDomainIds, setAccessTokenDomainIds] = useState<string[]>([])
  const [accessTokenSaving, setAccessTokenSaving] = useState(false)
  const [createdAccessToken, setCreatedAccessToken] = useState('')
  const [domains, setDomains] = useState<Domain[]>([])
  const [domainGroups, setDomainGroups] = useState<DomainGroup[]>([])
  const [certificates, setCertificates] = useState<Certificate[]>([])
  const [managedCertificates, setManagedCertificates] = useState<ManagedCertificate[]>([])
  const [customProviders, setCustomProviders] = useState<CustomACMEProvider[]>([])
  const [agents, setAgents] = useState<Agent[]>([])
  const [enrollmentToken, setEnrollmentToken] = useState<{ token: string; expiresAt: string } | null>(null)
  const [agentTasks, setAgentTasks] = useState<AgentTask[]>([])
  const [deploymentTasks, setDeploymentTasks] = useState<DeploymentTask[]>([])
  const [retryingDeploymentTaskId, setRetryingDeploymentTaskId] = useState('')
  const [upgradeAgentId, setUpgradeAgentId] = useState('')
  const [upgradeVersion, setUpgradeVersion] = useState('')
  const [upgradeSHA256, setUpgradeSHA256] = useState('')
  const [upgradeSubmitting, setUpgradeSubmitting] = useState(false)
  const [nginxAgentId, setNginxAgentId] = useState('')
  const [nginxCertificateId, setNginxCertificateId] = useState('')
  const [nginxServerName, setNginxServerName] = useState('')
  const [nginxVerifyAddress, setNginxVerifyAddress] = useState('127.0.0.1')
  const [nginxVerifyPort, setNginxVerifyPort] = useState('443')
  const [nginxLoading, setNginxLoading] = useState(false)
  const [iisAgentId, setIisAgentId] = useState('')
  const [iisCertificateId, setIisCertificateId] = useState('')
  const [iisSiteName, setIisSiteName] = useState('Default Web Site')
  const [iisServerName, setIisServerName] = useState('')
  const [iisHttpsPort, setIisHttpsPort] = useState('443')
  const [iisVerifyAddress, setIisVerifyAddress] = useState('127.0.0.1')
  const [iisVerifyPort, setIisVerifyPort] = useState('443')
  const [iisLoading, setIisLoading] = useState(false)
  const [hostname, setHostname] = useState('')
  const [port, setPort] = useState('443')
  const [domainSNI, setDomainSNI] = useState('')
  const [editingDomainId, setEditingDomainId] = useState('')
  const [deletingDomainId, setDeletingDomainId] = useState('')
  const [selectedDomainIds, setSelectedDomainIds] = useState<string[]>([])
  const [batchEditDomains, setBatchEditDomains] = useState<DomainBatchEditDraft[]>([])
  const [domainBatchBusy, setDomainBatchBusy] = useState(false)
  const [domainImportFile, setDomainImportFile] = useState<File | null>(null)
  const [domainImportPreview, setDomainImportPreview] = useState<DomainImportPreview | null>(null)
  const [domainImportBusy, setDomainImportBusy] = useState(false)
  const [domainImportInputKey, setDomainImportInputKey] = useState(0)
  const [domainGroupID, setDomainGroupID] = useState('')
  const [domainGroupName, setDomainGroupName] = useState('')
  const [domainGroupDescription, setDomainGroupDescription] = useState('')
  const [editingDomainGroupId, setEditingDomainGroupId] = useState('')
  const [domainGroupSaving, setDomainGroupSaving] = useState(false)
  const [domainGroupBusyId, setDomainGroupBusyId] = useState('')
  const [selectedDomainGroupFilter, setSelectedDomainGroupFilter] = useState('all')
  const [selectedDomainStatusFilter, setSelectedDomainStatusFilter] = useState('all')
  const [domainImportGroupID, setDomainImportGroupID] = useState('')
  const [acmeDomains, setAcmeDomains] = useState('')
  const [acmeEmail, setAcmeEmail] = useState('')
  const [acmeCA, setAcmeCA] = useState('letsencrypt')
  const [acmeDirectoryURL, setAcmeDirectoryURL] = useState('')
  const [providerName, setProviderName] = useState('')
  const [providerDirectoryURL, setProviderDirectoryURL] = useState('')
  const [editingProviderId, setEditingProviderId] = useState('')
  const [providerTesting, setProviderTesting] = useState(false)
  const [providerSaving, setProviderSaving] = useState(false)
  const [providerTestedURL, setProviderTestedURL] = useState('')
  const [providerTestResult, setProviderTestResult] = useState<ACMECheckResult | null>(null)
  const [acmeChallenge, setAcmeChallenge] = useState('http-01')
  const [dnsProvider, setDNSProvider] = useState('cloudflare')
  const [dnsCredentials, setDNSCredentials] = useState<Record<string, string>>({})
  const [dnsTestDomain, setDNSTestDomain] = useState('')
  const [dnsTesting, setDNSTesting] = useState(false)
  const [dnsTestResult, setDNSTestResult] = useState<DNSPermissionTestResult | null>(null)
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
  const [certificateAction, setCertificateAction] = useState<'' | 'issue' | 'pfx' | 'pem'>('')
  const [certificateVersions, setCertificateVersions] = useState<ManagedCertificateVersion[]>([])
  const [historyLoading, setHistoryLoading] = useState(false)
  const [renewalPolicies, setRenewalPolicies] = useState<RenewalPolicy[]>([])
  const [policyCertificateId, setPolicyCertificateId] = useState('')
  const [policyEnabled, setPolicyEnabled] = useState(false)
  const [policyRenewBeforeDays, setPolicyRenewBeforeDays] = useState('30')
  const [policyDeploymentTargets, setPolicyDeploymentTargets] = useState<DeploymentTarget[]>([])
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
      const identity = await api<AccessSession>('/api/v1/session')
      setSession(identity)
      const [d, c, m, a, t, p, deployments, approvalResult, providerResult, domainGroupResult] = await Promise.all([
        api<{ items: Domain[] }>('/api/v1/domains'),
        api<{ items: Certificate[] }>('/api/v1/certificates'),
        api<{ items: ManagedCertificate[] }>('/api/v1/managed-certificates'),
        api<{ items: Agent[] }>('/api/v1/agents'),
        api<{ items: AgentTask[] }>('/api/v1/agent-tasks'),
        api<{ items: RenewalPolicy[] }>('/api/v1/renewal-policies'),
        api<{ items: DeploymentTask[] }>('/api/v1/deployments?limit=100'),
        api<{ items: ApprovalRequest[] }>('/api/v1/approvals'),
        api<{ items: CustomACMEProvider[] }>('/api/v1/acme/providers'),
        api<{ items: DomainGroup[] }>('/api/v1/domain-groups'),
      ])
      setDomains(d.items); setDomainGroups(domainGroupResult.items); setCertificates(c.items); setManagedCertificates(m.items); setAgents(a.items); setAgentTasks(t.items); setDeploymentTasks(deployments.items)
      setRenewalPolicies(p.items); setApprovals(approvalResult.items); setCustomProviders(providerResult.items)
      if (identity.role === 'viewer') {
        setNotificationSettings(null); setNotificationEvents([])
      } else {
        const [settings, events] = await Promise.all([
          api<NotificationSettings>('/api/v1/notifications/settings'),
          api<{ items: NotificationEvent[] }>('/api/v1/notifications/events'),
        ])
        setNotificationSettings(settings); setNotificationEvents(events.items)
      }
      if (identity.role === 'admin') {
        const [tokens, logs] = await Promise.all([
          api<{ items: AccessToken[] }>('/api/v1/access-tokens'),
          api<{ items: AuditEntry[] }>('/api/v1/audit-logs'),
        ])
        setAccessTokens(tokens.items); setAuditLogs(logs.items)
      } else {
        setAccessTokens([]); setAuditLogs([]); setCreatedAccessToken('')
      }
      setError('')
    } catch (e) { setError(e instanceof Error ? e.message : 'Request failed') }
  }, [authenticated])

  useEffect(() => { void refresh(); const timer = window.setInterval(() => void refresh(), 15000); return () => window.clearInterval(timer) }, [refresh])
  useEffect(() => {
    const validIDs = new Set(domains.map(item => item.id))
    setSelectedDomainIds(current => current.filter(id => validIDs.has(id)))
  }, [domains])
  useEffect(() => { window.scrollTo({ top: 0, behavior: 'auto' }) }, [activePage])
  useEffect(() => {
    document.querySelectorAll<HTMLTableElement>('.main-content table').forEach(table => {
      const labels = Array.from(table.querySelectorAll('thead th'), cell => cell.textContent?.trim() || '')
      table.querySelectorAll<HTMLTableRowElement>('tbody tr').forEach(row => {
        Array.from(row.cells).forEach((cell, index) => {
          if (cell.colSpan > 1) cell.removeAttribute('data-label')
          else if (labels[index]) cell.setAttribute('data-label', labels[index])
        })
      })
    })
  }, [activePage, domains, certificates, managedCertificates, agents, agentTasks, deploymentTasks, notificationEvents, approvals, accessTokens, auditLogs, certificateVersions])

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
  const filteredDomains = useMemo(() => domains.filter(item => {
    const groupMatches = selectedDomainGroupFilter === 'all'
      || (selectedDomainGroupFilter === '__ungrouped__' ? !item.groupId : item.groupId === selectedDomainGroupFilter)
    const statusMatches = selectedDomainStatusFilter === 'all' || item.status === selectedDomainStatusFilter
    return groupMatches && statusMatches
  }), [domains, selectedDomainGroupFilter, selectedDomainStatusFilter])
  const domainGroupNames = useMemo(() => new Map(domainGroups.map(group => [group.id, group.name])), [domainGroups])
  useEffect(() => {
    const visibleIDs = new Set(filteredDomains.map(item => item.id))
    setSelectedDomainIds(current => current.filter(id => visibleIDs.has(id)))
  }, [filteredDomains])
  const expiryDates = [...certificates.map(c => c.notAfter), ...managedCertificates.map(c => c.notAfter)]
  const expiring = expiryDates.filter(d => daysLeft(d) <= 30).length
  const expired = expiryDates.filter(d => daysLeft(d) <= 0).length
  const expiryAlerts = managedCertificates
    .map(cert => ({ cert, days: daysLeft(cert.notAfter) }))
    .filter(item => item.days <= 30)
    .sort((a, b) => a.days - b.days)
  const isAdmin = session?.role === 'admin'
  const canOperate = isAdmin || session?.role === 'operator'
  const canManageGroups = canOperate && !session?.scoped
  function approvalNotice(result: { approval?: ApprovalRequest }) {
    if (!result.approval) return false
    setNotice('操作已提交审批（' + result.approval.id + '），等待 Bootstrap Admin 审批。')
    return true
  }
  async function reviewApproval(id: string, decision: 'approve' | 'reject') {
    setApprovalBusyId(id); setError(''); setNotice('')
    try {
      const result = await api<{ approval: ApprovalRequest; execution?: { token?: string; expiresAt?: string } }>(`/api/v1/approvals/${encodeURIComponent(id)}/${decision}`, {
        method: 'POST', body: JSON.stringify(decision === 'reject' ? { comment: 'Rejected by Bootstrap Admin' } : {}),
      })
      if (decision === 'reject') setNotice('审批申请已拒绝。')
      else if (result.approval.status === 'failed') setNotice('审批已处理，但操作执行失败：' + (result.approval.error || '请检查审计记录。'))
      else if (result.execution?.token) setNotice('审批已通过。一次性 Agent 注册令牌（15 分钟有效）：' + result.execution.token)
      else setNotice('审批已通过，操作已执行。')
      await refresh()
    } catch (e) { setError(e instanceof Error ? e.message : '审批处理失败') }
    finally { setApprovalBusyId('') }
  }
  const deploymentSummary = useMemo(() => {
    const latestTargets = new Map<string, DeploymentTask>()
    for (const task of deploymentTasks) {
      const payload = task.payload || { certificateId: 'unknown' }
      const key = [payload.certificateId, task.agentId, task.kind, payload.siteName || '', payload.serverName || '', payload.httpsPort || 443].join('|')
      if (!latestTargets.has(key)) latestTargets.set(key, task)
    }
    const groups = new Map<string, { total: number; queued: number; leased: number; succeeded: number; failed: number }>()
    for (const task of latestTargets.values()) {
      const id = task.payload?.certificateId || 'unknown'
      const item = groups.get(id) || { total: 0, queued: 0, leased: 0, succeeded: 0, failed: 0 }
      item.total++
      if (task.status in item && task.status !== 'total') item[task.status as 'queued' | 'leased' | 'succeeded' | 'failed']++
      groups.set(id, item)
    }
    return [...groups.entries()].map(([certificateId, counts]) => ({ certificateId, ...counts }))
  }, [deploymentTasks])

  async function retryDeploymentTask(taskId: string) {
    setRetryingDeploymentTaskId(taskId); setError(''); setNotice('')
    try {
      const result = await api<{ task?: DeploymentTask; approval?: ApprovalRequest }>('/api/v1/deployments/' + taskId + '/retry', {
        method: 'POST', body: '{}',
      })
      if (approvalNotice(result)) { await refresh(); return }
      if (result.task) setNotice('已创建新的部署任务 ' + result.task.id + '。原失败记录保留，可在部署历史中追踪。')
      await refresh()
    } catch (e) { setError(e instanceof Error ? e.message : '重新部署失败') }
    finally { setRetryingDeploymentTaskId('') }
  }

  async function login() {
    const value = token.trim()
    sessionStorage.setItem('sslguard-token', value)
    try {
      const identity = await api<AccessSession>('/api/v1/session')
      setSession(identity); setAuthenticated(true); setError('')
    } catch (e) {
      sessionStorage.removeItem('sslguard-token')
      setAuthenticated(false)
      setError(e instanceof Error ? e.message : '登录失败')
    }
  }
  function logout() {
    sessionStorage.removeItem('sslguard-token')
    setAuthenticated(false); setSession(null); setAccessTokens([]); setApprovals([]); setAuditLogs([]); setCreatedAccessToken('')
    setDomains([]); setCertificates([]); setManagedCertificates([]); setAgents([]); setAgentTasks([]); setNotificationSettings(null)
    setUpgradeAgentId(''); setUpgradeVersion(''); setUpgradeSHA256(''); setUpgradeSubmitting(false)
  }
  function selectACMEProvider(value: string) {
    setAcmeCA(value)
    const custom = customProviders.find(provider => value === 'custom:' + provider.id)
    if (custom) {
      setAcmeDirectoryURL(custom.directoryUrl)
    } else {
      setAcmeDirectoryURL('')
    }
  }

  function certificateCALabel(value: string) {
    if (value.startsWith('custom:')) {
      const directoryURL = value.slice('custom:'.length)
      return customProviders.find(provider => provider.directoryUrl === directoryURL)?.name || '自定义 CA'
    }
    return acmeProviders.find(provider => provider.code === value)?.name || value
  }

  async function testCustomProvider() {
    setError(''); setNotice(''); setProviderTestResult(null); setProviderTestedURL('')
    setProviderTesting(true)
    try {
      const result = await api<ACMECheckResult>('/api/v1/acme/providers/test', {
        method: 'POST', body: JSON.stringify({ directoryUrl: providerDirectoryURL.trim() }),
      })
      setProviderTestResult(result)
      setProviderTestedURL(providerDirectoryURL.trim())
      setNotice(result.externalAccountRequired ? '连接成功：该 ACME 服务商要求 EAB，签发时需要提供 KID 和 HMAC Key。' : '连接成功：已读取有效 ACME Directory，未声明必须使用 EAB。')
    } catch (e) { setError(e instanceof Error ? e.message : 'ACME Directory 连接测试失败') }
    finally { setProviderTesting(false) }
  }

  async function saveCustomProvider(e: FormEvent) {
    e.preventDefault(); setError(''); setNotice('')
    if (providerTestedURL !== providerDirectoryURL.trim()) {
      setError('请先对当前 Directory URL 执行连接测试。')
      return
    }
    setProviderSaving(true)
    try {
      const path = editingProviderId ? '/api/v1/acme/providers/' + encodeURIComponent(editingProviderId) : '/api/v1/acme/providers'
      const saved = await api<CustomACMEProvider>(path, {
        method: editingProviderId ? 'PUT' : 'POST',
        body: JSON.stringify({ name: providerName.trim(), directoryUrl: providerDirectoryURL.trim() }),
      })
      if (acmeCA === 'custom:' + saved.id) setAcmeDirectoryURL(saved.directoryUrl)
      setNotice('自定义服务商“' + saved.name + '”已保存。')
      setProviderName(''); setProviderDirectoryURL(''); setEditingProviderId(''); setProviderTestResult(null); setProviderTestedURL('')
      await refresh()
    } catch (e) { setError(e instanceof Error ? e.message : '保存自定义服务商失败') }
    finally { setProviderSaving(false) }
  }

  function editCustomProvider(provider: CustomACMEProvider) {
    setEditingProviderId(provider.id); setProviderName(provider.name); setProviderDirectoryURL(provider.directoryUrl)
    setProviderTestResult(null); setProviderTestedURL(''); setError(''); setNotice('')
  }

  async function deleteCustomProvider(provider: CustomACMEProvider) {
    if (!window.confirm('确定删除自定义服务商“' + provider.name + '”吗？已签发证书不受影响，续期仍使用已保存的 Directory URL。')) return
    setError(''); setNotice('')
    try {
      await api<{ status: string }>('/api/v1/acme/providers/' + encodeURIComponent(provider.id), { method: 'DELETE' })
      if (acmeCA === 'custom:' + provider.id) { setAcmeCA('letsencrypt'); setAcmeDirectoryURL('') }
      if (editingProviderId === provider.id) {
        setEditingProviderId(''); setProviderName(''); setProviderDirectoryURL(''); setProviderTestResult(null); setProviderTestedURL('')
      }
      setNotice('自定义服务商已删除。')
      await refresh()
    } catch (e) { setError(e instanceof Error ? e.message : '删除自定义服务商失败') }
  }

  async function addDomain(e: FormEvent) {
    e.preventDefault(); setLoading(true); setError(''); setNotice('')
    const editing = Boolean(editingDomainId)
    try {
      const path = editing ? '/api/v1/domains/' + encodeURIComponent(editingDomainId) : '/api/v1/domains'
      const result = await api<{ jobId: string }>(path, {
        method: editing ? 'PUT' : 'POST',
        body: JSON.stringify({ hostname: hostname.trim(), port: Number(port), sni: domainSNI.trim(), groupId: domainGroupID }),
      })
      setHostname(''); setPort('443'); setDomainSNI(''); setDomainGroupID(''); setEditingDomainId('')
      setNotice(editing ? '域名配置已更新，巡检任务 ' + result.jobId + ' 已创建。' : '域名已添加，巡检任务 ' + result.jobId + ' 已创建。')
      await refresh()
    } catch (e) { setError(e instanceof Error ? e.message : editing ? '更新域名失败' : '添加失败') }
    finally { setLoading(false) }
  }

  function editDomain(item: Domain) {
    setEditingDomainId(item.id)
    setHostname(item.hostname)
    setPort(String(item.port))
    setDomainSNI(item.sni === item.hostname ? '' : item.sni)
    setDomainGroupID(item.groupId || '')
    setError(''); setNotice('')
  }

  function cancelDomainEdit() {
    setEditingDomainId(''); setHostname(''); setPort('443'); setDomainSNI(''); setDomainGroupID('')
  }

  async function deleteDomain(item: Domain) {
    const message = '确定删除监控域名“' + item.hostname + ':' + item.port + '”吗？\n\n该操作会同时删除此域名的巡检证书快照和巡检任务，且无法恢复。为防止权限意外扩大，访问令牌中的原域名授权会保留为无效范围。独立托管的 ACME / 商业证书不会被删除。'
    if (!window.confirm(message)) return
    setDeletingDomainId(item.id); setError(''); setNotice('')
    try {
      await api<{ status: string }>('/api/v1/domains/' + encodeURIComponent(item.id), { method: 'DELETE' })
      if (editingDomainId === item.id) cancelDomainEdit()
      setNotice('监控域名及其巡检记录已删除；独立托管证书不受影响。')
      await refresh()
    } catch (e) { setError(e instanceof Error ? e.message : '删除域名失败') }
    finally { setDeletingDomainId('') }
  }

  function editDomainGroup(group: DomainGroup) {
    setEditingDomainGroupId(group.id)
    setDomainGroupName(group.name)
    setDomainGroupDescription(group.description)
    setError(''); setNotice('')
  }

  function cancelDomainGroupEdit() {
    setEditingDomainGroupId(''); setDomainGroupName(''); setDomainGroupDescription('')
  }

  async function saveDomainGroup(e: FormEvent) {
    e.preventDefault()
    setDomainGroupSaving(true); setError(''); setNotice('')
    const editing = Boolean(editingDomainGroupId)
    try {
      await api<{ group: DomainGroup }>(
        editing ? '/api/v1/domain-groups/' + encodeURIComponent(editingDomainGroupId) : '/api/v1/domain-groups',
        { method: editing ? 'PUT' : 'POST', body: JSON.stringify({ name: domainGroupName.trim(), description: domainGroupDescription.trim() }) },
      )
      setNotice(editing ? '域名分组已更新。' : '域名分组已创建。')
      cancelDomainGroupEdit()
      await refresh()
    } catch (e) { setError(e instanceof Error ? e.message : '保存域名分组失败') }
    finally { setDomainGroupSaving(false) }
  }

  async function deleteDomainGroup(group: DomainGroup) {
    const message = '确定删除分组“' + group.name + '”吗？\n\n该操作只会删除分组，并将其中 ' + group.domainCount + ' 个域名移至“未分组”；域名、证书快照和巡检任务都会保留。'
    if (!window.confirm(message)) return
    setDomainGroupBusyId(group.id); setError(''); setNotice('')
    try {
      await api<{ status: string }>('/api/v1/domain-groups/' + encodeURIComponent(group.id), { method: 'DELETE' })
      if (selectedDomainGroupFilter === group.id) setSelectedDomainGroupFilter('__ungrouped__')
      if (editingDomainGroupId === group.id) cancelDomainGroupEdit()
      setNotice('分组已删除，原域名已移至未分组。')
      await refresh()
    } catch (e) { setError(e instanceof Error ? e.message : '删除域名分组失败') }
    finally { setDomainGroupBusyId('') }
  }

  function exportDomainReport() {
    if (filteredDomains.length === 0) {
      setError('当前筛选没有可导出的域名。')
      return
    }
    const headers = ['域名', '端口', 'TLS SNI', '分组', '巡检状态', '证书颁发者', '证书主题', '证书到期时间', '剩余天数', '证书链验证', '最后检测时间', '错误信息']
    const rows = filteredDomains.map(item => {
      const certificate = latestByDomain.get(item.id)
      return [
        item.hostname, item.port, item.sni, domainGroupNames.get(item.groupId) || '未分组',
        item.status, certificate?.issuer || '', certificate?.subject || '', certificate?.notAfter || '',
        certificate ? daysLeft(certificate.notAfter) : '', certificate ? (certificate.chainValid ? '有效' : '无效') : '',
        item.lastProbeAt || '', item.lastError || '',
      ]
    })
    const csvCell = (value: unknown) => {
      let text = value === null || value === undefined ? '' : String(value)
      if (/^[=+@-]/.test(text)) text = "'" + text
      return '"' + text.replace(/"/g, '""') + '"'
    }
    const csv = '\ufeff' + [headers, ...rows].map(row => row.map(csvCell).join(',')).join('\r\n')
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' })
    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')
    const groupLabel = selectedDomainGroupFilter === 'all' ? 'all' : selectedDomainGroupFilter === '__ungrouped__' ? 'ungrouped' : (domainGroupNames.get(selectedDomainGroupFilter) || 'group').replace(/[^a-zA-Z0-9_-]+/g, '-')
    link.href = url
    link.download = 'sslguard-domain-report-' + groupLabel + '-' + new Date().toISOString().slice(0, 10) + '.csv'
    document.body.appendChild(link); link.click(); link.remove(); URL.revokeObjectURL(url)
  }

  async function probeFilteredDomains() {
    if (filteredDomains.length === 0) return
    if (filteredDomains.length > 100) {
      setError('当前筛选包含 ' + filteredDomains.length + ' 个域名，单次最多巡检 100 个。请进一步筛选或手动选择。')
      return
    }
    setDomainBatchBusy(true); setError(''); setNotice('')
    try {
      const result = await api<{ count: number; jobIds: string[] }>('/api/v1/domains/batch-probe', {
        method: 'POST', body: JSON.stringify({ ids: filteredDomains.map(item => item.id) }),
      })
      setSelectedDomainIds([])
      setNotice('已为当前筛选的 ' + result.count + ' 个域名创建巡检任务。')
      await refresh()
    } catch (e) { setError(e instanceof Error ? e.message : '分组巡检失败') }
    finally { setDomainBatchBusy(false) }
  }

  function toggleDomainSelection(id: string, checked: boolean) {
    if (checked && !selectedDomainIds.includes(id) && selectedDomainIds.length >= 100) {
      setError('每次批量操作最多选择 100 个域名。')
      return
    }
    setSelectedDomainIds(current => checked
      ? (current.includes(id) ? current : [...current, id])
      : current.filter(value => value !== id))
  }

  function toggleAllDomainSelection(checked: boolean) {
    const ids = checked ? filteredDomains.slice(0, 100).map(item => item.id) : []
    setSelectedDomainIds(ids)
    if (checked && filteredDomains.length > 100) setNotice('每次最多处理 100 个域名，已选择当前筛选中的前 100 个。')
  }

  function startBatchDomainEdit() {
    const selected = domains.filter(item => selectedDomainIds.includes(item.id))
    setBatchEditDomains(selected.map(item => ({
      id: item.id,
      hostname: item.hostname,
      port: String(item.port),
      sni: item.sni === item.hostname ? '' : item.sni,
      groupId: item.groupId || '',
    })))
    setError(''); setNotice('')
  }

  function updateBatchDomainDraft(id: string, patch: Partial<DomainBatchEditDraft>) {
    setBatchEditDomains(items => items.map(item => item.id === id ? { ...item, ...patch } : item))
  }

  function cancelBatchDomainEdit() {
    setBatchEditDomains([])
  }

  async function saveBatchDomainEdits(e: FormEvent) {
    e.preventDefault()
    setDomainBatchBusy(true); setError(''); setNotice('')
    try {
      const result = await api<{ count: number; jobIds: string[] }>('/api/v1/domains/batch', {
        method: 'PUT',
        body: JSON.stringify({
          domains: batchEditDomains.map(item => ({
            id: item.id,
            hostname: item.hostname.trim(),
            port: Number(item.port),
            sni: item.sni.trim(),
            groupId: item.groupId,
          })),
        }),
      })
      setNotice('已批量更新 ' + result.count + ' 个域名，并创建对应的重新巡检任务。')
      setSelectedDomainIds([]); setBatchEditDomains([])
      await refresh()
    } catch (e) { setError(e instanceof Error ? e.message : '批量编辑域名失败') }
    finally { setDomainBatchBusy(false) }
  }

  async function batchProbeDomains() {
    if (selectedDomainIds.length === 0) return
    setDomainBatchBusy(true); setError(''); setNotice('')
    try {
      const result = await api<{ count: number; jobIds: string[] }>('/api/v1/domains/batch-probe', {
        method: 'POST',
        body: JSON.stringify({ ids: selectedDomainIds }),
      })
      setNotice('已为 ' + result.count + ' 个域名创建重新巡检任务。')
      setSelectedDomainIds([])
      await refresh()
    } catch (e) { setError(e instanceof Error ? e.message : '批量重新检测失败') }
    finally { setDomainBatchBusy(false) }
  }

  async function batchDeleteDomains() {
    if (selectedDomainIds.length === 0) return
    const names = domains.filter(item => selectedDomainIds.includes(item.id)).map(item => item.hostname)
    const message = '确定批量删除选中的 ' + selectedDomainIds.length + ' 个监控域名吗？\n\n' +
      names.join('\n') +
      '\n\n此操作会删除所选域名的巡检证书快照和巡检任务，且无法恢复；独立托管的 ACME / 商业证书不会删除。访问令牌中的原域名范围会保留为无效范围，以防止权限意外扩大。'
    if (!window.confirm(message)) return
    setDomainBatchBusy(true); setError(''); setNotice('')
    try {
      const result = await api<{ count: number }>('/api/v1/domains/batch', {
        method: 'DELETE',
        body: JSON.stringify({ ids: selectedDomainIds }),
      })
      if (batchEditDomains.some(item => selectedDomainIds.includes(item.id))) cancelBatchDomainEdit()
      if (selectedDomainIds.includes(editingDomainId)) cancelDomainEdit()
      setNotice('已删除 ' + result.count + ' 个监控域名及其巡检记录。')
      setSelectedDomainIds([])
      await refresh()
    } catch (e) { setError(e instanceof Error ? e.message : '批量删除域名失败') }
    finally { setDomainBatchBusy(false) }
  }


  async function previewDomainImport() {
    if (!domainImportFile) return
    setDomainImportBusy(true); setError(''); setNotice('')
    try {
      const form = new FormData()
      form.append('file', domainImportFile)
      if (domainImportGroupID) form.append('groupId', domainImportGroupID)
      const result = await api<DomainImportPreview>('/api/v1/domains/import/preview', { method: 'POST', body: form })
      setDomainImportPreview(result)
      setNotice('导入预览完成：' + result.validCount + ' 个可导入，' + result.errorCount + ' 个需要修正。')
    } catch (e) { setError(e instanceof Error ? e.message : '读取域名导入文件失败'); setDomainImportPreview(null) }
    finally { setDomainImportBusy(false) }
  }

  async function commitDomainImport() {
    if (!domainImportFile || !domainImportPreview || domainImportPreview.validCount === 0 || domainImportPreview.errorCount > 0) return
    if (!window.confirm('确认导入 ' + domainImportPreview.validCount + ' 个域名并立即创建证书巡检任务吗？')) return
    setDomainImportBusy(true); setError(''); setNotice('')
    try {
      const form = new FormData()
      form.append('file', domainImportFile)
      if (domainImportGroupID) form.append('groupId', domainImportGroupID)
      const result = await api<{ count: number; jobIds: string[] }>('/api/v1/domains/import', { method: 'POST', body: form })
      setNotice('成功导入 ' + result.count + ' 个域名，并已创建对应的证书巡检任务。')
      setDomainImportFile(null); setDomainImportPreview(null); setDomainImportGroupID(''); setDomainImportInputKey(value => value + 1)
      await refresh()
    } catch (e) { setError(e instanceof Error ? e.message : '批量导入域名失败') }
    finally { setDomainImportBusy(false) }
  }

  async function testDNSProviderPermissions() {
    setError(''); setNotice(''); setDNSTestResult(null); setDNSTesting(true)
    try {
      const result = await api<DNSPermissionTestResult>('/api/v1/acme/dns-providers/test', {
        method: 'POST',
        body: JSON.stringify({ provider: dnsProvider, domain: dnsTestDomain.trim(), dnsCredentials }),
      })
      setDNSTestResult(result)
      setNotice(`DNS 权限验证成功：${result.domain} 的临时 TXT 记录已创建并清理。`)
    } catch (e) {
      setError(e instanceof Error ? e.message : 'DNS 服务商权限验证失败')
    } finally { setDNSTesting(false) }
  }

  async function issueCertificate(e: FormEvent) {
    e.preventDefault(); setAcmeLoading(true); setError(''); setNotice('')
    const names = acmeDomains.split(/[\s,;]+/).map(v => v.trim()).filter(Boolean)
    try {
      const result = await api<{ jobId?: string; approval?: ApprovalRequest }>('/api/v1/acme/issue', { method: 'POST', body: JSON.stringify({
        domains: names, email: acmeEmail.trim(),
        ca: acmeCA.startsWith('custom:') ? 'custom' : acmeCA,
        ...(acmeCA.startsWith('custom:') ? { directoryUrl: acmeDirectoryURL, caName: customProviders.find(provider => acmeCA === 'custom:' + provider.id)?.name || 'Custom CA' } : {}),
        challenge: acmeChallenge,
        ...(acmeChallenge === 'dns-01' ? { dnsProvider, dnsCredentials } : {}),
        ...(acmeEABKid && acmeEABHMAC ? { eabKid: acmeEABKid, eabHmacKey: acmeEABHMAC } : {}),
      }) })
      setDNSCredentials({}); setAcmeEABKid(''); setAcmeEABHMAC('')
      if (approvalNotice(result)) { await refresh(); return }
      setNotice(`证书申请任务 ${result.jobId} 已创建。可在任务状态中查看结果。`); await refresh()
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
      const result = await api<ManagedCertificate & { approval?: ApprovalRequest }>('/api/v1/managed-certificates/import', {
        method: 'POST',
        body: JSON.stringify({ domains: names, pfxBase64, pfxPassword, replaceId: pfxReplaceId || undefined }),
      })
      if (approvalNotice(result)) { setPfxPassword(''); setPfxFile(null); setPfxInputKey(v => v + 1); await refresh(); return }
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
      const result = await api<ManagedCertificate & { approval?: ApprovalRequest }>('/api/v1/managed-certificates/import', {
        method: 'POST',
        body: JSON.stringify({
          domains: names,
          certificatePem,
          privateKeyPem,
          issuerPem: issuerPem || undefined,
          replaceId: pemReplaceId || undefined,
        }),
      })
      if (approvalNotice(result)) { setPemCertificateFile(null); setPemPrivateKeyFile(null); setPemIssuerFile(null); setPemInputKey(v => v + 1); await refresh(); return }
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
    const legacyTargets: DeploymentTarget[] = policy?.autoDeploy && policy.agentId ? [{
      kind: 'nginx', agentId: policy.agentId, siteName: '', serverName: policy.serverName || '',
      httpsPort: 443, verifyAddress: policy.verifyAddress || '127.0.0.1', verifyPort: policy.verifyPort || 443,
    }] : []
    setPolicyDeploymentTargets((policy?.deploymentTargets?.length ? policy.deploymentTargets : legacyTargets).map(target => ({
      kind: target.kind || 'nginx', agentId: target.agentId || '', siteName: target.siteName || '',
      serverName: target.serverName || cert?.domains.find(name => !name.startsWith('*.')) || '',
      httpsPort: target.httpsPort || 443, verifyAddress: target.verifyAddress || '127.0.0.1',
      verifyPort: target.verifyPort || target.httpsPort || 443,
    })))
  }

  function addPolicyDeploymentTarget(kind: 'nginx' | 'iis') {
    const cert = managedCertificates.find(item => item.id === policyCertificateId)
    setPolicyDeploymentTargets(items => [...items, {
      kind, agentId: '', siteName: kind === 'iis' ? 'Default Web Site' : '',
      serverName: cert?.domains.find(name => !name.startsWith('*.')) || '',
      httpsPort: 443, verifyAddress: '127.0.0.1', verifyPort: 443,
    }])
  }

  function updatePolicyDeploymentTarget(index: number, patch: Partial<DeploymentTarget>) {
    setPolicyDeploymentTargets(items => items.map((item, i) => i === index ? { ...item, ...patch } : item))
  }

  async function saveRenewalPolicy(e: FormEvent) {
    e.preventDefault(); setPolicySaving(true); setError(''); setNotice('')
    try {
      const result = await api<RenewalPolicy & { approval?: ApprovalRequest }>('/api/v1/managed-certificates/' + policyCertificateId + '/renewal-policy', {
        method: 'PUT',
        body: JSON.stringify({
          enabled: policyEnabled,
          renewBeforeDays: Number(policyRenewBeforeDays),
          autoDeploy: policyDeploymentTargets.length > 0,
          deploymentTargets: policyDeploymentTargets,
        }),
      })
      if (approvalNotice(result)) { await refresh(); return }
      setRenewalPolicies(items => [...items.filter(item => item.certificateId !== result.certificateId), result])
      setPolicyDeploymentTargets(result.deploymentTargets || [])
      setNotice(policyEnabled ? (policyDeploymentTargets.length > 0 ? '自动续期和多目标自动部署策略已保存。' : '自动续期策略已启用。') : '自动续期策略已关闭。')
    } catch (e) { setError(e instanceof Error ? e.message : '保存续期策略失败') }
    finally { setPolicySaving(false) }
  }

  async function saveNotificationSettings(e: FormEvent) {
    e.preventDefault(); setNotificationSaving(true); setError(''); setNotice('')
    try {
      const result = await api<NotificationSettings & { approval?: ApprovalRequest }>('/api/v1/notifications/settings', {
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
      if (approvalNotice(result)) { setSmtpPassword(''); setWebhookToken(''); await refresh(); return }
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
      const result = await api<{ token?: string; expiresAt?: string; approval?: ApprovalRequest }>('/api/v1/agent/enrollment-tokens', { method: 'POST', body: '{}' })
      if (approvalNotice(result)) { await refresh(); return }
      if (!result.token || !result.expiresAt) throw new Error('服务器未返回有效的注册令牌')
      setEnrollmentToken({ token: result.token, expiresAt: result.expiresAt })
      setError('')
      setNotice('Agent 一次性注册令牌已生成，请复制后在 15 分钟内完成注册。')
    } catch (e) { setError(e instanceof Error ? e.message : '创建令牌失败') }
  }

  async function copyEnrollmentToken() {
    if (!enrollmentToken?.token) return
    try {
      let copied = false
      if (navigator.clipboard?.writeText) {
        try {
          await navigator.clipboard.writeText(enrollmentToken.token)
          copied = true
        } catch { /* Fall back to the selection-based copy for restricted browser permissions. */ }
      }
      if (!copied) {
        const field = document.createElement('textarea')
        field.value = enrollmentToken.token
        field.setAttribute('readonly', '')
        field.style.position = 'fixed'
        field.style.opacity = '0'
        document.body.appendChild(field)
        field.select()
        copied = document.execCommand('copy')
        field.remove()
        if (!copied) throw new Error('浏览器未允许访问剪贴板')
      }
      setError('')
      setNotice('注册令牌已复制到剪贴板。')
    } catch (e) {
      setError(e instanceof Error ? `复制失败，请手动选择令牌复制：${e.message}` : '复制失败，请手动选择令牌复制')
    }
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

  async function queueAgentUpgrade(e: FormEvent, id: string) {
    e.preventDefault()
    if (!isAdmin) return
    setUpgradeSubmitting(true); setError(''); setNotice('')
    try {
      const result = await api<{ task: AgentTask }>('/api/v1/agents/' + id + '/upgrade', {
        method: 'POST',
        body: JSON.stringify({ version: upgradeVersion.trim(), sha256: upgradeSHA256.trim() }),
      })
      setNotice('Agent 升级任务已创建：' + result.task.id + '。新版本完成首次 mTLS 心跳和任务轮询后才会确认升级成功。')
      setUpgradeAgentId(''); setUpgradeVersion(''); setUpgradeSHA256('')
      await refresh()
    } catch (e) { setError(e instanceof Error ? e.message : '创建 Agent 升级任务失败') }
    finally { setUpgradeSubmitting(false) }
  }

  async function deployNginxToAgent(e: FormEvent) {
    e.preventDefault()
    setNginxLoading(true); setError(''); setNotice('')
    try {
      const result = await api<{ task?: AgentTask; approval?: ApprovalRequest }>('/api/v1/agents/' + nginxAgentId + '/deployments/nginx', {
        method: 'POST',
        body: JSON.stringify({
          certificateId: nginxCertificateId,
          serverName: nginxServerName.trim(),
          verifyAddress: nginxVerifyAddress.trim(),
          verifyPort: Number(nginxVerifyPort),
        }),
      })
      if (approvalNotice(result)) { await refresh(); return }
      if (result.task) setNotice('Nginx 部署任务已创建：' + result.task.id + '。Agent 将先备份证书，再执行配置检查、Reload 和 TLS 指纹核验。')
      await refresh()
    } catch (e) { setError(e instanceof Error ? e.message : '创建 Nginx 部署任务失败') }
    finally { setNginxLoading(false) }
  }

  async function deployIISToAgent(e: FormEvent) {
    e.preventDefault()
    setIisLoading(true); setError(''); setNotice('')
    try {
      const result = await api<{ task?: AgentTask; approval?: ApprovalRequest }>('/api/v1/agents/' + iisAgentId + '/deployments/iis', {
        method: 'POST',
        body: JSON.stringify({
          certificateId: iisCertificateId,
          siteName: iisSiteName.trim(),
          serverName: iisServerName.trim(),
          httpsPort: Number(iisHttpsPort),
          verifyAddress: iisVerifyAddress.trim(),
          verifyPort: Number(iisVerifyPort),
        }),
      })
      if (approvalNotice(result)) { await refresh(); return }
      if (result.task) setNotice('IIS 部署任务已创建：' + result.task.id + '。Windows Agent 将导入证书、更新指定站点绑定并执行 TLS 指纹验证；失败时恢复原绑定。')
      await refresh()
    } catch (e) { setError(e instanceof Error ? e.message : '创建 IIS 部署任务失败') }
    finally { setIisLoading(false) }
  }

  async function renewManaged(id: string) {
    try { const result = await api<{ jobId?: string; approval?: ApprovalRequest }>(`/api/v1/managed-certificates/${id}/renew`, { method: 'POST', body: '{}' }); if (approvalNotice(result)) { await refresh(); return }; setNotice(`续期任务 ${result.jobId} 已创建。`); await refresh() }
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

  async function createAccessToken(e: FormEvent) {
    e.preventDefault(); setAccessTokenSaving(true); setError(''); setNotice(''); setCreatedAccessToken('')
    try {
      const result = await api<{ item: AccessToken; token: string }>('/api/v1/access-tokens', {
        method: 'POST',
        body: JSON.stringify({
          name: accessTokenName.trim(),
          role: accessTokenRole,
          expiresInDays: Number(accessTokenExpiresInDays),
          agentIds: accessTokenAgentIds,
          certificateIds: accessTokenCertificateIds,
          domainIds: accessTokenDomainIds,
        }),
      })
      setCreatedAccessToken(result.token)
      setAccessTokenName('')
      setAccessTokenAgentIds([])
      setAccessTokenCertificateIds([])
      setAccessTokenDomainIds([])
      setNotice('访问令牌已创建。请立即复制并安全保存；之后不会再次显示。')
      await refresh()
    } catch (e) { setError(e instanceof Error ? e.message : '创建访问令牌失败') }
    finally { setAccessTokenSaving(false) }
  }

  async function revokeAccessToken(id: string) {
    setError(''); setNotice('')
    try {
      await api<{ status: string }>('/api/v1/access-tokens/' + encodeURIComponent(id), { method: 'DELETE' })
      setNotice('访问令牌已撤销。')
      await refresh()
    } catch (e) { setError(e instanceof Error ? e.message : '撤销访问令牌失败') }
  }

  const currentPage = pageMeta[activePage]
  const navigationGroups: NavigationGroup[] = [
    { label: '工作台', items: [{ page: 'overview', label: '运营总览', icon: 'dashboard' }] },
    { label: '证书中心', items: [
      { page: 'certificates', label: '证书资产', icon: 'certificate' },
      ...(canOperate ? [{ page: 'providers', label: 'CA / DNS 服务商', icon: 'providers' } as NavigationItem] : []),
    ] },
    { label: '资源管理', items: [
      { page: 'servers', label: '域名与站点', icon: 'domains' },
      { page: 'agents', label: '服务器节点', icon: 'server' },
    ] },
    { label: '自动化运维', items: [
      ...(canOperate ? [{ page: 'renewal', label: '自动续期', icon: 'automation' } as NavigationItem] : []),
      { page: 'deployments', label: '部署任务', icon: 'deployments' },
    ] },
    { label: '告警中心', items: canOperate ? [
      { page: 'notifications', label: '告警设置', icon: 'alerts' },
      { page: 'notification-events', label: '通知记录', icon: 'history' },
    ] : [] },
    { label: '安全管理', items: [
      ...(session?.role !== 'viewer' ? [{ page: 'approvals', label: '操作审批', icon: 'approval' } as NavigationItem] : []),
      ...(isAdmin ? [
        { page: 'access', label: '用户与权限', icon: 'users' } as NavigationItem,
        { page: 'audit', label: '审计日志', icon: 'audit' } as NavigationItem,
      ] : []),
    ] },
  ]
  const visibleNavigationGroups = navigationGroups.filter(group => group.items.length > 0)
  const mobilePrimaryItems: NavigationItem[] = [
    { page: 'overview', label: '工作台', icon: 'dashboard' },
    { page: 'certificates', label: '证书', icon: 'certificate' },
    { page: 'servers', label: '域名', icon: 'domains' },
    { page: 'agents', label: '节点', icon: 'server' },
  ]
  const mobilePrimaryPages = mobilePrimaryItems.map(item => item.page)
  const mobileMoreGroups = visibleNavigationGroups
    .map(group => ({ ...group, items: group.items.filter(item => !mobilePrimaryPages.includes(item.page)) }))
    .filter(group => group.items.length > 0)
  const mobileMoreIsActive = !mobilePrimaryPages.includes(activePage)
  const renderNavItem = (item: NavigationItem, className = 'nav-link') => (
    <button key={item.page} type="button" className={`${className}${activePage === item.page ? ' active' : ''}`} aria-current={activePage === item.page ? 'page' : undefined} onClick={() => { setActivePage(item.page); setMobileMoreOpen(false) }} title={item.label}>
      <span className="nav-icon"><NavIcon name={item.icon}/></span><span className="nav-text">{item.label}</span>
    </button>
  )


  if (!authenticated) return <main className="login-shell"><section className="login-card"><div className="brand-mark">SG</div><p className="eyebrow">CERTIFICATE OPERATIONS</p><h1>SSLGuard</h1><p className="muted">SSL/TLS 证书集中监控与自动化管理</p><label>访问令牌</label><input type="password" value={token} onChange={e => setToken(e.target.value)} placeholder="输入 Bootstrap Admin / Operator / Viewer 令牌" onKeyDown={e => e.key === 'Enter' && void login()} /><button className="primary full" onClick={() => void login()} disabled={!token.trim()}>进入控制台</button>{error && <div className="alert error">{error}</div>}<p className="hint">令牌仅保存在当前浏览器会话中。请勿将令牌分享给他人。</p></section></main>

  return <div className={sidebarCollapsed ? "app-shell sidebar-collapsed" : "app-shell"}>
    <aside className="sidebar">
      <div className="brand"><div className="brand-mark">SG</div><div className="brand-copy"><strong>SSLGuard</strong><small>Certificate Manager</small></div></div>
      <button type="button" className="sidebar-collapse" aria-label={sidebarCollapsed ? "展开侧边栏" : "收起侧边栏"} title={sidebarCollapsed ? "展开侧边栏" : "收起侧边栏"} onClick={() => setSidebarCollapsed(value => !value)}><span aria-hidden="true">{sidebarCollapsed ? "»" : "«"}</span></button>
      <nav className="sidebar-navigation" aria-label="主导航">
        {visibleNavigationGroups.map(group => <div className="nav-group" key={group.label}>
          <span className="nav-label">{group.label}</span>
          {group.items.map(item => renderNavItem(item))}
        </div>)}
      </nav>
      <div className="sidebar-bottom"><span className="online-dot"/> 控制中心已连接</div>
    </aside>
    <main className="main-content" data-active-page={activePage}><header className="topbar"><div><p className="eyebrow">{currentPage.eyebrow}</p><h1>{currentPage.title}</h1></div><div className="top-actions"><span className="role-pill">{session ? roleLabel(session.role) : "身份验证中"}</span><span className="server-state"><i/>系统运行中</span><button className="ghost" onClick={logout}>退出</button></div></header>
      {error && <div className="alert error">{error}</div>}{notice && <div className="alert success">{notice}</div>}
      <section id="managed-certificates" data-page="certificates" className="panel cert-panel"><div className="panel-head certificate-list-head"><div><p className="eyebrow">MANAGED CERTIFICATES</p><h2>托管证书</h2><p className="muted">统一查看 ACME 与手动导入的证书、到期时间和续期状态。</p></div><div className="certificate-list-actions"><span className="muted">共 {managedCertificates.length} 张</span>{canOperate && <><button type="button" className="primary" onClick={() => setCertificateAction('issue')}>申请证书</button><button type="button" className="ghost" onClick={() => setCertificateAction('pfx')}>导入 PFX</button><button type="button" className="ghost" onClick={() => setCertificateAction('pem')}>导入 PEM</button></>}</div></div><div className="table-wrap"><table><thead><tr><th>域名</th><th>CA / 验证</th><th>到期时间</th><th>状态</th><th>操作</th></tr></thead><tbody>{managedCertificates.map(c=>{const days=daysLeft(c.notAfter);return <tr key={c.id}><td><strong>{c.domains.join(', ')}</strong><small>{c.fingerprintSha256.slice(0,24)}…</small><small>{renewalPolicies.find(p => p.certificateId === c.id)?.enabled ? '自动续期已启用' : (c.ca === 'manual' ? '手动商业证书' : '自动续期未启用')}</small></td><td>{c.ca==='manual'?'手动导入':certificateCALabel(c.ca)}<small>{c.issuer}{c.challenge?` · ${c.challenge}`:''}{c.dnsProvider?` · ${c.dnsProvider}`:''}</small></td><td><span className={days<=30?'warning-text':''}>{date(c.notAfter)}（{days<=0?'已过期':`剩余 ${days} 天`}）</span></td><td><Status value={c.status}/></td><td><button className="link-button" onClick={()=>void openCertificateHistory(c.id)}>历史</button>{canOperate && <button className="link-button" onClick={()=>void renewManaged(c.id)}>续期</button>}{isAdmin && <button className="link-button" onClick={()=>void downloadManaged(c.id)}>下载</button>}</td></tr>})}{managedCertificates.length===0&&<tr><td colSpan={5} className="empty">尚无托管证书。可使用右上角的申请或导入入口添加第一张证书。</td></tr>}</tbody></table></div></section>
      {historyCertificateId && <section data-page="certificates" className="panel cert-panel"><div className="panel-head"><div><p className="eyebrow">CERTIFICATE VERSION HISTORY</p><h2>证书历史版本</h2></div><button className="ghost" onClick={() => { setHistoryCertificateId(''); setCertificateVersions([]) }}>关闭</button></div>{historyLoading ? <div className="empty">正在读取历史版本…</div> : <div className="table-wrap"><table><thead><tr><th>版本</th><th>颁发者</th><th>SHA-256 指纹</th><th>原证书到期时间</th><th>归档时间</th></tr></thead><tbody>{certificateVersions.map(v => <tr key={v.id}><td><strong>V{v.version}</strong></td><td>{v.issuer}</td><td><code>{v.fingerprintSha256.slice(0,24)}…</code></td><td>{date(v.notAfter)}</td><td>{date(v.replacedAt)}</td></tr>)}{certificateVersions.length===0&&<tr><td colSpan={5} className="empty">该证书尚无历史版本；首次更新或 ACME 续期后会自动归档旧版本。</td></tr>}</tbody></table></div>}</section>}
      <section data-page="certificates" className="panel cert-panel"><div className="panel-head"><div><p className="eyebrow">DISCOVERED CERTIFICATES</p><h2>最近发现的公开证书</h2></div><span className="muted">共 {certificates.length} 条记录</span></div><div className="table-wrap"><table><thead><tr><th>域名</th><th>颁发者</th><th>到期时间</th><th>证书链</th><th>SHA-256 指纹</th></tr></thead><tbody>{certificates.slice(0,12).map(c=><tr key={c.id}><td><strong>{c.hostname}</strong><small>{c.subject}</small></td><td>{c.issuer}</td><td>{date(c.notAfter)}</td><td><Status value={c.chainValid?'valid':'invalid'}/></td><td><code>{c.fingerprintSha256.slice(0,20)}…</code></td></tr>)}{certificates.length===0&&<tr><td colSpan={5} className="empty">暂无证书数据。添加域名后自动开始探测。</td></tr>}</tbody></table></div></section>
      <section data-page="overview" className="stats-grid"><Stat label="管理域名" value={domains.length} hint="已登记的监控目标"/><Stat label="已发现证书" value={certificates.length + managedCertificates.length} hint="公开探测 + 托管证书"/><Stat label="30 天内到期" value={expiring} hint="需要关注" tone="warning"/><Stat label="已过期" value={expired} hint="需要紧急处理" tone="danger"/></section>
      <section data-page="overview" className="panel cert-panel"><div className="panel-head"><div><p className="eyebrow">CERTIFICATE EXPIRY ALERTS</p><h2>托管证书到期预警</h2></div><span className="muted">提前 30 / 15 / 7 / 3 / 1 天关注</span></div><div className="table-wrap"><table><thead><tr><th>域名</th><th>剩余时间</th><th>到期时间</th><th>处理建议</th></tr></thead><tbody>{expiryAlerts.map(({cert,days}) => <tr key={cert.id}><td><strong>{cert.domains.join(', ')}</strong></td><td><Status value={days<=0?'expired':'pending'}/><span className={days<=7?'warning-text':''}>{days<=0?'已过期':days+' 天'}</span></td><td>{date(cert.notAfter)}</td><td>{cert.ca==='manual'?'请向商业 CA 续购 / 重新签发后导入更新':'检查 ACME 续期状态'}</td></tr>)}{expiryAlerts.length===0&&<tr><td colSpan={4} className="empty">目前没有 30 天内到期的托管证书。</td></tr>}</tbody></table></div></section>
      {canOperate && (
<section id="renewal-settings" data-page="renewal" className="panel acme-panel"><div className="panel-head"><div><p className="eyebrow">AUTOMATED RENEWAL · PHASE 5</p><h2>自动续期策略</h2></div><span className="muted">仅对 ACME 托管证书开放</span></div><form onSubmit={saveRenewalPolicy} className="acme-form">
        <label>选择证书<select value={policyCertificateId} onChange={e => selectRenewalCertificate(e.target.value)} required><option value="">选择需要设置的 ACME 证书</option>{managedCertificates.filter(cert => cert.ca !== 'manual' && cert.status === 'active').map(cert => <option key={cert.id} value={cert.id}>{cert.domains.join(', ')} · {certificateCALabel(cert.ca)}</option>)}</select></label>
        <label>续期提前天数<input type="number" min="1" max="90" value={policyRenewBeforeDays} onChange={e => setPolicyRenewBeforeDays(e.target.value)} required/><small>默认提前 30 天触发；失败后按 1 小时、6 小时、12 小时、24 小时退避重试。</small></label>
        <label className="wide-field"><span><input type="checkbox" checked={policyEnabled} onChange={e => { setPolicyEnabled(e.target.checked); if (!e.target.checked) setPolicyDeploymentTargets([]) }}/> 启用自动续期</span><small>默认关闭，必须由管理员明确启用。手动导入的商业证书不会自动续期。</small></label>
        <label className="wide-field"><span><input type="checkbox" checked={policyDeploymentTargets.length > 0} onChange={e => { if (!e.target.checked) setPolicyDeploymentTargets([]); else if (policyDeploymentTargets.length === 0) addPolicyDeploymentTarget('nginx') }} disabled={!policyEnabled}/> 续期成功后自动部署到多个目标</span><small>支持 Nginx 和 IIS；每个目标独立排队、执行 TLS 指纹验证和失败告警，不影响其他目标。</small></label>
        {policyDeploymentTargets.map((target, index) => <div className="wide-field renewal-deployment-target" key={index}>
          <div className="target-heading"><strong>部署目标 #{index + 1}</strong><button type="button" className="link-button" onClick={() => setPolicyDeploymentTargets(items => items.filter((_, i) => i !== index))}>移除</button></div>
          <div className="target-fields">
            <label>部署类型<select value={target.kind} onChange={e => { const kind = e.target.value as 'nginx' | 'iis'; updatePolicyDeploymentTarget(index, { kind, agentId: '', siteName: kind === 'iis' ? 'Default Web Site' : '', httpsPort: 443, verifyPort: 443 }) }}><option value="nginx">Linux Nginx</option><option value="iis">Windows IIS</option></select></label>
            <label>{target.kind === 'iis' ? 'Windows Agent' : 'Linux Agent'}<select value={target.agentId} onChange={e => updatePolicyDeploymentTarget(index, { agentId: e.target.value })} required><option value="">选择部署节点</option>{agents.filter(agent => agent.os.toLowerCase() === (target.kind === 'iis' ? 'windows' : 'linux')).map(agent => <option key={agent.id} value={agent.id}>{agent.name} · {agent.status}</option>)}</select></label>
            {target.kind === 'iis' && <label>IIS 站点名称<input value={target.siteName} onChange={e => updatePolicyDeploymentTarget(index, { siteName: e.target.value })} maxLength={128} placeholder="Default Web Site" required/></label>}
            <label>部署域名 / SNI<input value={target.serverName} onChange={e => updatePolicyDeploymentTarget(index, { serverName: e.target.value })} placeholder="www.example.com" required/></label>
            {target.kind === 'iis' && <label>HTTPS 绑定端口<input type="number" min="1" max="65535" value={target.httpsPort} onChange={e => updatePolicyDeploymentTarget(index, { httpsPort: Number(e.target.value) })} required/></label>}
            <label>TLS 验证地址<input value={target.verifyAddress} onChange={e => updatePolicyDeploymentTarget(index, { verifyAddress: e.target.value })} placeholder="127.0.0.1" required/></label>
            <label>TLS 验证端口<input type="number" min="1" max="65535" value={target.verifyPort} onChange={e => updatePolicyDeploymentTarget(index, { verifyPort: Number(e.target.value) })} required/></label>
          </div>
        </div>)}
        <div className="wide-field target-add-actions"><button type="button" className="ghost" disabled={!policyEnabled || policyDeploymentTargets.length >= 10} onClick={() => addPolicyDeploymentTarget('nginx')}>+ 添加 Nginx 目标</button><button type="button" className="ghost" disabled={!policyEnabled || policyDeploymentTargets.length >= 10} onClick={() => addPolicyDeploymentTarget('iis')}>+ 添加 IIS 目标</button></div>
        <div className="acme-actions"><button className="primary" disabled={policySaving || !policyCertificateId}>{policySaving ? '保存中…' : '保存自动续期策略'}</button><span className="hint">{renewalPolicies.find(item => item.certificateId === policyCertificateId)?.lastSuccessAt ? '上次续期成功：' + date(renewalPolicies.find(item => item.certificateId === policyCertificateId)?.lastSuccessAt) : '尚无自动续期成功记录。'}</span></div>
      </form></section>
)}
      {canOperate && activePage === 'providers' && <section data-page="providers" className="provider-center">
        <div className="provider-summary-grid">
          <article className="provider-summary"><span>内置 ACME 目录</span><strong>{acmeProviders.length}</strong><small>由当前锁定的 lego v5.3.1 提供</small></article>
          <article className="provider-summary"><span>自定义 ACME 服务商</span><strong>{customProviders.length}</strong><small>保存在 SSLGuard 数据库，可重复使用</small></article>
          <article className="provider-summary"><span>商业 CA 专有 API</span><strong>未接入</strong><small>购买、订单及厂商专有续期 API 仍需单独开发</small></article>
        </div>
        <section className="panel provider-notice"><strong>接入与安全说明</strong><p>自定义服务商必须提供公开可访问的 HTTPS ACME Directory。SSLGuard 会在保存前读取并验证 Directory 元数据，自动识别是否要求 EAB；为防止 SSRF，当前拒绝 localhost、内网、链路本地和保留 IP 地址。</p><p>内置目录代码不代表已使用每家 CA 的真实生产账户完成签发验收。商业证书也可通过 PEM / CRT / KEY 或 PFX / P12 导入；手动导入不等于厂商 API 接入，也不会自动续期。</p></section>
        {isAdmin && <section className="panel provider-editor">
          <div className="panel-head"><div><p className="eyebrow">CUSTOM ACME DIRECTORY</p><h2>{editingProviderId ? '编辑自定义服务商' : '添加自定义服务商'}</h2></div><span className="muted">支持其他 ACME CA / 企业公网 ACME 服务</span></div>
          <form className="acme-form" onSubmit={saveCustomProvider}>
            <label>服务商名称<input value={providerName} onChange={e => { setProviderName(e.target.value); setProviderTestResult(null); setProviderTestedURL('') }} maxLength={80} placeholder="例如：My Enterprise CA" required/></label>
            <label className="wide-field">ACME Directory URL<input type="url" value={providerDirectoryURL} onChange={e => { setProviderDirectoryURL(e.target.value); setProviderTestResult(null); setProviderTestedURL('') }} placeholder="https://acme.example.com/directory" required/><small>填写 CA 提供的完整 Directory 地址，不是官网首页、购买页面或 API 管理地址。</small></label>
            <div className="wide-field provider-test-row">
              <button type="button" className="ghost" disabled={providerTesting || !providerDirectoryURL.trim()} onClick={() => void testCustomProvider()}>{providerTesting ? '测试连接中…' : '测试 ACME Directory'}</button>
              {providerTestResult && providerTestedURL === providerDirectoryURL.trim() && <span className="provider-test-success">连接成功 · {providerTestResult.externalAccountRequired ? '该 CA 要求 EAB' : 'Directory 未声明必须使用 EAB'}</span>}
            </div>
            <div className="acme-actions"><button className="primary" disabled={providerSaving || providerTesting || !providerName.trim() || providerTestedURL !== providerDirectoryURL.trim()}>{providerSaving ? '保存中…' : editingProviderId ? '保存修改' : '添加服务商'}</button>{editingProviderId && <button type="button" className="ghost" onClick={() => { setEditingProviderId(''); setProviderName(''); setProviderDirectoryURL(''); setProviderTestResult(null); setProviderTestedURL('') }}>取消编辑</button>}<span className="hint">保存前必须测试 Directory；EAB 凭据只在申请证书时输入，不保存在服务商目录中。</span></div>
          </form>
        </section>}
        {customProviders.length > 0 && <>
          <div className="provider-list-head"><div><p className="eyebrow">CUSTOM PROVIDERS</p><h2>已添加的自定义服务商</h2></div><span className="muted">{customProviders.length} 个</span></div>
          <div className="provider-grid">
            {customProviders.map(provider => <article className="provider-card" key={provider.id}>
              <div className="provider-card-top"><span className="provider-monogram">{provider.name.slice(0,2).toUpperCase()}</span><span className="provider-env">已保存</span></div>
              <h3>{provider.name}</h3><p className="provider-product">{provider.eabRequired ? 'ACME · 要求 EAB' : 'ACME · 未声明必须使用 EAB'}</p>
              <p className="provider-directory" title={provider.directoryUrl}>{provider.directoryUrl}</p>
              <div className="provider-card-foot"><button type="button" className="link-button" onClick={() => { selectACMEProvider('custom:' + provider.id); setActivePage('certificates') }}>申请证书</button>{isAdmin && <><button type="button" className="link-button" onClick={() => editCustomProvider(provider)}>编辑</button><button type="button" className="link-button danger-text" onClick={() => void deleteCustomProvider(provider)}>删除</button></>}</div>
            </article>)}
          </div>
        </>}
        <div className="provider-list-head"><div><p className="eyebrow">BUILT-IN ACME CERTIFICATE AUTHORITIES</p><h2>内置发行商目录</h2></div><span className="muted">生产与测试目录分开标识</span></div>
        <div className="provider-grid">
          {acmeProviders.map(provider => <article className="provider-card" key={provider.code}>
            <div className="provider-card-top"><span className="provider-monogram">{provider.name.slice(0, 2).toUpperCase()}</span><span className={provider.environment === 'staging' ? 'provider-env staging' : 'provider-env'}>{provider.environment === 'staging' ? '测试环境' : '生产目录'}</span></div>
            <h3>{provider.name}</h3><p className="provider-product">{provider.product}</p>
            <dl><div><dt>目录代码</dt><dd><code>{provider.code}</code></dd></div><div><dt>EAB</dt><dd>{provider.eab === 'none' ? '不要求' : provider.eab === 'automatic' ? 'SSLGuard 自动获取' : '以 CA 元数据要求为准'}</dd></div></dl>
            <p className="provider-directory" title={provider.directory}>{provider.directory}</p>
            <div className="provider-card-foot"><span className="provider-pending">真实生产账户待验收</span><button type="button" className="link-button" onClick={() => { selectACMEProvider(provider.code); setActivePage('certificates') }}>选择此 CA</button></div>
          </article>)}
        </div>
        <section className="panel provider-manual"><div><p className="eyebrow">COMMERCIAL CERTIFICATE IMPORT</p><h2>商业证书手动导入</h2><p className="muted">支持 PEM / CRT / KEY 与 PFX / P12；导入后统一纳入证书管理、版本历史和部署流程。</p></div><button type="button" className="primary" onClick={() => setActivePage('certificates')}>前往证书导入</button></section>
      </section>}
      {canOperate && (
<>
<section data-page="servers" className="panel add-panel"><div><p className="eyebrow">{editingDomainId ? 'EDIT TARGET' : 'NEW TARGET'}</p><h2>{editingDomainId ? '编辑监控域名' : '添加监控域名'}</h2><p className="muted">{editingDomainId ? '修改域名、端口或 TLS SNI 后会自动重新创建巡检任务。' : '输入域名后，系统将自动探测公开 TLS 证书。'}</p></div><form onSubmit={addDomain} className="add-form"><input value={hostname} onChange={e => setHostname(e.target.value)} placeholder="例如 www.example.com" required/><input className="port-input" type="number" min="1" max="65535" value={port} onChange={e => setPort(e.target.value)} required/>{editingDomainId && <input className="sni-input" value={domainSNI} onChange={e => setDomainSNI(e.target.value)} placeholder="TLS SNI（留空则跟随域名）" aria-label="TLS SNI"/>}<select className="domain-group-select" value={domainGroupID} onChange={e => setDomainGroupID(e.target.value)} disabled={!canManageGroups || loading}><option value="">未分组</option>{domainGroups.map(group => <option key={group.id} value={group.id}>{group.name}</option>)}</select><button className="primary" disabled={loading}>{loading ? '提交中…' : editingDomainId ? '保存修改' : '+ 添加域名'}</button>{editingDomainId && <button type="button" className="ghost" onClick={cancelDomainEdit}>取消编辑</button>}</form><p className="hint wide">公开证书探测不需要私钥；探测私有网络需显式启用 --allow-private-probes。</p></section>
      <section data-page="servers" className="panel domain-groups-panel">
        <div className="panel-head"><div><p className="eyebrow">DOMAIN GROUPS</p><h2>域名分组</h2></div><span className="muted">{domainGroups.length} 个分组</span></div>
        {canManageGroups && <form className="domain-group-form" onSubmit={e => void saveDomainGroup(e)}>
          <input value={domainGroupName} onChange={e => setDomainGroupName(e.target.value)} placeholder="分组名称，例如：生产环境 / 客户 A" maxLength={64} required disabled={domainGroupSaving}/>
          <input value={domainGroupDescription} onChange={e => setDomainGroupDescription(e.target.value)} placeholder="分组说明（可选，最多 256 字）" maxLength={256} disabled={domainGroupSaving}/>
          <button type="submit" className="primary" disabled={domainGroupSaving || !domainGroupName.trim()}>{domainGroupSaving ? '保存中…' : editingDomainGroupId ? '保存分组' : '创建分组'}</button>
          {editingDomainGroupId && <button type="button" className="ghost" onClick={cancelDomainGroupEdit} disabled={domainGroupSaving}>取消</button>}
        </form>}
        <div className="domain-group-list">
          {domainGroups.map(group => <div className="domain-group-card" key={group.id}>
            <div className="domain-group-info"><strong>{group.name}</strong><small>{group.description || '暂无说明'}</small></div>
            <span className="domain-group-count">{group.domainCount} 个域名</span>
            {canManageGroups && <div className="domain-group-actions"><button type="button" className="link-button" onClick={() => editDomainGroup(group)} disabled={domainGroupBusyId === group.id}>编辑</button><button type="button" className="link-button danger-text" onClick={() => void deleteDomainGroup(group)} disabled={domainGroupBusyId === group.id}>{domainGroupBusyId === group.id ? '删除中…' : '删除'}</button></div>}
          </div>)}
          {domainGroups.length === 0 && <div className="empty">尚未创建分组。现有域名会保留在未分组状态。</div>}
        </div>
        {!canManageGroups && <p className="hint">当前访问令牌只能查看授权域名所在的分组，不能创建、修改或删除分组。</p>}
      </section>
      {canManageGroups && (
      <section data-page="servers" className="panel domain-import-panel">
  <div className="panel-head"><div><p className="eyebrow">BULK IMPORT</p><h2>批量导入域名</h2></div><span className="muted">CSV / Excel (.xlsx)</span></div>
  <p className="muted">支持最多 100 个域名、5 MiB 文件。表头必须包含 hostname（也支持 host / domain）；port 可选，默认 443；sni 可选，默认跟随域名。Excel 读取第一张工作表。</p>
  <div className="domain-import-actions">
    <label className="domain-import-file">选择 CSV / XLSX 文件<input key={domainImportInputKey} type="file" accept=".csv,.xlsx,text/csv,application/vnd.openxmlformats-officedocument.spreadsheetml.sheet" disabled={domainImportBusy} onChange={e => { setDomainImportFile(e.target.files?.[0] || null); setDomainImportPreview(null); setError(''); setNotice('') }}/></label>
    <label className="domain-import-group">导入到分组<select value={domainImportGroupID} onChange={e => { setDomainImportGroupID(e.target.value); setDomainImportPreview(null) }} disabled={domainImportBusy}><option value="">未分组</option>{domainGroups.map(group => <option key={group.id} value={group.id}>{group.name}</option>)}</select></label>
    <span className="domain-import-filename">{domainImportFile?.name || '尚未选择文件'}</span>
    <button type="button" className="ghost" disabled={!domainImportFile || domainImportBusy} onClick={() => void previewDomainImport()}>{domainImportBusy ? '处理中…' : '预览并校验'}</button>
    <button type="button" className="primary" disabled={!domainImportFile || !domainImportPreview || domainImportPreview.validCount === 0 || domainImportPreview.errorCount > 0 || domainImportBusy} onClick={() => void commitDomainImport()}>{domainImportBusy ? '导入中…' : '确认导入'}</button>
  </div>
  {domainImportPreview && <div className="domain-import-preview">
    <div className="domain-import-summary"><strong>预览结果</strong><span className="import-valid-count">{domainImportPreview.validCount} 个可导入</span><span className={domainImportPreview.errorCount > 0 ? 'import-error-count' : 'import-valid-count'}>{domainImportPreview.errorCount} 个问题</span></div>
    {domainImportPreview.errorCount > 0 && <p className="domain-import-warning">存在格式错误或重复域名。为避免部分导入，请修正文件后重新预览；当前不会写入任何数据。</p>}
    <div className="table-wrap"><table><thead><tr><th>行</th><th>域名</th><th>端口</th><th>TLS SNI</th><th>校验结果</th></tr></thead><tbody>{domainImportPreview.items.map(item => <tr key={item.row}><td>{item.row}</td><td>{item.hostname || '—'}</td><td>{item.port || '—'}</td><td>{item.sni || '—'}</td><td><span className={item.valid ? 'import-valid-count' : 'import-error-count'}>{item.valid ? '可导入' : item.error || '无效'}</span></td></tr>)}</tbody></table></div>
  </div>}
</section>
      )}
</>
)}
      {canOperate && (
<details data-page="certificates" className="certificate-action" open={certificateAction === 'issue'} onToggle={event => { if (event.currentTarget.open) setCertificateAction('issue'); else setCertificateAction(current => current === 'issue' ? '' : current) }}>
<summary className="certificate-action-summary"><span><strong>申请 / 托管新证书</strong><small>通过 ACME CA 申请新证书，支持 HTTP-01 和 DNS-01。</small></span></summary>
<section data-page="certificates" className="panel acme-panel"><div className="panel-head"><div><p className="eyebrow">ACME ISSUANCE</p><h2>申请 / 托管新证书</h2></div><span className="muted">Let's Encrypt · ZeroSSL · 其他 ACME CA</span></div><form onSubmit={issueCertificate} className="acme-form">
        <label>证书域名<input value={acmeDomains} onChange={e => setAcmeDomains(e.target.value)} placeholder="example.com, www.example.com, *.example.com" required/></label>
        <label>联系邮箱<input type="email" value={acmeEmail} onChange={e => setAcmeEmail(e.target.value)} placeholder="admin@example.com" required/></label>
        <label>证书颁发机构<select value={acmeCA} onChange={e => selectACMEProvider(e.target.value)}><optgroup label="内置 ACME 服务商">{acmeProviders.map(provider => <option key={provider.code} value={provider.code}>{provider.name}（{provider.product}）</option>)}</optgroup>{customProviders.length > 0 && <optgroup label="自定义服务商">{customProviders.map(provider => <option key={provider.id} value={'custom:' + provider.id}>{provider.name}{provider.eabRequired ? '（需要 EAB）' : ''}</option>)}</optgroup>}</select><small>没有列出的 CA？请到「证书中心 → CA / DNS 服务商」添加它的 ACME Directory URL。</small></label>
        {acmeCA.startsWith('custom:') && <label className="wide-field">自定义 ACME Directory URL<input value={acmeDirectoryURL} readOnly/><small>该地址来自已保存的自定义服务商。更新地址请到「证书中心 → CA / DNS 服务商」编辑并重新测试。</small></label>}
        <label>域名验证方式<select value={acmeChallenge} onChange={e => setAcmeChallenge(e.target.value)}><option value="http-01">HTTP-01（需要公网 80 端口）</option><option value="dns-01">DNS-01（自动创建并清理 TXT 记录）</option></select></label>
        {acmeChallenge === 'dns-01' && <>
          <label>DNS 服务商<select value={dnsProvider} onChange={e => { setDNSProvider(e.target.value); setDNSCredentials({}); setDNSTestResult(null) }}><option value="cloudflare">Cloudflare</option><option value="alidns">阿里云 DNS（AliDNS）</option><option value="tencentcloud">腾讯云 DNSPod</option><option value="route53">AWS Route 53</option><option value="digitalocean">DigitalOcean DNS</option></select></label>
          {dnsCredentialFields[dnsProvider].map(field => <label key={field.key}>{field.label}<input type="password" autoComplete="off" value={dnsCredentials[field.key] || ''} onChange={e => { setDNSCredentials(current => ({ ...current, [field.key]: e.target.value })); setDNSTestResult(null) }} placeholder={field.placeholder} required={field.required}/></label>)}
          {isAdmin ? <>
            <label className="wide">权限测试域名<input value={dnsTestDomain} onChange={e => { setDNSTestDomain(e.target.value); setDNSTestResult(null) }} placeholder="example.com" /><small>填写你有权管理的 DNS Zone 域名，不要填写通配符。</small></label>
            <div className="wide dns-permission-test">
              <button type="button" className="ghost" disabled={dnsTesting || !dnsTestDomain.trim() || !dnsCredentialFields[dnsProvider].filter(field => field.required).every(field => Boolean(dnsCredentials[field.key]?.trim()))} onClick={() => void testDNSProviderPermissions()}>{dnsTesting ? '正在创建并清理临时 TXT…' : '测试 DNS 凭据和 TXT 权限'}</button>
              {dnsTestResult && <span className="dns-test-success">通过：TXT 已创建并清理 · {dnsTestResult.domain}</span>}
            </div>
            <p className="hint wide">测试会在 _acme-challenge.{dnsTestDomain || 'example.com'} 临时创建一条随机 TXT 记录并立即清理，以验证实际写入和删除权限；请仅使用自己管理的域名。若清理失败，接口会明确提示并指导手动删除。凭据仅用于本次测试，不会保存；正式申请时才会由 Vault 加密保存。</p>
          </> : <p className="hint wide">DNS 凭据和 TXT 权限测试仅限 Bootstrap Admin 执行。Operator 可以继续提交证书申请，等待 Bootstrap Admin 审批。</p>}
        </>}
        {!['letsencrypt','letsencrypt-staging','zerossl'].includes(acmeCA) && <><label>External Account Binding KID<input value={acmeEABKid} onChange={e => setAcmeEABKid(e.target.value)} placeholder="CA 提供的 EAB KID（如需要）"/></label><label>External Account Binding HMAC Key<input type="password" value={acmeEABHMAC} onChange={e => setAcmeEABHMAC(e.target.value)} placeholder="CA 提供的 EAB HMAC Key（如需要）"/></label></>}
        <div className="acme-actions"><button className="primary" disabled={acmeLoading}>{acmeLoading ? '提交中…' : '申请并托管证书'}</button><span className="hint">通配符证书必须使用 DNS-01。签发完成后可下载 PEM 证书包。</span></div>
      </form></section>
</details>
)}
      {canOperate && (
<details data-page="certificates" className="certificate-action" open={certificateAction === 'pfx'} onToggle={event => { if (event.currentTarget.open) setCertificateAction('pfx'); else setCertificateAction(current => current === 'pfx' ? '' : current) }}>
<summary className="certificate-action-summary"><span><strong>导入 PFX / P12 证书</strong><small>导入商业 CA 或其他系统导出的证书包。</small></span></summary>
<section data-page="certificates" className="panel acme-panel"><div className="panel-head"><div><p className="eyebrow">IMPORT CERTIFICATE</p><h2>导入现有 PFX / P12 证书</h2></div><span className="muted">商业 CA / 其他系统导出的证书包</span></div><form onSubmit={importPFX} className="acme-form">
        <label>证书域名<input value={pfxDomains} onChange={e => setPfxDomains(e.target.value)} placeholder="example.com, www.example.com" required/></label>
        <label>更新已有证书（可选）<select value={pfxReplaceId} onChange={e => { const id = e.target.value; setPfxReplaceId(id); const cert = managedCertificates.find(item => item.id === id); if (cert) setPfxDomains(cert.domains.join(', ')) }}><option value="">作为新证书导入</option>{managedCertificates.map(cert => <option key={cert.id} value={cert.id}>{cert.domains.join(', ')} · {certificateCALabel(cert.ca)}</option>)}</select></label>
        <label>PFX / P12 文件<input key={pfxInputKey} type="file" accept=".pfx,.p12,application/x-pkcs12" onChange={e => setPfxFile(e.target.files?.[0] || null)} required/></label>
        <label>导出密码<input type="password" value={pfxPassword} onChange={e => setPfxPassword(e.target.value)} placeholder="输入 PFX 密码；无密码可留空"/></label>
        <div className="acme-actions"><button className="primary" disabled={loading || !pfxFile}>{loading ? "导入中…" : pfxReplaceId ? "更新并保存历史版本" : "导入并托管 PFX"}</button><span className="hint">密码仅用于本次导入。更新时必须与原证书域名集合一致，旧版本自动归档。</span></div>
      </form></section>
</details>
)}
      {canOperate && (
<details data-page="certificates" className="certificate-action" open={certificateAction === 'pem'} onToggle={event => { if (event.currentTarget.open) setCertificateAction('pem'); else setCertificateAction(current => current === 'pem' ? '' : current) }}>
<summary className="certificate-action-summary"><span><strong>导入 PEM / CRT / KEY 证书</strong><small>上传证书链与私钥，纳入统一托管和版本历史。</small></span></summary>
<section data-page="certificates" className="panel acme-panel"><div className="panel-head"><div><p className="eyebrow">PEM IMPORT</p><h2>导入 PEM / CRT / KEY 证书</h2></div><span className="muted">适用于 DigiCert / Sectigo / GlobalSign 等商业证书</span></div><form onSubmit={importPEM} className="acme-form">
        <label>证书域名<input value={pemDomains} onChange={e => setPemDomains(e.target.value)} placeholder="example.com, www.example.com" required/></label>
        <label>更新已有证书（可选）<select value={pemReplaceId} onChange={e => { const id = e.target.value; setPemReplaceId(id); const cert = managedCertificates.find(item => item.id === id); if (cert) setPemDomains(cert.domains.join(', ')) }}><option value="">作为新证书导入</option>{managedCertificates.map(cert => <option key={cert.id} value={cert.id}>{cert.domains.join(', ')} · {certificateCALabel(cert.ca)}</option>)}</select></label>
        <label>证书文件（CRT / CER / PEM / Fullchain）<input key={pemInputKey} type="file" accept=".crt,.cer,.pem,application/x-pem-file" onChange={e => setPemCertificateFile(e.target.files?.[0] || null)} required/></label>
        <label>私钥文件（KEY / PEM）<input key={pemInputKey + 1000} type="file" accept=".key,.pem" onChange={e => setPemPrivateKeyFile(e.target.files?.[0] || null)} required/></label>
        <label>中间证书链（可选）<input key={pemInputKey + 2000} type="file" accept=".crt,.cer,.pem" onChange={e => setPemIssuerFile(e.target.files?.[0] || null)}/></label>
        <div className="acme-actions"><button className="primary" disabled={loading || !pemCertificateFile || !pemPrivateKeyFile}>{loading ? "导入中…" : pemReplaceId ? "更新并保存历史版本" : "导入并托管 PEM"}</button><span className="hint">支持 Fullchain + 私钥；可选单独上传 CA 链。私钥通过 HTTPS 传输后使用 Vault 加密保存。</span></div>
      </form></section>
</details>
)}
            {canOperate && (
<section data-page="deployments" className="panel acme-panel"><div className="panel-head"><div><p className="eyebrow">NGINX DEPLOYMENT · PHASE 4</p><h2>部署证书到 Nginx</h2></div><span className="muted">Linux Agent · 自动备份与回滚</span></div><form onSubmit={deployNginxToAgent} className="acme-form">
        <label>Linux Agent<select value={nginxAgentId} onChange={e => setNginxAgentId(e.target.value)} required><option value="">选择部署目标</option>{agents.filter(a => a.os.toLowerCase() === 'linux').map(a => <option key={a.id} value={a.id}>{a.name} · {a.status}</option>)}</select></label>
        <label>托管证书<select value={nginxCertificateId} onChange={e => { const id = e.target.value; setNginxCertificateId(id); const cert = managedCertificates.find(item => item.id === id); setNginxServerName(cert?.domains.find(name => !name.startsWith('*.')) || '') }} required><option value="">选择有效证书</option>{managedCertificates.filter(c => c.status === 'active').map(c => <option key={c.id} value={c.id}>{c.domains.join(', ')} · {date(c.notAfter)}</option>)}</select></label>
        <label>部署域名 / SNI<input value={nginxServerName} onChange={e => setNginxServerName(e.target.value)} placeholder="example.com" required/><small>必须由所选证书覆盖；通配符证书请填写实际主机名。</small></label>
        <label>TLS 验证地址<input value={nginxVerifyAddress} onChange={e => setNginxVerifyAddress(e.target.value)} placeholder="127.0.0.1" required/><small>默认从 Nginx 所在服务器本机验证，可填写该节点的内网 IP。</small></label>
        <label>TLS 验证端口<input type="number" min="1" max="65535" value={nginxVerifyPort} onChange={e => setNginxVerifyPort(e.target.value)} required/></label>
        <div className="acme-actions"><button className="primary" disabled={nginxLoading || !agents.some(a => a.os.toLowerCase() === 'linux') || !managedCertificates.some(c => c.status === 'active')}>{nginxLoading ? '创建任务中…' : '创建 Nginx 部署任务'}</button><span className="hint">Agent 仅执行固定的 nginx -t 和 systemctl reload nginx，不支持远程 Shell。Nginx 虚拟主机须预先引用 SSLGuard 证书路径。</span></div>
      </form></section>
)}
            {isAdmin && (
<section data-page="deployments" className="panel acme-panel"><div className="panel-head"><div><p className="eyebrow">WINDOWS IIS DEPLOYMENT · PHASE 4</p><h2>部署证书到 Windows IIS</h2></div><span className="muted">Windows Agent · 证书存储与绑定回滚</span></div><form onSubmit={deployIISToAgent} className="acme-form">
        <label>Windows Agent<select value={iisAgentId} onChange={e => setIisAgentId(e.target.value)} required><option value="">选择 Windows 部署目标</option>{agents.filter(a => a.os.toLowerCase() === 'windows').map(a => <option key={a.id} value={a.id}>{a.name} · {a.status}</option>)}</select></label>
        <label>托管证书<select value={iisCertificateId} onChange={e => { const id = e.target.value; setIisCertificateId(id); const cert = managedCertificates.find(item => item.id === id); setIisServerName(cert?.domains.find(name => !name.startsWith('*.')) || '') }} required><option value="">选择有效证书</option>{managedCertificates.filter(c => c.status === 'active').map(c => <option key={c.id} value={c.id}>{c.domains.join(', ')} · {date(c.notAfter)}</option>)}</select></label>
        <label>IIS 站点名称<input value={iisSiteName} onChange={e => setIisSiteName(e.target.value)} placeholder="Default Web Site" maxLength={128} required/><small>必须与 IIS 管理器中的站点名称完全一致。</small></label>
        <label>绑定域名<input value={iisServerName} onChange={e => setIisServerName(e.target.value)} placeholder="www.example.com" required/><small>必须由所选证书覆盖；通配符证书请填写实际主机名。</small></label>
        <label>HTTPS 绑定端口<input type="number" min="1" max="65535" value={iisHttpsPort} onChange={e => setIisHttpsPort(e.target.value)} required/></label>
        <label>TLS 验证地址<input value={iisVerifyAddress} onChange={e => setIisVerifyAddress(e.target.value)} placeholder="127.0.0.1" required/><small>默认从 Windows 节点本机验证，可填写该节点内网 IP。</small></label>
        <label>TLS 验证端口<input type="number" min="1" max="65535" value={iisVerifyPort} onChange={e => setIisVerifyPort(e.target.value)} required/></label>
        <div className="acme-actions"><button className="primary" disabled={iisLoading || !agents.some(a => a.os.toLowerCase() === 'windows') || !managedCertificates.some(c => c.status === 'active')}>{iisLoading ? '创建任务中…' : '创建 IIS 部署任务'}</button><span className="hint">请先在 IIS 中创建匹配的 HTTPS 绑定（站点、域名和端口）。Agent 使用固定的本地 IIS 管理操作，不执行任意 PowerShell；验证失败会恢复原证书绑定。</span></div>
      </form></section>
)}
            <section className="content-grid" data-page="servers agents"><div className="panel" data-page="servers">
          <div className="panel-head"><div><p className="eyebrow">DOMAINS</p><h2>域名巡检</h2></div><button className="ghost" onClick={() => void refresh()}>刷新</button></div>
          <div className="domain-filter-toolbar">
            <label>分组<select value={selectedDomainGroupFilter} onChange={e => setSelectedDomainGroupFilter(e.target.value)}><option value="all">全部分组</option><option value="__ungrouped__">未分组</option>{domainGroups.map(group => <option key={group.id} value={group.id}>{group.name}（{group.domainCount}）</option>)}</select></label>
            <label>巡检状态<select value={selectedDomainStatusFilter} onChange={e => setSelectedDomainStatusFilter(e.target.value)}><option value="all">全部状态</option><option value="active">正常</option><option value="error">异常</option><option value="pending">待检测</option></select></label>
            <span className="domain-filter-count">当前显示 {filteredDomains.length} / {domains.length} 个域名</span>
            <button type="button" className="ghost" disabled={filteredDomains.length === 0} onClick={exportDomainReport}>导出当前报告</button>
          </div>
          {canOperate && <div className="domain-batch-toolbar">
            <div className="domain-batch-count"><strong>批量管理</strong><span>已选择 {selectedDomainIds.length} / {filteredDomains.length} 个当前筛选域名</span></div>
            <div className="domain-batch-buttons">
              <button type="button" className="ghost" disabled={selectedDomainIds.length === 0 || domainBatchBusy} onClick={startBatchDomainEdit}>批量编辑</button>
              <button type="button" className="ghost" disabled={selectedDomainIds.length === 0 || domainBatchBusy} onClick={() => void batchProbeDomains()}>{domainBatchBusy ? '处理中…' : '批量重新检测'}</button>
              <button type="button" className="ghost" disabled={filteredDomains.length === 0 || filteredDomains.length > 100 || domainBatchBusy} onClick={() => void probeFilteredDomains()}>巡检当前筛选</button>

              <button type="button" className="link-button danger-text" disabled={selectedDomainIds.length === 0 || domainBatchBusy} onClick={() => void batchDeleteDomains()}>批量删除</button>
              <button type="button" className="link-button" disabled={selectedDomainIds.length === 0 || domainBatchBusy} onClick={() => { setSelectedDomainIds([]); cancelBatchDomainEdit() }}>清除选择</button>
            </div>
          </div>}
          {canOperate && batchEditDomains.length > 0 && <form className="domain-batch-editor" onSubmit={e => void saveBatchDomainEdits(e)}>
            <div className="domain-batch-editor-head"><div><strong>批量编辑 {batchEditDomains.length} 个域名</strong><small>逐项修改域名、端口和 SNI；保存后会自动重新巡检。</small></div><button type="button" className="link-button" onClick={cancelBatchDomainEdit} disabled={domainBatchBusy}>取消</button></div>
            <div className="domain-batch-list">{batchEditDomains.map(item => <div className="domain-batch-row" key={item.id}>
              <div className="domain-batch-origin"><strong>{domains.find(domain => domain.id === item.id)?.hostname || item.hostname}</strong><small>{item.id.slice(0, 8)}</small></div>
              <label>域名<input value={item.hostname} onChange={e => updateBatchDomainDraft(item.id, { hostname: e.target.value })} required disabled={domainBatchBusy}/></label>
              <label>端口<input type="number" min="1" max="65535" value={item.port} onChange={e => updateBatchDomainDraft(item.id, { port: e.target.value })} required disabled={domainBatchBusy}/></label>
              <label>TLS SNI<input value={item.sni} onChange={e => updateBatchDomainDraft(item.id, { sni: e.target.value })} placeholder="留空则跟随域名" disabled={domainBatchBusy}/></label>
              <label>分组<select value={item.groupId} onChange={e => updateBatchDomainDraft(item.id, { groupId: e.target.value })} disabled={!canManageGroups || domainBatchBusy}><option value="">未分组</option>{domainGroups.map(group => <option key={group.id} value={group.id}>{group.name}</option>)}</select></label>
            </div>)}</div>
            <div className="domain-batch-editor-actions"><button type="submit" className="primary" disabled={domainBatchBusy}>{domainBatchBusy ? '保存中…' : '保存全部并重新巡检'}</button></div>
          </form>}
          <div className="table-wrap"><table><thead><tr>{canOperate && <th>选择 <input type="checkbox" checked={filteredDomains.length > 0 && selectedDomainIds.length === filteredDomains.length} onChange={e => toggleAllDomainSelection(e.target.checked)} aria-label="全选当前域名" disabled={domainBatchBusy}/></th>}<th>域名</th><th>状态</th><th>证书有效期</th><th>操作</th></tr></thead><tbody>{filteredDomains.map(d => { const c=latestByDomain.get(d.id); const days=c?daysLeft(c.notAfter):null; return <tr key={d.id}>{canOperate && <td className="domain-select-cell"><input type="checkbox" checked={selectedDomainIds.includes(d.id)} onChange={e => toggleDomainSelection(d.id, e.target.checked)} aria-label={'选择 ' + d.hostname} disabled={domainBatchBusy}/></td>}<td><strong>{d.hostname}</strong><small>:{d.port}{d.sni !== d.hostname ? ' · SNI ' + d.sni : ''}</small><small>{domainGroupNames.get(d.groupId) || '未分组'}</small></td><td><Status value={d.status}/></td><td>{c ? <span className={days!==null&&days<=30?'warning-text':''}>{days!==null&&days<=0?'已过期':'剩余 ' + days + ' 天'}</span> : '等待探测'}</td><td><div className="domain-actions">{canOperate && <><button className="link-button" onClick={() => void probe(d.id)} disabled={deletingDomainId === d.id || domainBatchBusy}>重新检测</button><button className="link-button" onClick={() => editDomain(d)} disabled={deletingDomainId === d.id || domainBatchBusy}>编辑</button><button className="link-button danger-text" onClick={() => void deleteDomain(d)} disabled={deletingDomainId === d.id || domainBatchBusy}>{deletingDomainId === d.id ? '删除中…' : '删除'}</button></>}</div></td></tr> })}{filteredDomains.length===0&&<tr><td colSpan={canOperate ? 5 : 4} className="empty">{domains.length === 0 ? '尚未添加域名' : '当前筛选没有匹配的域名'}</td></tr>}</tbody></table></div>
        </div><div className="panel" data-page="agents"><div className="panel-head"><div><p className="eyebrow">AGENTS</p><h2>Agent 节点</h2></div>{isAdmin && <button className="ghost" onClick={() => void createEnrollmentToken()}>生成注册令牌</button>}</div>{enrollmentToken && <div className="enrollment-token-panel"><div className="enrollment-token-heading"><div><strong>Agent 一次性注册令牌</strong><small>有效期至 {date(enrollmentToken.expiresAt)} · 仅显示在当前页面，不会保存到浏览器存储</small></div><button type="button" className="link-button" onClick={() => setEnrollmentToken(null)}>关闭</button></div><div className="enrollment-token-value"><code>{enrollmentToken.token}</code><button type="button" className="primary" onClick={() => void copyEnrollmentToken()}>复制令牌</button></div></div>}<div className="agent-list">{agents.map(a=><div className="agent-entry" key={a.id}><div className="agent-row"><div className="agent-icon">{a.os.toLowerCase().includes('win')?'W':'L'}</div><div className="agent-info"><strong>{a.name}</strong><small>{a.os} · {a.arch} · {a.version || '版本未知'}</small></div><Status value={a.status}/><div className="agent-actions">{canOperate && <button className="link-button" onClick={() => void queueAgentPing(a.id)}>连通性测试</button>}{isAdmin && a.arch.toLowerCase() === 'amd64' && ['linux', 'windows'].includes(a.os.toLowerCase()) && <button className="link-button" onClick={() => { setUpgradeAgentId(upgradeAgentId === a.id ? '' : a.id); setUpgradeVersion(''); setUpgradeSHA256('') }}>{upgradeAgentId === a.id ? '取消升级' : '升级 Agent'}</button>}</div></div>{isAdmin && upgradeAgentId === a.id && <form className="agent-upgrade-form" onSubmit={e => void queueAgentUpgrade(e, a.id)}><label>发布版本<input value={upgradeVersion} onChange={e => setUpgradeVersion(e.target.value)} placeholder="0.7.0" pattern="(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)" required/><small>填写不带 v 前缀的 MAJOR.MINOR.PATCH 版本。</small></label><label>SHA-256<input value={upgradeSHA256} onChange={e => setUpgradeSHA256(e.target.value)} placeholder="64 位十六进制摘要" pattern="[A-Fa-f0-9]{64}" minLength={64} maxLength={64} required/><small>从已验证签名的 SHA256SUMS 清单复制对应平台 Agent 摘要。</small></label><div className="agent-upgrade-actions"><button className="primary" disabled={upgradeSubmitting}>{upgradeSubmitting ? '创建升级任务中…' : '确认升级'}</button><span className="hint">先验证 Sigstore 清单签名和构建证明；旧 Agent 需先手动安装 0.7.0 或更新版本。</span></div></form>}</div>)}{agents.length===0&&<div className="empty">暂无 Agent 注册。可在服务器安装 Agent 后进行注册。</div>}</div></div></section>
      <section data-page="agents" className="panel cert-panel"><div className="panel-head"><div><p className="eyebrow">AGENT TASK QUEUE</p><h2>Agent 任务队列</h2></div><span className="muted">最近 {agentTasks.length} 项</span></div><div className="table-wrap"><table><thead><tr><th>Agent</th><th>任务类型</th><th>状态</th><th>尝试次数</th><th>更新时间</th><th>错误信息</th></tr></thead><tbody>{agentTasks.map(t => { const agent = agents.find(a => a.id === t.agentId); return <tr key={t.id}><td><strong>{agent?.name || t.agentId.slice(0, 8)}</strong></td><td>{t.kind}</td><td><Status value={t.status}/></td><td>{t.attempts}/{t.maxAttempts}</td><td>{date(t.updatedAt)}</td><td>{t.error || '—'}</td></tr> })}{agentTasks.length===0&&<tr><td colSpan={6} className="empty">暂无 Agent 任务。可在 Agent 节点中下发连通性测试。</td></tr>}</tbody></table></div></section>
      <section data-page="deployments" className="panel cert-panel"><div className="panel-head"><div><p className="eyebrow">DEPLOYMENT LIFECYCLE</p><h2>部署历史与执行状态</h2></div><span className="muted">最近 {deploymentTasks.length} 项</span></div>
        <div className="stats-grid">
          <Stat label="排队中" value={deploymentTasks.filter(t => t.status === 'queued').length} hint="等待 Agent 领取"/>
          <Stat label="执行中" value={deploymentTasks.filter(t => t.status === 'leased').length} hint="Agent 正在部署"/>
          <Stat label="已成功" value={deploymentTasks.filter(t => t.status === 'succeeded').length} hint="任务完成"/>
          <Stat label="失败" value={deploymentTasks.filter(t => t.status === 'failed').length} hint="可单独重试"/>
        </div>
        {deploymentSummary.length > 0 && <div className="table-wrap"><table><thead><tr><th>证书</th><th>部署目标数</th><th>成功</th><th>执行中 / 排队</th><th>失败</th></tr></thead><tbody>{deploymentSummary.map(group => {
          const cert = managedCertificates.find(item => item.id === group.certificateId)
          return <tr key={group.certificateId}><td><strong>{cert?.domains.join(', ') || group.certificateId.slice(0, 12)}</strong></td><td>{group.total}</td><td>{group.succeeded}</td><td>{group.leased} / {group.queued}</td><td>{group.failed}</td></tr>
        })}</tbody></table></div>}
        <div className="table-wrap"><table><thead><tr><th>证书 / 目标</th><th>Agent</th><th>状态</th><th>尝试</th><th>TLS 验证</th><th>更新时间</th><th>错误 / 操作</th></tr></thead><tbody>{deploymentTasks.map(task => {
          const agent = agents.find(item => item.id === task.agentId)
          const cert = managedCertificates.find(item => item.id === task.payload?.certificateId)
          const target = task.kind === 'iis.deploy' ? 'IIS · ' + (task.payload?.siteName || '站点') : 'Nginx'
          const tlsVerified = task.result?.tlsVerified === true
          return <tr key={task.id}>
            <td><strong>{cert?.domains.join(', ') || task.payload?.certificateId?.slice(0, 12) || '—'}</strong><small>{target} · {task.payload?.serverName || '—'}{task.payload?.httpsPort ? ':' + task.payload.httpsPort : ''}</small>{task.retryOf && <small>重试自 {task.retryOf.slice(0, 8)}</small>}</td>
            <td>{agent?.name || task.agentId.slice(0, 8)}</td>
            <td><Status value={task.status}/></td>
            <td>{task.attempts}/{task.maxAttempts}</td>
            <td>{task.status === 'succeeded' ? (tlsVerified ? '指纹匹配' : '已完成') : '—'}</td>
            <td>{date(task.updatedAt)}</td>
            <td>{task.error || '—'}{isAdmin && task.status === 'failed' && !task.retriedBy && <button type="button" className="link-button" disabled={retryingDeploymentTaskId === task.id} onClick={() => void retryDeploymentTask(task.id)}>{retryingDeploymentTaskId === task.id ? '创建中…' : '重新部署'}</button>}</td>
          </tr>
        })}{deploymentTasks.length === 0 && <tr><td colSpan={7} className="empty">暂无部署历史。自动续期或手动部署创建任务后，将在这里显示各目标的执行和验证结果。</td></tr>}</tbody></table></div>
      </section>

      {canOperate && <>
<section id="notification-settings" data-page="notifications" className="panel acme-panel"><div className="panel-head"><div><p className="eyebrow">NOTIFICATION CHANNELS</p><h2>邮件与 Webhook 告警</h2></div><span className="muted">SMTP 必须启用 STARTTLS</span></div><form onSubmit={saveNotificationSettings} className="acme-form">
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
<section id="notification-events" data-page="notification-events" className="panel cert-panel"><div className="panel-head"><div><p className="eyebrow">NOTIFICATION DELIVERY LOG</p><h2>通知投递记录</h2></div><span className="muted">最近 {notificationEvents.length} 条</span></div><div className="table-wrap"><table><thead><tr><th>事件</th><th>状态</th><th>尝试次数</th><th>创建时间</th><th>错误信息</th></tr></thead><tbody>{notificationEvents.map(event => <tr key={event.id}><td><strong>{event.eventType}</strong><small>{event.certificateId.slice(0,12)}</small></td><td><Status value={event.status}/></td><td>{event.attempts}/10</td><td>{date(event.createdAt)}</td><td>{event.lastError || '—'}</td></tr>)}{notificationEvents.length===0&&<tr><td colSpan={5} className="empty">暂无通知投递记录。启用通知后，系统会在到期或续期事件发生时创建记录。</td></tr>}</tbody></table></div></section>
</>}
      {session?.role !== 'viewer' && <section id="approvals" data-page="approvals" className="panel cert-panel">
        <div className="panel-head"><div><p className="eyebrow">DUAL CONTROL · SECURITY</p><h2>敏感操作审批</h2></div><span className="muted">{approvals.length} 条申请 · 24 小时内有效</span></div>
        <div className="table-wrap"><table><thead><tr><th>操作 / 资源</th><th>申请人</th><th>申请时间</th><th>状态</th><th>结果 / 说明</th><th>审批</th></tr></thead><tbody>
          {approvals.map(item => <tr key={item.id}>
            <td><strong>{item.action}</strong><small>{item.summary}</small><small>{item.resource}</small></td>
            <td>{item.requesterName || item.requesterId}</td>
            <td>{date(item.createdAt)}<small>截止 {date(item.expiresAt)}</small></td>
            <td><Status value={item.status}/></td>
            <td>{item.error || item.reviewComment || (item.resultId ? '结果：' + item.resultId : '—')}</td>
            <td>{isAdmin && item.status === 'pending' ? <><button type="button" className="link-button" disabled={approvalBusyId === item.id} onClick={() => void reviewApproval(item.id, 'approve')}>{approvalBusyId === item.id ? '处理中…' : '批准并执行'}</button><button type="button" className="link-button" disabled={approvalBusyId === item.id} onClick={() => void reviewApproval(item.id, 'reject')}>拒绝</button></> : '—'}</td>
          </tr>)}
          {approvals.length === 0 && <tr><td colSpan={6} className="empty">暂无审批申请。Operator 发起证书续期、部署、证书导入 / 签发或自动化配置变更时，申请会显示在这里。</td></tr>}
        </tbody></table></div>
      </section>}
      {isAdmin && <>
      <section id="access-control" data-page="access" className="panel acme-panel">
        <div className="panel-head"><div><p className="eyebrow">ACCESS CONTROL</p><h2>访问令牌管理</h2></div><span className="muted">当前身份：{session ? session.name + ' · ' + roleLabel(session.role) : '—'}</span></div>
        <form onSubmit={createAccessToken} className="acme-form">
          <label>令牌名称<input value={accessTokenName} onChange={e => setAccessTokenName(e.target.value)} placeholder="例如：运维值班 / 只读审计" maxLength={80} required/></label>
          <label>角色<select value={accessTokenRole} onChange={e => setAccessTokenRole(e.target.value as 'operator' | 'viewer')}><option value="operator">Operator · 运维操作</option><option value="viewer">Viewer · 只读查看</option></select></label>
          <label>有效期<select value={accessTokenExpiresInDays} onChange={e => setAccessTokenExpiresInDays(e.target.value)}><option value="30">30 天</option><option value="90">90 天</option><option value="180">180 天</option><option value="365">365 天</option><option value="0">永久（不推荐）</option></select></label>
          <label>允许访问的 Agent（不选择表示不限）<select multiple value={accessTokenAgentIds} onChange={e => setAccessTokenAgentIds(Array.from(e.target.selectedOptions, option => option.value))}>{agents.map(item => <option key={item.id} value={item.id}>{item.name} · {item.os}</option>)}</select></label>
          <label>允许操作的证书（不选择表示不限）<select multiple value={accessTokenCertificateIds} onChange={e => setAccessTokenCertificateIds(Array.from(e.target.selectedOptions, option => option.value))}>{managedCertificates.map(item => <option key={item.id} value={item.id}>{item.domains.join(', ')}</option>)}</select></label>
          <label>允许访问的监控域名（不选择表示不限）<select multiple value={accessTokenDomainIds} onChange={e => setAccessTokenDomainIds(Array.from(e.target.selectedOptions, option => option.value))}>{domains.map(item => <option key={item.id} value={item.id}>{item.hostname} · {item.port}</option>)}</select></label>
          <div className="acme-actions"><button className="primary" disabled={accessTokenSaving || !accessTokenName.trim()}>{accessTokenSaving ? '创建中…' : '创建访问令牌'}</button><span className="hint">未设置的资源维度沿用全局角色权限。部署和重试同时校验已设置的 Agent 与证书范围；域名范围限制监控域名、发现证书、探测和任务详情。令牌只显示一次。</span></div>
        </form>
        {createdAccessToken && <div className="token-secret"><strong>新令牌（仅本次显示）</strong><code>{createdAccessToken}</code><span>请立即复制并保存在密码管理器中。刷新或关闭页面后无法再次查看。</span></div>}
        <div className="table-wrap"><table><thead><tr><th>名称</th><th>角色</th><th>资源范围</th><th>创建时间</th><th>有效期至</th><th>最后使用</th><th>状态</th><th>操作</th></tr></thead><tbody>
          {accessTokens.map(item => { const expired = item.expiresAt ? new Date(item.expiresAt).getTime() <= Date.now() : false; const revoked = Boolean(item.revokedAt); return <tr key={item.id}><td><strong>{item.name}</strong></td><td>{roleLabel(item.role)}</td><td>{item.scoped ? 'Agent ' + (item.agentIds?.length || '不限') + ' · 证书 ' + (item.certificateIds?.length || '不限') + ' · 域名 ' + (item.domainIds?.length || '不限') : '全局'}</td><td>{date(item.createdAt)}</td><td>{item.expiresAt ? date(item.expiresAt) : '永不过期'}</td><td>{date(item.lastUsedAt)}</td><td><Status value={revoked ? 'revoked' : expired ? 'expired' : 'active'}/></td><td>{!revoked && <button className="link-button" onClick={() => void revokeAccessToken(item.id)}>撤销</button>}</td></tr> })}
          {accessTokens.length===0&&<tr><td colSpan={8} className="empty">暂无访问令牌。创建 Operator 或 Viewer 令牌后可在此管理。</td></tr>}
        </tbody></table></div>
      </section>
      <section id="audit-logs" data-page="audit" className="panel cert-panel">
        <div className="panel-head"><div><p className="eyebrow">AUDIT LOG</p><h2>审计记录</h2></div><span className="muted">最近 {auditLogs.length} 条 · 记录证书、Agent、续期、通知和权限管理关键操作（不保存密钥内容）</span></div>
        <div className="table-wrap"><table><thead><tr><th>时间</th><th>操作者</th><th>操作</th><th>资源</th><th>结果</th></tr></thead><tbody>
          {auditLogs.map(item => <tr key={item.id}><td>{date(item.createdAt)}</td><td>{item.actor}</td><td>{item.action}</td><td><code>{item.resource}</code></td><td>{item.result}</td></tr>)}
          {auditLogs.length===0&&<tr><td colSpan={5} className="empty">暂无审计记录。</td></tr>}
        </tbody></table></div>
      </section>
      </>}


      <footer>SSLGuard v0.6.0 · 自动续期调度 · 邮件 / Webhook 告警</footer>
    </main>
    <nav className="mobile-bottom-nav" aria-label="移动端主导航">
      {mobilePrimaryItems.map(item => <button key={item.page} type="button" className={`mobile-nav-item${activePage === item.page ? ' active' : ''}`} aria-current={activePage === item.page ? 'page' : undefined} onClick={() => { setActivePage(item.page); setMobileMoreOpen(false) }}>
        <NavIcon name={item.icon}/><span>{item.label}</span>
      </button>)}
      <button type="button" className={`mobile-nav-item${mobileMoreIsActive || mobileMoreOpen ? ' active' : ''}`} aria-expanded={mobileMoreOpen} aria-controls="mobile-more-drawer" onClick={() => setMobileMoreOpen(value => !value)}>
        <NavIcon name="more"/><span>更多</span>
      </button>
    </nav>
    {mobileMoreOpen && <div className="mobile-more-backdrop" onClick={() => setMobileMoreOpen(false)}>
      <section id="mobile-more-drawer" className="mobile-more-drawer" role="dialog" aria-modal="true" aria-label="更多管理功能" onClick={event => event.stopPropagation()}>
        <div className="mobile-more-header"><div><p className="eyebrow">SSLGuard MENU</p><h2>更多功能</h2></div><button type="button" className="mobile-more-close" aria-label="关闭更多菜单" onClick={() => setMobileMoreOpen(false)}><NavIcon name="close"/></button></div>
        {mobileMoreGroups.map(group => <div className="mobile-more-group" key={group.label}>
          <h3>{group.label}</h3>
          <div className="mobile-more-links">{group.items.map(item => renderNavItem(item, 'mobile-more-link'))}</div>
        </div>)}
      </section>
    </div>}
  </div>
}

const navigationIconPaths: Record<NavigationIcon, string[]> = {
  dashboard: ['M3 3h8v8H3z', 'M13 3h8v5h-8z', 'M13 10h8v11h-8z', 'M3 13h8v8H3z'],
  certificate: ['M12 3 20 6v5c0 5-3.2 8.2-8 10-4.8-1.8-8-5-8-10V6l8-3z', 'm9 12 2 2 4-4'],
  providers: ['M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20z', 'M2 12h20', 'M12 2a15 15 0 0 1 0 20', 'M12 2a15 15 0 0 0 0 20'],
  domains: ['M3 6h18v13H3z', 'M3 10h18', 'M8 6V3h8v3'],
  server: ['M4 4h16v6H4z', 'M4 14h16v6H4z', 'M7 7h.01', 'M7 17h.01', 'M11 7h6', 'M11 17h6'],
  automation: ['M20 7v5h-5', 'M20 12a8 8 0 1 1-2.3-5.7L20 9', 'M12 8v4l3 2'],
  deployments: ['M12 3v13', 'm7 11 5 5 5-5', 'M5 21h14'],
  alerts: ['M18 8a6 6 0 0 0-12 0c0 7-3 7-3 9h18c0-2-3-2-3-9', 'M10 21h4'],
  history: ['M3 12a9 9 0 1 0 2.6-6.4L3 8', 'M3 3v5h5', 'M12 7v5l3 2'],
  approval: ['M12 3 20 6v5c0 5-3.2 8.2-8 10-4.8-1.8-8-5-8-10V6l8-3z', 'm8.5 12 2.2 2.2 4.8-5'],
  users: ['M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2', 'M9 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8z', 'M20 21v-2a4 4 0 0 0-3-3.9', 'M16 3.1a4 4 0 0 1 0 7.8'],
  audit: ['M6 3h9l4 4v14H6z', 'M15 3v5h5', 'M9 12h7', 'M9 16h7'],
  more: ['M5 12h.01', 'M12 12h.01', 'M19 12h.01'],
  close: ['M6 6l12 12', 'M18 6 6 18'],
}
function NavIcon({ name }: { name: NavigationIcon }) {
  return <svg className="nav-svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">{navigationIconPaths[name].map((path, index) => <path key={index} d={path}/>)}</svg>
}

function roleLabel(role: string) { return ({ admin: '超级管理员', operator: '运维人员', viewer: '只读访客' } as Record<string, string>)[role] || role }
function Stat({label,value,hint,tone='normal'}:{label:string;value:number;hint:string;tone?:string}) { return <div className={`stat-card ${tone}`}><span>{label}</span><strong>{value}</strong><small>{hint}</small></div> }
function Status({value}:{value:string}) { const good=['active','online','valid','succeeded','sent'].includes(value); const bad=['error','failed','invalid','offline','expired'].includes(value); return <span className={`status ${good?'good':bad?'bad':'pending'}`}><i/>{({active:'正常',online:'在线',valid:'完整',succeeded:'成功',sent:'已发送',sending:'发送中',error:'异常',failed:'失败',invalid:'无效',offline:'离线',pending:'等待',queued:'排队中',leased:'执行中',expired:'已过期',revoked:'已撤销'} as Record<string,string>)[value]||value}</span> }
