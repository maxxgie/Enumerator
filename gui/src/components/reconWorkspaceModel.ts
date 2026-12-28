export interface ReconEngineInfo {
  id: string
  name: string
  vendor?: string
  description?: string
  installed: boolean
  path?: string
  install_method?: string
  install_hint?: string
  docs_url?: string
  builtin?: boolean
}

export interface ReconSetting {
  id: string
  display_name: string
  description: string
  control_type: string
  default_value: any
  validation_rules: Record<string, any>
  category: string
  unit: string | null
}

export interface ReconCapability {
  id: string
  label: string
  description: string
  category: string
  kind: string
  settings: ReconSetting[]
  engines?: ReconEngineInfo[]
}

export interface ReconFinding {
  id?: string
  value: string
  kind?: string
  type?: string
  target?: string
  source?: string
  confidence?: number
  time?: string
  summary?: string
  details?: Record<string, any>
}

export interface ReconItem {
  value: string
  type: string
  sources: string[]
  first_seen: string
  last_seen: string
  metadata: Record<string, any>
}

export interface ReconGraphNode {
  id: string
  value: string
  type: string
  label: string
}

export interface ReconGraphEdge {
  id?: number | string
  source: string
  target: string
  src_id?: string
  dst_id?: string
  src_type?: string
  dst_type?: string
  relation: string
  confidence?: number
}

export interface ReconGraph {
  nodes: ReconGraphNode[]
  edges: ReconGraphEdge[]
  related?: Array<{ value: string; type: string; relation: string; direction: string }>
  metadata?: Record<string, any>
}

export interface ReconRun {
  id: number
  kind: string
  query: string
  status: string
  result_count: number
  started_at: string
  finished_at?: string | null
  duration_seconds?: number | null
  run_id?: string
  error?: string
}

export interface TimelineEvent {
  id: number | string
  asset_value?: string
  event?: string
  source?: string
  created_at?: string
  old_value?: string
  new_value?: string
  kind?: string
  query?: string
  status?: string
  result_count?: number
  duration_seconds?: number | null
}

export interface GlobalFilters {
  engine: string
  source: string
  type: string
  alive: string
  technology: string
  framework: string
  server: string
  cloud: string
  asn: string
  ipVersion: string
  issuer: string
  dnsRecord: string
  statusCode: string
  severity: string
  tag: string
  scanTime: string
  confidence: string
}

export const EMPTY_FILTERS: GlobalFilters = {
  engine: '', source: '', type: '', alive: '', technology: '', framework: '',
  server: '', cloud: '', asn: '', ipVersion: '', issuer: '', dnsRecord: '',
  statusCode: '', severity: '', tag: '', scanTime: '', confidence: '',
}

export const FILTER_LABELS: Record<keyof GlobalFilters, string> = {
  engine: 'Engine',
  source: 'Discovery source',
  type: 'Asset type',
  alive: 'Alive / dead',
  technology: 'Technology',
  framework: 'Framework',
  server: 'Server',
  cloud: 'Cloud provider',
  asn: 'ASN',
  ipVersion: 'IP version',
  issuer: 'Certificate issuer',
  dnsRecord: 'DNS record',
  statusCode: 'Response code',
  severity: 'Severity',
  tag: 'Tag',
  scanTime: 'Scan time',
  confidence: 'Confidence',
}

export function activeFilterCount(filters: GlobalFilters): number {
  return Object.values(filters).filter(v => String(v || '').trim() !== '').length
}

export function normalizeItem(raw: any): ReconItem | null {
  if (!raw || typeof raw !== 'object') return null
  const value = String(raw.value ?? '').trim()
  if (!value) return null
  const metadata = raw.metadata && typeof raw.metadata === 'object' ? raw.metadata : {}
  const sourcesRaw = Array.isArray(raw.sources) ? raw.sources : (raw.sources ? [raw.sources] : [])
  const sources: string[] = Array.from(new Set<string>(sourcesRaw.map((s: any) => String(s || '').trim()).filter((s: string) => s !== '')))
  return {
    value,
    type: String(raw.type || 'asset').toLowerCase(),
    sources,
    first_seen: String(raw.first_seen || metadata.first_seen || metadata.time || ''),
    last_seen: String(raw.last_seen || metadata.last_seen || metadata.time || raw.first_seen || ''),
    metadata,
  }
}

export function normalizeKindToType(kind: string, value: string, details: Record<string, any>): string {
  const k = String(kind || '').toLowerCase()
  const map: Record<string, string> = {
    domain_intel: 'domain', domain_intelligence: 'domain', whois: 'domain',
    certificate: 'certificate', tls_certificate: 'certificate', wildcard_certificate: 'certificate',
    san_hostname: 'subdomain', subdomain: 'subdomain',
    api_endpoint: 'api', api_spec: 'api', graphql: 'api', websocket: 'api',
    openapi: 'api', swagger: 'api', rest_api: 'api',
    http_service: 'service', service: 'service', port: 'service',
    content: 'url', page: 'url', application_page: 'url', download: 'url',
    historical_url: 'url', route: 'endpoint', endpoint: 'endpoint',
    application_component: 'endpoint', parameter: 'parameter', form: 'form',
    upload: 'upload', technology: 'technology', cloud_provider: 'cloud',
    cdn: 'cloud', storage_endpoint: 'cloud', security_config: 'security',
    email: 'email', screenshot: 'screenshot', javascript: 'javascript',
    dns_record: 'dns_record', asn: 'asn', tls_protocol: 'tls', tls_finding: 'tls_finding',
    login_page: 'auth', registration_page: 'auth', password_reset: 'auth',
    session: 'auth', jwt: 'auth', oauth: 'auth', auth_header: 'auth', sso: 'auth',
  }
  if (k === 'dns_resolution') {
    const host = String(details.host || value || '')
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(':')) return 'ip'
    return host.split('.').filter(Boolean).length > 2 ? 'subdomain' : 'domain'
  }
  if (map[k]) return map[k]
  if (k.includes('api')) return 'api'
  if (k.includes('dns')) return 'dns_record'
  if (k.includes('cert')) return 'certificate'
  if (k.includes('email')) return 'email'
  if (k.includes('screenshot')) return 'screenshot'
  if (k.includes('technology')) return 'technology'
  return k || 'asset'
}

export function liveFindingToItem(finding: ReconFinding): ReconItem | null {
  const rawValue = String(finding.value ?? '').trim()
  if (!rawValue) return null
  const details = finding.details && typeof finding.details === 'object' ? finding.details : {}
  const kind = String(finding.kind || finding.type || 'asset').toLowerCase()
  const type = normalizeKindToType(kind, rawValue, details)
  let value = rawValue
  if (kind === 'dns_record') {
    const rtype = String(details.record_type || 'DNS').toUpperCase()
    const host = String(details.host || details.name || '')
    const rval = String(details.value || rawValue)
    value = `${rtype} ${host} ${rval}`.trim()
  } else if (kind === 'asn') {
    value = String(details.asn || rawValue)
  } else if (kind === 'cloud_provider' || kind === 'cdn' || kind === 'storage_endpoint') {
    value = String(details.host || rawValue)
  } else if (kind === 'dns_resolution') {
    value = String(details.host || rawValue)
  }
  const source = String(finding.source || kind || 'recon').trim()
  const confidenceRaw = typeof finding.confidence === 'number' ? finding.confidence : 0.7
  const confidence = confidenceRaw <= 1 ? Math.round(confidenceRaw * 100) : Math.round(confidenceRaw)
  const metadata: Record<string, any> = {
    ...details,
    intel_kind: kind,
    confidence,
    source,
  }
  if (kind === 'cloud_provider' && details.provider && !metadata.cloud) metadata.cloud = details.provider
  if (kind === 'historical_url') metadata.historical = true
  if (finding.summary) metadata.summary = finding.summary
  const time = String(finding.time || new Date().toISOString())
  return {
    value,
    type,
    sources: [`intel:${source}`],
    first_seen: time,
    last_seen: time,
    metadata,
  }
}

export function mergeReconItems(serverItems: any[], liveItems: ReconItem[]): ReconItem[] {
  const merged = new Map<string, ReconItem>()
  const add = (item: ReconItem | null) => {
    if (!item) return
    const key = `${item.type}:${item.value.toLowerCase()}`
    const existing = merged.get(key)
    if (!existing) {
      merged.set(key, {
        ...item,
        sources: [...item.sources],
        metadata: { ...item.metadata },
      })
      return
    }
    for (const src of item.sources) {
      if (src && !existing.sources.includes(src)) existing.sources.push(src)
    }
    if (item.first_seen && (!existing.first_seen || item.first_seen < existing.first_seen)) {
      existing.first_seen = item.first_seen
    }
    if (item.last_seen && (!existing.last_seen || item.last_seen > existing.last_seen)) {
      existing.last_seen = item.last_seen
    }
    for (const [k, v] of Object.entries(item.metadata || {})) {
      if (v === null || v === undefined || v === '' || (Array.isArray(v) && v.length === 0)) continue
      const cur = existing.metadata[k]
      if (Array.isArray(cur)) {
        if (Array.isArray(v)) {
          for (const x of v) {
            if (!cur.some((c: any) => JSON.stringify(c) === JSON.stringify(x))) cur.push(x)
          }
        } else if (!cur.some((c: any) => JSON.stringify(c) === JSON.stringify(v))) {
          cur.push(v)
        }
      } else if (cur && typeof cur === 'object' && v && typeof v === 'object' && !Array.isArray(cur)) {
        existing.metadata[k] = { ...cur, ...v }
      } else if (cur === undefined || cur === null || cur === '' || cur === 0) {
        existing.metadata[k] = v
      }
    }
  }
  for (const raw of serverItems) add(normalizeItem(raw))
  for (const item of liveItems) add(item)
  return Array.from(merged.values())
}

const haystackCache = new WeakMap<ReconItem, string>()
export function itemHaystack(item: ReconItem): string {
  let cached = haystackCache.get(item)
  if (!cached) {
    let meta = ''
    try { meta = JSON.stringify(item.metadata || {}) } catch { meta = '' }
    cached = `${item.value} ${item.type} ${item.sources.join(' ')} ${meta}`.toLowerCase()
    haystackCache.set(item, cached)
  }
  return cached
}

function metaStrings(value: any): string[] {
  if (Array.isArray(value)) {
    return value.flatMap(v => metaStrings(v))
  }
  if (value && typeof value === 'object') {
    const out: string[] = []
    for (const key of ['name', 'title', 'value', 'provider', 'vendor', 'engine']) {
      if (value[key] != null && value[key] !== '') out.push(String(value[key]))
    }
    return out
  }
  if (value == null || value === '') return []
  return [String(value)]
}

export function itemTechnologies(item: ReconItem): string[] {
  const md = item.metadata || {}
  const out: string[] = []
  for (const key of ['technologies', 'tech', 'frameworks', 'framework']) {
    out.push(...metaStrings(md[key]))
  }
  if (item.type === 'technology' && item.value) out.push(item.value)
  if (md.category && out.length) out.push(String(md.category))
  return Array.from(new Set(out.map(v => v.trim()).filter(Boolean)))
}

export function itemFrameworks(item: ReconItem): string[] {
  const md = item.metadata || {}
  const out = [...metaStrings(md.frameworks), ...metaStrings(md.framework)]
  return Array.from(new Set(out.map(v => v.trim()).filter(Boolean)))
}

export function itemAlive(item: ReconItem): 'alive' | 'dead' | 'unknown' {
  const md = item.metadata || {}
  const st = md.status_code ?? md.status
  if (typeof st === 'boolean') return st ? 'alive' : 'dead'
  if (typeof st === 'number') return st >= 100 && st < 400 ? 'alive' : 'dead'
  if (typeof st === 'string') {
    if (/^\d{3}$/.test(st.trim())) {
      const n = Number(st)
      return n >= 100 && n < 400 ? 'alive' : 'dead'
    }
    const low = st.toLowerCase()
    if (['resolved', 'alive', 'open', 'up', 'online'].includes(low)) return 'alive'
    if (['unresolved', 'dead', 'closed', 'down', 'offline', 'timeout'].includes(low)) return 'dead'
  }
  if (md.alive === true) return 'alive'
  if (md.alive === false) return 'dead'
  if (['service', 'url', 'api', 'endpoint', 'form', 'upload'].includes(item.type)) return 'alive'
  return 'unknown'
}

export function itemCloud(item: ReconItem): string {
  const md = item.metadata || {}
  return String(md.cloud || md.provider || md.cdn || md.storage_provider || '').trim()
}

export function itemASN(item: ReconItem): string {
  const md = item.metadata || {}
  if (md.asn) return String(md.asn)
  if (/^AS\d+$/i.test(item.value.trim())) return item.value.trim()
  return ''
}

export function itemIssuer(item: ReconItem): string {
  return String((item.metadata || {}).issuer || '').trim()
}

export function itemRecordType(item: ReconItem): string {
  const md = item.metadata || {}
  return String(md.record_type || (item.type === 'dns_record' ? item.value.split(' ')[0] : '') || '').toUpperCase()
}

export function itemStatusCode(item: ReconItem): string {
  const md = item.metadata || {}
  const st = md.status_code ?? md.status
  if (st == null || st === '') return ''
  if (typeof st === 'number' || /^\d+$/.test(String(st))) return String(st)
  return ''
}

export function itemSeverity(item: ReconItem): string {
  const md = item.metadata || {}
  return String(md.severity || md.risk_level || '').trim().toUpperCase()
}

export function itemServer(item: ReconItem): string {
  return String((item.metadata || {}).server || '').trim()
}

export function itemConfidence(item: ReconItem): number {
  const raw = (item.metadata || {}).confidence
  const n = Number(raw)
  if (!Number.isFinite(n)) return 0
  return n > 1 ? n / 100 : n
}

export function itemIpVersion(item: ReconItem): string {
  const md = item.metadata || {}
  const addrs = Array.isArray(md.addresses) ? md.addresses : []
  for (const a of addrs) {
    if (a && typeof a === 'object' && a.family) {
      if (String(a.family).toLowerCase() === 'ipv6') return 'ipv6'
      if (String(a.family).toLowerCase() === 'ipv4') return 'ipv4'
    }
    if (a && typeof a === 'object' && a.ip && String(a.ip).includes(':')) return 'ipv6'
  }
  const ips = Array.isArray(md.ips) ? md.ips : []
  for (const ip of ips) {
    if (String(ip).includes(':')) return 'ipv6'
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(String(ip))) return 'ipv4'
  }
  if (item.value.includes(':')) return 'ipv6'
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(item.value)) return 'ipv4'
  return ''
}

export function itemTags(item: ReconItem): string[] {
  const md = item.metadata || {}
  const tags = [...metaStrings(md.tags), ...metaStrings(md.intel_kind)]
  return Array.from(new Set(tags.map(v => v.trim()).filter(Boolean)))
}

export function itemTimestamp(item: ReconItem): string {
  return String(item.last_seen || item.first_seen || (item.metadata || {}).time || '')
}

export function itemMatchesFilters(item: ReconItem, filters: GlobalFilters, nowMs: number = Date.now()): boolean {
  const md = item.metadata || {}
  const sourcesLow = item.sources.map(s => s.toLowerCase())
  if (filters.engine) {
    const eng = filters.engine.toLowerCase()
    const metaEngine = String(md.engine || '').toLowerCase()
    if (metaEngine !== eng && !sourcesLow.some(s => s === eng || s.includes(eng))) return false
  }
  if (filters.source) {
    const src = filters.source.toLowerCase()
    if (!sourcesLow.some(s => s === src || s.includes(src))) return false
  }
  if (filters.type && item.type !== filters.type.toLowerCase()) return false
  if (filters.alive && itemAlive(item) !== filters.alive) return false
  if (filters.technology) {
    const need = filters.technology.toLowerCase()
    if (!itemTechnologies(item).some(t => t.toLowerCase().includes(need))) return false
  }
  if (filters.framework) {
    const need = filters.framework.toLowerCase()
    if (!itemFrameworks(item).some(t => t.toLowerCase().includes(need))) return false
  }
  if (filters.server) {
    const need = filters.server.toLowerCase()
    if (!itemServer(item).toLowerCase().includes(need)) return false
  }
  if (filters.cloud) {
    const need = filters.cloud.toLowerCase()
    if (!itemCloud(item).toLowerCase().includes(need)) return false
  }
  if (filters.asn) {
    const need = filters.asn.toLowerCase()
    if (!itemASN(item).toLowerCase().includes(need)) return false
  }
  if (filters.ipVersion && itemIpVersion(item) !== filters.ipVersion) return false
  if (filters.issuer) {
    const need = filters.issuer.toLowerCase()
    if (!itemIssuer(item).toLowerCase().includes(need)) return false
  }
  if (filters.dnsRecord && itemRecordType(item) !== filters.dnsRecord.toUpperCase()) return false
  if (filters.statusCode && itemStatusCode(item) !== filters.statusCode) return false
  if (filters.severity && itemSeverity(item) !== filters.severity.toUpperCase()) return false
  if (filters.tag) {
    const need = filters.tag.toLowerCase()
    if (!itemTags(item).some(t => t.toLowerCase().includes(need))) return false
  }
  if (filters.scanTime) {
    const ts = Date.parse(itemTimestamp(item))
    if (!Number.isFinite(ts)) return false
    const spans: Record<string, number> = {
      '1h': 3600_000, '24h': 86400_000, '7d': 7 * 86400_000, '30d': 30 * 86400_000,
    }
    const span = spans[filters.scanTime]
    if (span && nowMs - ts > span) return false
  }
  if (filters.confidence) {
    const conf = itemConfidence(item)
    if (filters.confidence === 'high' && conf < 0.8) return false
    if (filters.confidence === 'medium' && (conf < 0.5 || conf >= 0.8)) return false
    if (filters.confidence === 'low' && conf >= 0.5) return false
  }
  return true
}

export function itemMatchesSearch(item: ReconItem, query: string): boolean {
  const tokens = query.trim().toLowerCase().split(/\s+/).filter(Boolean)
  if (!tokens.length) return true
  const hay = itemHaystack(item)
  return tokens.every(t => hay.includes(t))
}

export function filterReconItems(items: ReconItem[], search: string, filters: GlobalFilters, nowMs: number = Date.now()): ReconItem[] {
  return items.filter(item => itemMatchesSearch(item, search) && itemMatchesFilters(item, filters, nowMs))
}

function uniqueSorted(values: string[]): string[] {
  return Array.from(new Set(values.map(v => v.trim()).filter(Boolean))).sort((a, b) => a.localeCompare(b))
}

export function buildFilterOptions(items: ReconItem[]) {
  const types: string[] = []
  const engines: string[] = []
  const sources: string[] = []
  const technologies: string[] = []
  const frameworks: string[] = []
  const servers: string[] = []
  const clouds: string[] = []
  const asns: string[] = []
  const issuers: string[] = []
  const dnsRecords: string[] = []
  const statusCodes: string[] = []
  const severities: string[] = []
  const tags: string[] = []
  for (const item of items) {
    types.push(item.type)
    engines.push(String((item.metadata || {}).engine || ''))
    sources.push(...item.sources)
    technologies.push(...itemTechnologies(item))
    frameworks.push(...itemFrameworks(item))
    servers.push(itemServer(item))
    clouds.push(itemCloud(item))
    asns.push(itemASN(item))
    issuers.push(itemIssuer(item))
    dnsRecords.push(itemRecordType(item))
    statusCodes.push(itemStatusCode(item))
    severities.push(itemSeverity(item))
    tags.push(...itemTags(item))
  }
  return {
    type: uniqueSorted(types),
    engine: uniqueSorted(engines),
    source: uniqueSorted(sources),
    technology: uniqueSorted(technologies).slice(0, 200),
    framework: uniqueSorted(frameworks).slice(0, 200),
    server: uniqueSorted(servers),
    cloud: uniqueSorted(clouds),
    asn: uniqueSorted(asns),
    issuer: uniqueSorted(issuers).slice(0, 200),
    dnsRecord: uniqueSorted(dnsRecords),
    statusCode: uniqueSorted(statusCodes),
    severity: uniqueSorted(severities),
    tag: uniqueSorted(tags).slice(0, 200),
  }
}

export interface SectionDef {
  id: string
  title: string
  subtitle: string
  capabilityIds: string[]
  match: (item: ReconItem) => boolean
  emptyHint: string
  defaultOpen?: boolean
}

const has = (v: any): boolean => {
  if (v == null) return false
  if (Array.isArray(v)) return v.length > 0
  if (typeof v === 'object') return Object.keys(v).length > 0
  return String(v).trim() !== ''
}

function hasAnyMeta(item: ReconItem, keys: string[]): boolean {
  const md = item.metadata || {}
  return keys.some(k => has(md[k]))
}

function blobOf(item: ReconItem): string {
  return itemHaystack(item)
}

function typeIn(item: ReconItem, types: string[]): boolean {
  return types.includes(item.type)
}

const WEB_TYPES = ['url', 'endpoint', 'api', 'form', 'parameter', 'javascript', 'content', 'upload']

export const WORKSPACE_SECTIONS: SectionDef[] = [
  {
    id: 'asset-discovery',
    title: 'Asset Discovery',
    subtitle: 'Domains, subdomains, URLs, endpoints, APIs, parameters, forms, JavaScript, files and exposed paths.',
    capabilityIds: ['active-subdomain-discovery', 'service-discovery', 'content-discovery', 'application-mapping', 'api-discovery', 'javascript-discovery'],
    match: (item) => typeIn(item, ['domain', 'subdomain', 'hostname', 'url', 'endpoint', 'api', 'parameter', 'form', 'upload', 'javascript', 'download', 'auth', 'content'])
      || /robots\.txt|sitemap|\.git\b|backup|\.env/.test(blobOf(item)),
    emptyHint: 'No assets discovered yet. Run Passive Discovery, Active Subdomain Discovery, Service Discovery or Content Discovery.',
    defaultOpen: true,
  },
  {
    id: 'network-discovery',
    title: 'Network Discovery',
    subtitle: 'IPs, CIDRs, ASNs, netblocks, live hosts, ports, services, banners, protocols, reachability and TCP/UDP services.',
    capabilityIds: ['network-discovery', 'service-discovery', 'dns-resolution'],
    match: (item) => typeIn(item, ['ip', 'port', 'asn', 'cidr', 'netblock', 'service'])
      || (typeIn(item, ['hostname', 'domain', 'subdomain']) && hasAnyMeta(item, ['ips', 'addresses', 'ports', 'services', 'protocol', 'banner', 'response_time_ms', 'status']) && itemAlive(item) !== 'unknown'),
    emptyHint: 'No network assets yet. Run Network Discovery, Service Discovery or DNS Resolution.',
  },
  {
    id: 'dns-intelligence',
    title: 'DNS Intelligence',
    subtitle: 'A, AAAA, MX, TXT, NS, SOA, PTR, CNAME, SRV, CAA, DNSSEC, resolver results, wildcard and authoritative data.',
    capabilityIds: ['dns-enumeration', 'dns-resolution', 'domain-intelligence'],
    match: (item) => typeIn(item, ['dns_record', 'dns_resolution', 'hostname'])
      || hasAnyMeta(item, ['record_type', 'ips', 'addresses', 'ttl', 'nameservers', 'resolver', 'spf', 'dkim', 'dmarc']),
    emptyHint: 'No DNS records yet. Run DNS Enumeration or DNS Resolution.',
  },
  {
    id: 'web-discovery',
    title: 'Web Discovery & Crawling',
    subtitle: 'Crawled pages, hidden paths, recursive crawling, JavaScript crawling, API crawling, GraphQL, parameters and content discovery.',
    capabilityIds: ['application-mapping', 'content-discovery', 'api-discovery', 'parameter-discovery', 'javascript-discovery'],
    match: (item) => typeIn(item, WEB_TYPES) || /crawl|route|endpoint|graphql|swagger|openapi|robots\.txt|sitemap/.test(blobOf(item)),
    emptyHint: 'No crawl or web discovery data yet. Run Application Mapping, Content Discovery, API Discovery or JavaScript Discovery.',
  },
  {
    id: 'technology-intelligence',
    title: 'Technology Intelligence',
    subtitle: 'Web servers, languages, frameworks, CMS, frontend/backend stacks, databases, proxies, WAF, CDN, analytics and libraries.',
    capabilityIds: ['technology-detection'],
    match: (item) => item.type === 'technology' || itemTechnologies(item).length > 0,
    emptyHint: 'No technologies detected yet. Run Technology Detection or Service Discovery.',
  },
  {
    id: 'fingerprinting',
    title: 'Fingerprinting',
    subtitle: 'Wappalyzer/WhatWeb matches, HTTP headers, favicon hashes, server banners, TLS fingerprints, certificates, product versions and OS.',
    capabilityIds: ['technology-detection', 'service-discovery', 'tls-analysis', 'security-configuration'],
    match: (item) => typeIn(item, ['technology', 'service', 'certificate', 'tls', 'tls_finding', 'security'])
      || hasAnyMeta(item, ['headers', 'server', 'favicon', 'sha256', 'product_version', 'banner', 'signature_algorithm', 'title']),
    emptyHint: 'No fingerprints yet. Run Technology Detection, Service Discovery, TLS Analysis or Security Configuration.',
  },
  {
    id: 'infrastructure-intelligence',
    title: 'Infrastructure Intelligence',
    subtitle: 'Hosting and cloud providers, geolocation, organizations, autonomous systems, IP ownership, certificates and virtual hosting.',
    capabilityIds: ['cloud-infrastructure', 'network-discovery', 'domain-intelligence'],
    match: (item) => typeIn(item, ['ip', 'asn', 'cloud', 'service'])
      || hasAnyMeta(item, ['asn', 'org', 'organization', 'cloud', 'cdn', 'provider', 'ports', 'services', 'geo', 'country']),
    emptyHint: 'No infrastructure data yet. Run Cloud & Infrastructure, Network Discovery or Domain Intelligence.',
  },
  {
    id: 'certificate-intelligence',
    title: 'Certificate Intelligence',
    subtitle: 'CT logs, SSL/TLS certificates, SANs, issuers, expiration, historical certificates and trust chains.',
    capabilityIds: ['certificate-intelligence', 'tls-analysis'],
    match: (item) => typeIn(item, ['certificate', 'wildcard_certificate'])
      || hasAnyMeta(item, ['issuer', 'sans', 'not_after', 'not_before', 'chain_length', 'signature_algorithm']),
    emptyHint: 'No certificates yet. Run Certificate Intelligence or TLS Analysis.',
  },
  {
    id: 'email-intelligence',
    title: 'Email Intelligence',
    subtitle: 'Harvested emails, public contacts, MX providers, SPF, DKIM, DMARC, breach signals and email relationships.',
    capabilityIds: ['email-intelligence', 'dns-enumeration'],
    match: (item) => item.type === 'email' || hasAnyMeta(item, ['email', 'spf', 'dkim', 'dmarc', 'mx', 'email_infrastructure'])
      || /email|mailto|breach|leak/.test(blobOf(item)),
    emptyHint: 'No email intelligence yet. Run Email Intelligence or DNS Enumeration.',
  },
  {
    id: 'domain-metadata',
    title: 'Domain Metadata',
    subtitle: 'WHOIS, RDAP, registrar, creation and expiry dates, DNS provider, registrant, contacts, nameservers and abuse contacts.',
    capabilityIds: ['domain-intelligence'],
    match: (item) => (typeIn(item, ['domain', 'subdomain']) && hasAnyMeta(item, ['registrar', 'registration_date', 'expiration_date', 'last_changed', 'nameservers', 'registrant', 'abuse_email', 'whois_fallback', 'asn', 'organization']))
      || hasAnyMeta(item, ['registrar', 'registration_date', 'expiration_date', 'whois_fallback']),
    emptyHint: 'No domain metadata yet. Run Domain Intelligence for WHOIS/RDAP registration data.',
  },
  {
    id: 'historical-intelligence',
    title: 'Historical Intelligence',
    subtitle: 'Historical DNS and IPs, archived URLs, Wayback history, certificate history, previous technologies, hosting and ownership changes.',
    capabilityIds: ['historical-data'],
    match: (item) => has(item.metadata?.historical) || typeIn(item, ['historical_url'])
      || item.sources.some(s => /historical|gau|wayback/i.test(s))
      || String(item.metadata?.intel_kind || '').toLowerCase() === 'historical_url',
    emptyHint: 'No historical data yet. Run Historical Data to collect archived URLs and historical subdomains.',
  },
  {
    id: 'cloud-intelligence',
    title: 'Cloud Intelligence',
    subtitle: 'S3 buckets, Azure Blob, Google Cloud Storage, Firebase, CloudFront, Azure resources, cloud assets and storage exposure.',
    capabilityIds: ['cloud-infrastructure'],
    match: (item) => typeIn(item, ['cloud', 'bucket', 'storage', 'storage_endpoint'])
      || hasAnyMeta(item, ['cloud', 'provider', 'cdn', 'storage_endpoint', 'bucket', 's3']),
    emptyHint: 'No cloud assets yet. Run Cloud & Infrastructure to identify cloud providers, CDN and storage endpoints.',
  },
  {
    id: 'source-code-intelligence',
    title: 'Source Code & Repository Intelligence',
    subtitle: 'Git repositories, exposed .git, GitHub/GitLab/Bitbucket references, package manifests, secrets, commits and developer artifacts.',
    capabilityIds: ['javascript-discovery', 'content-discovery'],
    match: (item) => /\.git\b|github\.com|gitlab|bitbucket|package\.json|package-lock|composer\.(json|lock)|requirements\.txt|dockerfile|\.env\b|secret|api[_-]?key|commit|repository|source[_-]?code/.test(blobOf(item))
      || hasAnyMeta(item, ['repository', 'repo', 'source_code', 'commit']),
    emptyHint: 'No repository or source-code observations yet. Run JavaScript Discovery and Content Discovery, or add repository URLs as targets.',
  },
  {
    id: 'osint-intelligence',
    title: 'OSINT Intelligence',
    subtitle: 'Search engine discoveries, public documents, metadata, paste sites, code search, social references, company assets and leaked information.',
    capabilityIds: ['email-intelligence', 'domain-intelligence', 'historical-data'],
    match: (item) => /osint|pastebin|paste\.|linkedin|twitter|x\.com|facebook|instagram|social|public document|\.pdf\b|\.docx?\b|breach|leak|employee/.test(blobOf(item))
      || hasAnyMeta(item, ['osint', 'paste', 'social', 'document']),
    emptyHint: 'No OSINT records yet. Run Email Intelligence, Domain Intelligence or Historical Data.',
  },
  {
    id: 'external-intelligence',
    title: 'External Intelligence',
    subtitle: 'Shodan, Censys, FOFA, ZoomEye, VirusTotal, SecurityTrails, AlienVault OTX, URLScan and BuiltWith enrichment.',
    capabilityIds: ['domain-intelligence', 'technology-detection'],
    match: (item) => /shodan|censys|fofa|zoomeye|virustotal|securitytrails|alienvault|\botx\b|urlscan|builtwith/.test(blobOf(item))
      || hasAnyMeta(item, ['shodan', 'censys', 'virustotal', 'securitytrails', 'urlscan', 'builtwith']),
    emptyHint: 'No external enrichment records yet. Configure providers in Integrations, then enrich assets from Domain Intelligence or Technology Detection.',
  },
  {
    id: 'attack-surface',
    title: 'Attack Surface Mapping',
    subtitle: 'Internet-facing assets, exposed applications, third-party services, ownership, relationships, trust boundaries and attack paths.',
    capabilityIds: ['service-discovery', 'api-discovery', 'cloud-infrastructure', 'certificate-intelligence'],
    match: (item) => typeIn(item, ['service', 'url', 'api', 'endpoint', 'cloud', 'auth', 'form', 'upload', 'parameter', 'screenshot'])
      || itemAlive(item) === 'alive' || hasAnyMeta(item, ['ports', 'services', 'status', 'tls']),
    emptyHint: 'No attack surface data yet. Run Service Discovery, API Discovery and Certificate Intelligence.',
  },
  {
    id: 'visual-recon',
    title: 'Visual Reconnaissance',
    subtitle: 'HTTP screenshots, page titles, visual clustering, favicon gallery, login page detection and screenshot history.',
    capabilityIds: ['screenshot-collection'],
    match: (item) => typeIn(item, ['screenshot', 'favicon']) || hasAnyMeta(item, ['screenshot']) || /\.(png|jpe?g|webp|gif|ico)(\?|$)/i.test(item.value),
    emptyHint: 'No screenshots or visual assets yet. Run Screenshot Collection.',
  },
  {
    id: 'net-ip-discovery',
    title: 'IP Discovery',
    subtitle: 'IPv4, IPv6, public, private, ranges, netblocks and CIDRs.',
    capabilityIds: ['network-discovery', 'dns-resolution'],
    match: (item) => typeIn(item, ['ip', 'cidr', 'netblock']) || hasAnyMeta(item, ['ips', 'addresses']),
    emptyHint: 'No IP assets yet. Run Network Discovery or DNS Resolution.',
  },
  {
    id: 'net-live-hosts',
    title: 'Live Host Discovery',
    subtitle: 'Responsive hosts via ICMP, ARP, TCP and UDP discovery with host status.',
    capabilityIds: ['network-discovery', 'service-discovery'],
    match: (item) => itemAlive(item) === 'alive' && (typeIn(item, ['hostname', 'domain', 'subdomain', 'ip', 'service', 'url']) || hasAnyMeta(item, ['status', 'response_time_ms'])),
    emptyHint: 'No live hosts yet. Run Network Discovery or Service Discovery.',
  },
  {
    id: 'net-port-discovery',
    title: 'Port Discovery',
    subtitle: 'TCP and UDP ports, port states and port statistics.',
    capabilityIds: ['network-discovery', 'service-discovery', 'udp-port-discovery'],
    match: (item) => typeIn(item, ['port', 'service']) || hasAnyMeta(item, ['ports', 'port']),
    emptyHint: 'No port data yet. Run Network Discovery.',
  },
  {
    id: 'net-service-discovery',
    title: 'Service Discovery',
    subtitle: 'Service names, versions, banners, fingerprints and protocols.',
    capabilityIds: ['network-discovery', 'service-discovery', 'version-detection'],
    match: (item) => typeIn(item, ['service']) || hasAnyMeta(item, ['services', 'protocol', 'banner', 'product_version']),
    emptyHint: 'No services yet. Run Network Discovery or Service Discovery.',
  },
  {
    id: 'net-banner-grabbing',
    title: 'Banner Grabbing',
    subtitle: 'HTTP, HTTPS, SSH, FTP, SMTP, POP3, IMAP, DNS, SNMP, LDAP, SMB, RDP and database banners.',
    capabilityIds: ['network-discovery', 'service-discovery', 'banner-grabbing'],
    match: (item) => hasAnyMeta(item, ['banner', 'banners']) || /banner/i.test(blobOf(item)),
    emptyHint: 'No banners yet. Run Network Discovery with banner collection enabled.',
  },
  {
    id: 'net-protocol-analysis',
    title: 'Protocol Analysis',
    subtitle: 'HTTP, HTTPS, DNS, SSH, FTP, SMTP, SMB, RDP, LDAP, SNMP, NTP, MQTT, SIP and RPC.',
    capabilityIds: ['network-discovery', 'service-discovery', 'tls-analysis', 'protocol-detection'],
    match: (item) => hasAnyMeta(item, ['protocol', 'protocols']) || typeIn(item, ['service', 'tls', 'tls_finding']),
    emptyHint: 'No protocol data yet. Run Network Discovery or Service Discovery.',
  },
  {
    id: 'net-os-detection',
    title: 'OS Detection',
    subtitle: 'Operating systems, OS versions, device types, TTL values and TCP/IP stack hints.',
    capabilityIds: ['os-detection', 'network-discovery', 'service-discovery'],
    match: (item) => hasAnyMeta(item, ['os', 'os_family', 'os_version', 'operating_system', 'tcp_fingerprint', 'device_type'])
      || /operating system|os detection|os match/i.test(blobOf(item)),
    emptyHint: 'No OS data yet. Run Network Discovery with OS detection enabled.',
  },
  {
    id: 'net-infrastructure',
    title: 'Infrastructure',
    subtitle: 'ASN, organizations, hosting provider, cloud provider, reverse DNS, ownership, regions and geolocation.',
    capabilityIds: ['cloud-infrastructure', 'network-discovery', 'domain-intelligence'],
    match: (item) => typeIn(item, ['asn', 'cloud']) || hasAnyMeta(item, ['asn', 'org', 'organization', 'cloud', 'cdn', 'provider', 'geo', 'country', 'region', 'reverse_dns']),
    emptyHint: 'No infrastructure data yet. Run Cloud & Infrastructure or Network Discovery.',
  },
  {
    id: 'net-reverse-dns',
    title: 'Reverse DNS',
    subtitle: 'PTR records, hostnames for IPs, forward-confirmed reverse DNS and shared hosting names.',
    capabilityIds: ['reverse-dns', 'dns-resolution', 'network-discovery'],
    match: (item) => hasAnyMeta(item, ['reverse_dns', 'ptr', 'rdns'])
      || (typeIn(item, ['dns_record']) && /(^|\s)PTR(\s|$)/i.test(item.value))
      || /reverse dns|ptr record|rdns/i.test(blobOf(item)),
    emptyHint: 'No reverse DNS data yet. Run DNS Resolution or Network Discovery.',
  },
  {
    id: 'net-routing',
    title: 'Routing / Traceroute',
    subtitle: 'Traceroute hops, routing paths, AS paths, TTL values and network distance.',
    capabilityIds: ['routing-traceroute', 'network-discovery'],
    match: (item) => typeIn(item, ['route', 'hop', 'traceroute'])
      || hasAnyMeta(item, ['hops', 'hop', 'traceroute', 'route', 'routing', 'as_path'])
      || /traceroute|tracepath|\bhops?\b|as[ _-]?path/i.test(blobOf(item)),
    emptyHint: 'No routing data yet. Run Routing / Traceroute.',
  },
  {
    id: 'net-tls',
    title: 'TLS / SSL',
    subtitle: 'Certificates, protocols, cipher suites, ALPN, OCSP, chains, expiration and SANs.',
    capabilityIds: ['certificate-intelligence', 'tls-analysis'],
    match: (item) => typeIn(item, ['certificate', 'tls', 'tls_finding', 'wildcard_certificate']) || hasAnyMeta(item, ['issuer', 'sans', 'not_after', 'not_before', 'cipher', 'signature_algorithm', 'chain_length']),
    emptyHint: 'No TLS data yet. Run TLS Analysis or Certificate Intelligence.',
  },
  {
    id: 'net-certificate-enumeration',
    title: 'Certificate Enumeration',
    subtitle: 'Certificate subjects, SANs, issuers, serial numbers, key types, expiration and chains.',
    capabilityIds: ['certificate-enumeration', 'certificate-intelligence', 'tls-analysis'],
    match: (item) => typeIn(item, ['certificate', 'wildcard_certificate'])
      || hasAnyMeta(item, ['issuer', 'sans', 'subject', 'serial', 'not_after', 'not_before', 'chain_length', 'signature_algorithm']),
    emptyHint: 'No certificates yet. Run TLS Analysis or Certificate Intelligence.',
  },
  {
    id: 'net-http-enumeration',
    title: 'HTTP Service Enumeration',
    subtitle: 'HTTP and HTTPS services, status codes, page titles, headers, servers and web technologies.',
    capabilityIds: ['http-service-enumeration', 'service-discovery', 'technology-detection'],
    match: (item) => hasAnyMeta(item, ['http_status', 'webserver', 'headers', 'title', 'content_type', 'scheme'])
      || (typeIn(item, ['service', 'url', 'endpoint', 'hostname', 'domain', 'subdomain']) && hasAnyMeta(item, ['status_code', 'status', 'server', 'technologies'])),
    emptyHint: 'No HTTP services yet. Run Service Discovery or Technology Detection.',
  },
  {
    id: 'net-topology',
    title: 'Network Topology',
    subtitle: 'Relationships, parent networks, connected hosts, shared infrastructure, certificates and IPs.',
    capabilityIds: ['network-discovery', 'service-discovery'],
    match: (item) => (typeIn(item, ['domain', 'subdomain', 'ip', 'service']) && hasAnyMeta(item, ['ips', 'addresses', 'ports', 'services'])) || /shared|topology/i.test(blobOf(item)),
    emptyHint: 'No topology data yet. Run Network Discovery.',
  },
  {
    id: 'net-response-analysis',
    title: 'Response Analysis',
    subtitle: 'RTT, latency, packet loss, timeouts, availability and response consistency.',
    capabilityIds: ['network-discovery', 'service-discovery', 'latency-analysis'],
    match: (item) => hasAnyMeta(item, ['response_time_ms', 'rtt', 'latency', 'timeout', 'status_code', 'status', 'availability']),
    emptyHint: 'No response data yet. Run Network Discovery or Service Discovery.',
  },
  {
    id: 'net-virtual-hosts',
    title: 'Virtual Hosts',
    subtitle: 'Virtual host discovery, name-based hosts and host-header results.',
    capabilityIds: ['service-discovery', 'content-discovery', 'vhost-discovery'],
    match: (item) => /vhost|virtual host|host-header|host_header/i.test(blobOf(item)) || hasAnyMeta(item, ['vhost', 'virtual_host', 'host_header']),
    emptyHint: 'No virtual hosts yet. Run Service Discovery or Content Discovery.',
  },
  {
    id: 'net-fingerprints',
    title: 'Network Fingerprints',
    subtitle: 'Operating systems, TCP/IP fingerprints, service and device fingerprints.',
    capabilityIds: ['network-discovery', 'technology-detection', 'network-fingerprinting', 'service-fingerprinting'],
    match: (item) => hasAnyMeta(item, ['os', 'operating_system', 'fingerprint', 'tcp_fingerprint', 'device', 'product_version']) || /fingerprint|operating system/i.test(blobOf(item)),
    emptyHint: 'No fingerprints yet. Run Network Discovery or Technology Detection.',
  },
  {
    id: 'net-screenshots',
    title: 'Screenshots',
    subtitle: 'HTTP and HTTPS services, remote desktop previews and web interfaces.',
    capabilityIds: ['screenshot-collection', 'service-discovery'],
    match: (item) => typeIn(item, ['screenshot', 'favicon']) || hasAnyMeta(item, ['screenshot']),
    emptyHint: 'No screenshots yet. Run Screenshot Collection.',
  },
  {
    id: 'net-historical',
    title: 'Historical Network Data',
    subtitle: 'Previous IPs, ports, services, certificates, historical infrastructure and passive data.',
    capabilityIds: ['historical-data', 'network-discovery', 'passive-network-intelligence'],
    match: (item) => has(item.metadata?.historical) || item.sources.some(s => /historical|gau|wayback/i.test(s)) || String(item.metadata?.intel_kind || '').toLowerCase() === 'historical_url',
    emptyHint: 'No historical network data yet. Run Historical Data.',
  },
  {
    id: 'net-service-enumeration',
    title: 'SMB / SNMP / LDAP / RPC / DB / Remote Access Enumeration',
    subtitle: 'SMB shares and users, SNMP OIDs, LDAP entries, RPC endpoints, database services, SSH, RDP, VNC and WinRM.',
    capabilityIds: ['smb-enumeration', 'snmp-enumeration', 'ldap-enumeration', 'rpc-enumeration', 'database-enumeration', 'remote-access-enumeration', 'service-discovery'],
    match: (item) => typeIn(item, ['share', 'smb_share', 'snmp', 'ldap_entry', 'rpc_service', 'database'])
      || hasAnyMeta(item, ['smb', 'snmp', 'ldap', 'rpc', 'database', 'rdp', 'ssh', 'vnc', 'winrm', 'remote_access', 'shares'])
      || /\bsmb\b|\bsnmp\b|\bldap\b|\brpc\b|\brdp\b|\bmysql\b|\bpostgres|\bmssql\b|\bredis\b|\bmongodb\b|\bwinrm\b|\bvnc\b/i.test(blobOf(item)),
    emptyHint: 'No service enumeration data yet. Run Network Discovery or Service Discovery.',
  },
  {
    id: 'net-statistics',
    title: 'Statistics',
    subtitle: 'Total hosts, live hosts, open ports, services, protocol, cloud and ASN distribution.',
    capabilityIds: ['network-discovery', 'service-discovery'],
    match: (item) => typeIn(item, ['ip', 'port', 'asn', 'cidr', 'netblock', 'service', 'hostname', 'domain', 'subdomain']) || hasAnyMeta(item, ['ips', 'addresses', 'ports', 'services', 'protocol', 'asn', 'cloud']),
    emptyHint: 'No network statistics yet. Run Network Discovery.',
  },
]

export const SPECIAL_SECTIONS = [
  { id: 'overview', title: 'Overview & Analytics', subtitle: 'Attack surface overview, live distribution charts and discovery trends.' },
  { id: 'correlation', title: 'Recon Correlation & Relationships', subtitle: 'Interactive graph linking domains, IPs, certificates, technologies, organizations, cloud assets, emails and repositories.' },
  { id: 'timeline', title: 'Recon Timeline', subtitle: 'When assets were first and last seen, changes, scan history and engine execution history.' },
  { id: 'analytics', title: 'Recon Analytics', subtitle: 'Asset growth, technology, cloud, port and service distribution, scan coverage, engine contribution and discovery heatmap.' },
]

export function sectionItems(items: ReconItem[], def: SectionDef): ReconItem[] {
  return items.filter(def.match)
}

export function formatCount(n: number): string {
  if (!Number.isFinite(n)) return '0'
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`
  if (n >= 10_000) return `${(n / 1000).toFixed(1)}k`
  return n.toLocaleString()
}

export function formatTime(value: string | undefined | null): string {
  if (!value) return '—'
  const ts = Date.parse(value)
  if (!Number.isFinite(ts)) return String(value)
  try {
    return new Date(ts).toLocaleString()
  } catch {
    return String(value)
  }
}

export function capabilityLabel(caps: ReconCapability[], id: string): string {
  if (id === 'passive-subdomain-discovery') return 'Passive Subdomain Discovery'
  return caps.find(c => c.id === id)?.label || id
}

export { RUN_KIND_TO_CAP, _RUN_KIND_TO_CAP, RUN_KIND_TO_CAPABILITY, RUN_KIND_TO_CAPABILITY_MAP, capForRunKind } from '../utils/reconRunKindMap'
