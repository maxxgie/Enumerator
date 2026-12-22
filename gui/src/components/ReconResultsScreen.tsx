import { useState, useEffect, useCallback } from 'react'
import { useNavigate } from 'react-router-dom'
import { useApi } from '../hooks/useApi'
import { useNotifyStore } from '../store/notifyStore'
import { useAppStore } from '../store/appStore'
import { PageHeader } from './PageHeader'
import { Panel } from './Panel'
import { DataTable } from './DataTable'

type ReconResultRow = Record<string, unknown>

type ViewKind = 'all' | 'domains' | 'subdomains' | 'dns' | 'live-hosts' | 'technologies' | 'headers' | 'tls' | 'cloud' | 'tls-info' | 'asn' | 'ports'

const VIEW_KINDS: ViewKind[] = [
  'all', 'domains', 'subdomains', 'dns', 'live-hosts', 'technologies', 'headers', 'tls', 'cloud', 'tls-info', 'asn', 'ports',
]

const VIEW_LABELS: Record<ViewKind, string> = {
  all: 'All Results',
  domains: 'Domains',
  subdomains: 'Subdomains',
  dns: 'DNS Records',
  'live-hosts': 'Live Hosts',
  technologies: 'Technologies',
  headers: 'HTTP Headers',
  tls: 'TLS Information',
  cloud: 'Cloud/CDN',
  'tls-info': 'TLS Hosts',
  asn: 'ASN Mapping',
  ports: 'Open Ports',
}

const COLUMN_DEFS: Record<ViewKind, { key: string; label: string }[]> = {
  all: [
    { key: 'asset_value', label: 'Asset' },
    { key: 'source_engine', label: 'Source' },
    { key: 'kind', label: 'Type' },
    { key: 'confidence', label: 'Confidence' },
    { key: 'timestamp', label: 'First Seen' },
  ],
  domains: [
    { key: 'asset_value', label: 'Domain' },
    { key: 'source_engine', label: 'Source Engine' },
    { key: 'confidence', label: 'Confidence' },
    { key: 'timestamp', label: 'Discovery Time' },
  ],
  subdomains: [
    { key: 'asset_value', label: 'Subdomain' },
    { key: 'source_engine', label: 'Source Engine' },
    { key: 'confidence', label: 'Confidence' },
    { key: 'timestamp', label: 'First Seen' },
  ],
  dns: [
    { key: 'hostname', label: 'Hostname' },
    { key: 'record_type', label: 'Record Type' },
    { key: 'value', label: 'Value' },
    { key: 'ip', label: 'IP Address' },
    { key: 'confidence', label: 'Confidence' },
  ],
  'live-hosts': [
    { key: 'url', label: 'URL' },
    { key: 'host', label: 'Host' },
    { key: 'protocol', label: 'Protocol' },
    { key: 'status_code', label: 'Status' },
    { key: 'html_title', label: 'Title' },
    { key: 'response_time', label: 'Time (ms)' },
    { key: 'ip', label: 'IP Address' },
    { key: 'port', label: 'Port' },
  ],
  technologies: [
    { key: 'asset_value', label: 'Asset' },
    { key: 'technology', label: 'Technology' },
    { key: 'version', label: 'Version' },
    { key: 'source_engine', label: 'Source' },
    { key: 'confidence', label: 'Confidence' },
  ],
  headers: [
    { key: 'url', label: 'URL' },
    { key: 'header', label: 'Header' },
    { key: 'value', label: 'Value' },
    { key: 'source_engine', label: 'Source' },
  ],
  tls: [
    { key: 'url', label: 'URL' },
    { key: 'host', label: 'Host' },
    { key: 'tls_version', label: 'TLS Version' },
    { key: 'cipher_suite', label: 'Cipher' },
    { key: 'tls_subject', label: 'Subject' },
    { key: 'tls_issuer', label: 'Issuer' },
    { key: 'tls_expiration', label: 'Expiration' },
  ],
  cloud: [
    { key: 'asset_value', label: 'Asset' },
    { key: 'ip', label: 'IP Address' },
    { key: 'cloud', label: 'Cloud/CDN' },
    { key: 'source_engine', label: 'Source' },
    { key: 'confidence', label: 'Confidence' },
  ],
  'tls-info': [
    { key: 'asset_value', label: 'Host' },
    { key: 'port', label: 'Port' },
    { key: 'protocol', label: 'Protocol' },
    { key: 'source_engine', label: 'Source' },
    { key: 'confidence', label: 'Confidence' },
  ],
  asn: [
    { key: 'asset_value', label: 'Asset' },
    { key: 'ip', label: 'IP Address' },
    { key: 'asn', label: 'ASN' },
    { key: 'org', label: 'Organization' },
    { key: 'cloud', label: 'Cloud/CDN' },
    { key: 'source_engine', label: 'Source' },
    { key: 'confidence', label: 'Confidence' },
  ],
  ports: [
    { key: 'asset_value', label: 'Asset' },
    { key: 'ip', label: 'IP Address' },
    { key: 'port', label: 'Port' },
    { key: 'protocol', label: 'Protocol' },
    { key: 'state', label: 'State' },
    { key: 'service', label: 'Service' },
    { key: 'source_engine', label: 'Source' },
    { key: 'confidence', label: 'Confidence' },
  ],
}

export function ReconResultsScreen({ refreshKey }: { refreshKey: number }) {
  const { notify } = useNotifyStore()
  const { listReconSources, listReconResults } = useApi()
  const activeProgramId = useAppStore((s) => s.activeProgramId)
  const navigate = useNavigate()

  const [sources, setSources] = useState<ReconResultRow[]>([])
  const [results, setResults] = useState<ReconResultRow[]>([])
  const [activeView, setActiveView] = useState<ViewKind>('all')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const goToAsset = useCallback((row: ReconResultRow) => {
    const av = String(row.asset_value || '')
    if (av) navigate(`/recon/recon-results/asset/${encodeURIComponent(av)}`)
  }, [navigate])

  const load = useCallback(async () => {
    if (!activeProgramId) return
    setLoading(true)
    setError(null)
    try {
      const [srcs, res] = await Promise.all([
        listReconSources(activeProgramId),
        listReconResults(activeProgramId, undefined, undefined, 1000, 0),
      ])
      setSources(srcs)
      setResults(res)
    } catch (e) {
      const msg = e instanceof Error && e.message ? e.message : 'Failed to load recon results'
      setError(msg)
      notify('error', 'Recon Results', msg)
    } finally {
      setLoading(false)
    }
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [activeProgramId, refreshKey, listReconSources, listReconResults, notify])

  useEffect(() => {
    void load()
  }, [load])

  // Build a map from source_id -> kind for grouping
  const sourceKindMap = new Map<number, string>()
  sources.forEach((s) => {
    if (s.id != null) sourceKindMap.set(Number(s.id), String(s.kind || ''))
  })

  // Normalize a single result row for display
  const normalizeRow = (r: ReconResultRow): ReconResultRow => {
    const raw = (r.raw as Record<string, unknown> | undefined) ?? {}
    const flat: ReconResultRow = {
      id: r.id,
      asset_value: r.asset_value,
      source_engine: r.source_engine || raw.source_engine || '',
      kind: (sourceKindMap.get(Number(r.source_id)) || '') as string,
      confidence: r.confidence,
      timestamp: r.timestamp || raw.timestamp || '',
    }

    // httpx fields live in raw_httpx_entry or at top level
    if (raw.url) flat.url = raw.url
    if (raw.host) flat.host = raw.host
    if (raw.scheme) flat.protocol = raw.scheme
    if (raw.status_code !== undefined) flat.status_code = raw.status_code
    if (raw.title !== undefined) flat.html_title = raw.title
    if (raw.technologies !== undefined) {
      flat.technologies = Array.isArray(raw.technologies)
        ? raw.technologies.join(', ')
        : raw.technologies
    }
    if (raw.response_time !== undefined) flat.response_time = raw.response_time
    if (raw.ip) flat.ip = raw.ip
    if (raw.port !== undefined) flat.port = raw.port
    if (raw.tls_version) flat.tls_version = raw.tls_version
    if (raw.cipher_suite) flat.cipher_suite = raw.cipher_suite
    if (raw.tls_issuer) flat.tls_issuer = raw.tls_issuer
    if (raw.tls_subject) flat.tls_subject = raw.tls_subject
    if (raw.tls_expiration) flat.tls_expiration = raw.tls_expiration
    if (raw.content_length !== undefined) flat.content_length = raw.content_length

    // dnsx fields
    if (raw.target) flat.hostname = raw.target
    if (raw.record_type) flat.record_type = raw.record_type
    if (raw.value !== undefined) flat.value = raw.value

    // cloud engine fields
    if (raw.ip) flat.ip = raw.ip
    if (raw.cloud) flat.cloud = raw.cloud

    // TLS engine (tls_sni) fields
    if (raw.port !== undefined) flat.port = raw.port
    if (raw.protocol) flat.protocol = raw.protocol
    if (raw.state) flat.state = raw.state
    if (raw.service) flat.service = raw.service
    if (raw.banner) flat.banner = raw.banner

    // ASN engine fields
    if (raw.asn) flat.asn = raw.asn
    if (raw.org) flat.org = raw.org

    // HTTP headers: expand the headers object into multiple rows
    if (raw.headers && typeof raw.headers === 'object') {
      // handled in headers view below
    }

    return flat
  }

  // Filter and normalize results for the active view
  const normalizedResults = results.map((r) => normalizeRow(r))

  let viewResults: ReconResultRow[] = normalizedResults
  if (activeView !== 'all') {
    viewResults = normalizedResults.filter((r) => {
      const kind = String(r.kind || '')
      switch (activeView) {
        case 'domains':
        case 'subdomains':
          return kind === 'subfinder' || kind === 'permutation'
        case 'dns':
          return kind === 'dnsx'
        case 'live-hosts':
          return kind === 'httpx' && Boolean(r.url)
        case 'technologies':
          return kind === 'httpx' && Boolean(r.technologies)
        case 'headers':
          return kind === 'httpx'
        case 'tls':
          return kind === 'httpx' && Boolean(r.tls_version)
        case 'cloud':
          return kind === 'cloud'
        case 'tls-info':
          return kind === 'tls_sni'
        case 'asn':
          return kind === 'asn'
        case 'ports':
          return kind === 'ports'
        default:
          return true
      }
    })
  }

  // For headers view, expand headers object into multiple rows
  let headerRows: ReconResultRow[] = []
  if (activeView === 'headers') {
    headerRows = []
    for (const r of normalizedResults) {
      if (r.kind !== 'httpx') continue
      const raw = (results.find((x) => x.id === r.id)?.raw as Record<string, unknown> | undefined) ?? {}
      const headers = raw.headers as Record<string, string> | undefined
      if (headers) {
        for (const [key, value] of Object.entries(headers)) {
          headerRows.push({
            ...r,
            url: raw.url || r.asset_value,
            header: key,
            value,
          })
        }
      }
    }
    viewResults = headerRows
  }

  const columns = COLUMN_DEFS[activeView]
  const rows = activeView === 'headers' ? headerRows : viewResults

  // Count results per view for badge display
  const viewCounts: Record<ViewKind, number> = {} as Record<ViewKind, number>
  VIEW_KINDS.forEach((k) => {
    if (k === 'all') {
      viewCounts[k] = normalizedResults.length
    } else if (k === 'headers') {
      let cnt = 0
      for (const r of normalizedResults) {
        if (r.kind !== 'httpx') continue
        const raw = (results.find((x) => x.id === r.id)?.raw as Record<string, unknown> | undefined) ?? {}
        const headers = raw.headers as Record<string, string> | undefined
        if (headers) cnt += Object.keys(headers).length
      }
      viewCounts[k] = cnt
    } else {
      viewCounts[k] = normalizedResults.filter((r) => {
        const kind = String(r.kind || '')
        switch (k) {
          case 'domains':
          case 'subdomains':
            return kind === 'subfinder' || kind === 'permutation'
          case 'dns':
            return kind === 'dnsx'
          case 'live-hosts':
            return kind === 'httpx' && Boolean(r.url)
          case 'technologies':
            return kind === 'httpx' && Boolean(r.technologies)
          case 'tls':
            return kind === 'httpx' && Boolean(r.tls_version)
          case 'cloud':
            return kind === 'cloud'
          case 'tls-info':
            return kind === 'tls_sni'
          case 'asn':
            return kind === 'asn'
          case 'ports':
            return kind === 'ports'
          default:
            return true
        }
      }).length
    }
  })

  const total = normalizedResults.length

  return (
    <div style={{ padding: 20 }}>
      <PageHeader
        title="Recon Intelligence"
        description="Discovered assets and findings from reconnaissance engines. Data flows: Engine → Adapter → Database → UI."
        meta={
          <>
            <div>Program: {activeProgramId}</div>
            <div>Total findings: {total}</div>
          </>
        }
      />
      {loading && <div style={{ color: 'var(--muted)' }}>Loading recon intelligence…</div>}
      {error && (
        <div className="panel" role="alert">
          <div className="panel-h"><span>Backend</span><span className="tag">error</span></div>
          <div className="panel-b">{error}</div>
        </div>
      )}
      {!loading && !error && (
        <>
          <div style={{ display: 'flex', gap: 10, marginBottom: 20, flexWrap: 'wrap' }}>
            {VIEW_KINDS.map((k) => (
              <button
                key={k}
                onClick={() => setActiveView(k)}
                className={activeView === k ? 'primary' : 'ghost'}
                style={{
                  padding: '6px 14px',
                  borderRadius: 4,
                  border: '1px solid var(--border)',
                  cursor: 'pointer',
                  opacity: viewCounts[k] === 0 ? 0.5 : 1,
                }}
                disabled={viewCounts[k] === 0}
              >
                {VIEW_LABELS[k]} ({viewCounts[k]})
              </button>
            ))}
            <span style={{ marginLeft: 'auto', fontSize: 12, color: 'var(--muted)' }}>
              Sources: {sources.length}
            </span>
          </div>
          <Panel title={VIEW_LABELS[activeView]}>
            {rows.length === 0 && (
              <div style={{ color: 'var(--muted)', padding: 20 }}>
                No {VIEW_LABELS[activeView].toLowerCase()} found for this program.
              </div>
            )}
            {rows.length > 0 && (
              <DataTable columns={columns} data={rows} loading={false} onRowClick={goToAsset} />
            )}
          </Panel>
        </>
      )}
    </div>
  )
}

export default ReconResultsScreen
