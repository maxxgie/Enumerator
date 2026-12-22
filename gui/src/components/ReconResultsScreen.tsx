import { useState, useEffect, useCallback } from 'react'
import { useApi } from '../hooks/useApi'
import { useNotifyStore } from '../store/notifyStore'
import { useAppStore } from '../store/appStore'
import { PageHeader } from './PageHeader'
import { Panel } from './Panel'
import { DataTable } from './DataTable'

type ReconResultRow = Record<string, unknown>

type EngineKind = 'subfinder' | 'dnsx' | 'httpx' | 'cloud' | 'tls' | 'asn' | 'ports' | 'permutation'

const ENGINE_KINDS: EngineKind[] = [
  'subfinder', 'dnsx', 'httpx', 'cloud', 'tls', 'asn', 'ports', 'permutation',
]

const KIND_LABELS: Record<EngineKind, string> = {
  subfinder: 'Subfinder — Subdomains',
  dnsx: 'dnsx — DNS Resolution',
  httpx: 'httpx — Live HTTP Services',
  cloud: 'Cloud — Provider/CDN',
  tls: 'TLS — Certificates',
  asn: 'ASN — Network Origin',
  ports: 'Ports — Open Ports',
  permutation: 'Permutation — Candidates',
}

const COLUMN_DEFS: Record<EngineKind, { key: string; label: string }[]> = {
  subfinder: [
    { key: 'asset_value', label: 'Subdomain' },
    { key: 'source_engine', label: 'Source' },
    { key: 'confidence', label: 'Confidence' },
    { key: 'discovery_method', label: 'Method' },
    { key: 'timestamp', label: 'First Seen' },
  ],
  dnsx: [
    { key: 'target', label: 'Hostname' },
    { key: 'asset', label: 'Asset' },
    { key: 'record_type', label: 'Type' },
    { key: 'value', label: 'Value' },
    { key: 'status_code', label: 'Status' },
    { key: 'confidence', label: 'Confidence' },
  ],
  httpx: [
    { key: 'url', label: 'URL' },
    { key: 'status_code', label: 'Status' },
    { key: 'html_title', label: 'Title' },
    { key: 'technologies', label: 'Technologies' },
    { key: 'response_time', label: 'Time (ms)' },
    { key: 'ip', label: 'IP' },
    { key: 'port', label: 'Port' },
    { key: 'tls_version', label: 'TLS' },
    { key: 'content_length', label: 'Size' },
  ],
  cloud: [
    { key: 'asset_value', label: 'Asset' },
    { key: 'cloud', label: 'Cloud' },
    { key: 'cdn', label: 'CDN' },
    { key: 'asn', label: 'ASN' },
    { key: 'org', label: 'Organization' },
    { key: 'ip', label: 'IP' },
  ],
  tls: [
    { key: 'target', label: 'Hostname' },
    { key: 'port', label: 'Port' },
    { key: 'tls_version', label: 'TLS Version' },
    { key: 'cipher_suite', label: 'Cipher' },
    { key: 'tls_issuer', label: 'Issuer' },
    { key: 'tls_subject', label: 'Subject' },
    { key: 'tls_expiration', label: 'Expires' },
  ],
  asn: [
    { key: 'asset_value', label: 'Asset' },
    { key: 'ip', label: 'IP' },
    { key: 'asn', label: 'ASN' },
    { key: 'org', label: 'Organization' },
    { key: 'cloud', label: 'Cloud' },
    { key: 'cdn', label: 'CDN' },
  ],
  ports: [
    { key: 'asset_value', label: 'Asset' },
    { key: 'ip', label: 'IP' },
    { key: 'port', label: 'Port' },
    { key: 'protocol', label: 'Protocol' },
    { key: 'state', label: 'State' },
    { key: 'service', label: 'Service' },
    { key: 'banner', label: 'Banner' },
  ],
  permutation: [
    { key: 'asset_value', label: 'Candidate' },
    { key: 'source_engine', label: 'Source' },
    { key: 'confidence', label: 'Confidence' },
    { key: 'discovery_method', label: 'Method' },
    { key: 'timestamp', label: 'Generated' },
  ],
}

export function ReconResultsScreen({ refreshKey }: { refreshKey: number }) {
  const { notify } = useNotifyStore()
  const { listReconSources, listReconResults } = useApi()
  const activeProgramId = useAppStore((s) => s.activeProgramId)

  const [sources, setSources] = useState<ReconResultRow[]>([])
  const [results, setResults] = useState<ReconResultRow[]>([])
  const [activeKind, setActiveKind] = useState<EngineKind>('subfinder')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const load = useCallback(async () => {
    if (!activeProgramId) return
    setLoading(true)
    setError(null)
    try {
      const [srcs, res] = await Promise.all([
        listReconSources(activeProgramId),
        listReconResults(activeProgramId, undefined, undefined, 500, 0),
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

  // Filter results by active kind
  const kindResults = results.filter((r) => {
    const sid = r.source_id != null ? Number(r.source_id) : undefined
    if (sid == null) return false
    return sourceKindMap.get(sid) === activeKind
  })

  // Normalize httpx results to flatten raw_httpx_entry fields into top-level
  const normalizedResults = kindResults.map((r) => {
    const raw = (r.raw as Record<string, unknown> | undefined) ?? {}
    const flat: Record<string, unknown> = {
      id: r.id,
      asset_value: r.asset_value,
      source_engine: r.source_engine || raw.source_engine || '',
      confidence: r.confidence,
      timestamp: r.timestamp || raw.timestamp || '',
    }
    // httpx-specific fields live in raw_httpx_entry or at top level
    if (activeKind === 'httpx') {
      flat.url = raw.url || r.asset_value
      flat.status_code = raw.status_code ?? r.source_id
      flat.html_title = raw.title || raw.html_title || ''
      flat.technologies = Array.isArray(raw.technologies)
        ? raw.technologies.join(', ')
        : raw.technologies || ''
      flat.response_time = raw.response_time ?? ''
      flat.ip = raw.ip || ''
      flat.port = raw.port ?? ''
      flat.tls_version = raw.tls_version || ''
      flat.content_length = raw.content_length ?? ''
    } else if (activeKind === 'dnsx') {
      flat.target = raw.target || r.asset_value
      flat.asset = raw.asset || r.asset_value
      flat.record_type = raw.record_type || ''
      flat.value = raw.value || ''
      flat.status_code = raw.resp_code ?? raw.status_code ?? ''
    } else if (activeKind === 'cloud') {
      flat.cloud = raw.cloud || ''
      flat.cdn = raw.cdn || ''
      flat.asn = raw.asn || ''
      flat.org = raw.org || ''
      flat.ip = raw.ip || ''
    } else if (activeKind === 'tls') {
      flat.target = raw.target || r.asset_value
      flat.port = raw.port ?? 443
      flat.tls_version = raw.tls_version || ''
      flat.cipher_suite = raw.cipher_suite || ''
      flat.tls_issuer = raw.tls_issuer || ''
      flat.tls_subject = raw.tls_subject || ''
      flat.tls_expiration = raw.tls_expiration || ''
    } else if (activeKind === 'asn') {
      flat.ip = raw.ip || ''
      flat.asn = raw.asn || ''
      flat.org = raw.org || ''
      flat.cloud = raw.cloud || ''
      flat.cdn = raw.cdn || ''
    } else if (activeKind === 'ports') {
      flat.ip = raw.ip || ''
      flat.port = raw.port ?? ''
      flat.protocol = raw.protocol || ''
      flat.state = raw.state || ''
      flat.service = raw.service || ''
      flat.banner = raw.banner || ''
    } else if (activeKind === 'permutation') {
      flat.discovery_method = raw.discovery_method || ''
    }
    return flat
  })

  const columns = COLUMN_DEFS[activeKind]
  const rows = normalizedResults

  const kindCounts: Record<EngineKind, number> = {} as Record<EngineKind, number>
  ENGINE_KINDS.forEach((k) => {
    kindCounts[k] = results.filter((r) => {
      const sid = r.source_id != null ? Number(r.source_id) : undefined
      return sid != null && sourceKindMap.get(sid) === k
    }).length
  })

  const total = results.length

  return (
    <div style={{ padding: 20 }}>
      <PageHeader
        title="Recon Results"
        description="Live reconnaissance results from Subfinder, dnsx, httpx and other engine ecosystem adapters."
        meta={
          <>
            <div>Program: {activeProgramId}</div>
            <div>Total results: {total}</div>
          </>
        }
      />
      {loading && <div style={{ color: 'var(--muted)' }}>Loading recon results…</div>}
      {error && (
        <div className="panel" role="alert">
          <div className="panel-h"><span>Backend</span><span className="tag">error</span></div>
          <div className="panel-b">{error}</div>
        </div>
      )}
      {!loading && !error && (
        <>
          <div style={{ display: 'flex', gap: 16, marginBottom: 16, flexWrap: 'wrap' }}>
            {ENGINE_KINDS.map((k) => (
              <button
                key={k}
                onClick={() => setActiveKind(k)}
                className={activeKind === k ? 'primary' : 'ghost'}
                style={{
                  padding: '6px 14px',
                  borderRadius: 4,
                  border: '1px solid var(--border)',
                  cursor: 'pointer',
                  opacity: kindCounts[k] === 0 ? 0.5 : 1,
                }}
                disabled={kindCounts[k] === 0}
              >
                {KIND_LABELS[k]} ({kindCounts[k]})
              </button>
            ))}
            <span style={{ marginLeft: 'auto', fontSize: 12, color: 'var(--muted)' }}>
              Sources: {sources.length}
            </span>
          </div>
          <Panel title={KIND_LABELS[activeKind]}>
            {rows.length === 0 && (
              <div style={{ color: 'var(--muted)', padding: 20 }}>
                No {activeKind} results found for this program.
              </div>
            )}
            {rows.length > 0 && (
              <DataTable columns={columns} data={rows} loading={false} />
            )}
          </Panel>
        </>
      )}
    </div>
  )
}

export default ReconResultsScreen
