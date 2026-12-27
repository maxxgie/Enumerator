import { useEffect, useMemo, useState, type ReactNode } from 'react'
import { useAppStore } from '../store/appStore'
import type { ReconItem } from './reconWorkspaceModel'
import {
  formatTime, itemAlive, itemConfidence, itemIssuer, itemRecordType,
  itemTechnologies,
} from './reconWorkspaceModel'

interface Props {
  item: ReconItem | null
  allItems: ReconItem[]
  onClose: () => void
  onSelectAsset: (value: string) => void
  onRunCapability?: (capId: string) => void
}

function isPresent(v: any): boolean {
  if (v == null) return false
  if (Array.isArray(v)) return v.length > 0
  if (typeof v === 'object') return Object.keys(v).length > 0
  return String(v).trim() !== ''
}

function KeyValue({ label, value }: { label: string; value: any }) {
  if (!isPresent(value)) return null
  const text = typeof value === 'object' ? JSON.stringify(value, null, 1) : String(value)
  return (
    <div className="recon-kv-row">
      <span className="recon-kv-key">{label}</span>
      <span className="recon-kv-value">{text}</span>
    </div>
  )
}

function DrawerSection({
  title, count, defaultOpen = false, children,
}: {
  title: string
  count?: number
  defaultOpen?: boolean
  children: ReactNode
}) {
  return (
    <details className="recon-details" open={defaultOpen}>
      <summary>
        <span>{title}</span>
        {count != null && <span className="recon-count">{count}</span>}
      </summary>
      <div className="recon-details-body">{children}</div>
    </details>
  )
}

export function ReconAssetDrawer({ item, allItems, onClose, onSelectAsset, onRunCapability }: Props) {
  const activeProgramId = useAppStore(s => s.activeProgramId)
  const [detail, setDetail] = useState<any>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [copied, setCopied] = useState(false)

  useEffect(() => {
    if (!item) { setDetail(null); return }
    let cancelled = false
    setLoading(true)
    setError('')
    const params = new URLSearchParams()
    params.set('asset', item.value)
    if (activeProgramId != null) params.set('program_id', String(activeProgramId))
    fetch(`/api/gui/recon/relationships?${params.toString()}`)
      .then(r => r.json())
      .then(data => { if (!cancelled) setDetail(data) })
      .catch((e: any) => { if (!cancelled) setError(e?.message || 'Failed to load asset') })
      .finally(() => { if (!cancelled) setLoading(false) })
    return () => { cancelled = true }
  }, [item, activeProgramId])

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') onClose() }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [onClose])

  const metadata: Record<string, any> = useMemo(() => {
    const base = item?.metadata || {}
    const dm = detail?.metadata || {}
    return { ...base, ...dm }
  }, [item, detail])

  const relatedItems = useMemo(() => {
    if (!item) return []
    const needle = item.value.toLowerCase()
    return allItems.filter(other => {
      if (other.type === item.type && other.value.toLowerCase() === needle) return false
      const md = other.metadata || {}
      const fields = [md.host, md.domain, md.target, md.url, md.endpoint, md.name, md.value, md.related_domain]
      if (fields.some(v => typeof v === 'string' && v.toLowerCase() === needle)) return true
      if (other.value.toLowerCase().includes(needle) && needle.length > 3) return true
      return false
    }).slice(0, 60)
  }, [item, allItems])

  const intel = Array.isArray(metadata.intel) ? metadata.intel : []
  const related = Array.isArray(detail?.related) ? detail.related : []
  const timeline = Array.isArray(metadata.timeline) ? metadata.timeline : []
  const dns = Array.isArray(metadata.dns) ? metadata.dns : []
  const technologies = Array.isArray(metadata.technologies) ? metadata.technologies : []
  const certs = Array.isArray(metadata.certificates) ? metadata.certificates : []
  const services = Array.isArray(metadata.services) ? metadata.services : []
  const params = Array.isArray(metadata.parameters) ? metadata.parameters : []
  const urls = Array.isArray(metadata.urls) ? metadata.urls : []
  const emails = allItems.filter(it => it.type === 'email' && (
    String(it.metadata?.domain || '').toLowerCase() === (item?.value || '').toLowerCase()
    || (item ? relatedItems.some(r => r.value === it.value) : false)
  )).slice(0, 30)
  const screenshots = intel.filter((x: any) => x.kind === 'screenshot' || x.data?.screenshot)
  const intelEmails = intel.filter((x: any) => x.kind === 'email')
  const metadataRows = Object.entries(metadata).filter(([k, v]) =>
    !['intel', 'technologies', 'dns', 'certificates', 'parameters', 'services', 'urls', 'timeline', 'screenshots', 'headers', 'raw'].includes(k)
    && isPresent(v)
  )

  if (!item) return null

  const copyValue = async () => {
    try {
      await navigator.clipboard.writeText(item.value)
      setCopied(true)
      window.setTimeout(() => setCopied(false), 1500)
    } catch { /* clipboard unavailable */ }
  }

  return (
    <>
      <div className="recon-drawer-backdrop" onClick={onClose} />
      <aside className="recon-drawer" role="dialog" aria-label={`Asset details for ${item.value}`}>
        <div className="recon-drawer-head">
          <div style={{ minWidth: 0 }}>
            <div className="recon-drawer-type">{item.type} · cross-linked intelligence</div>
            <div className="recon-drawer-title">{item.value}</div>
          </div>
          <div className="recon-drawer-actions">
            <button className="recon-btn" onClick={copyValue}>{copied ? 'Copied' : 'Copy'}</button>
            <button className="recon-btn" onClick={onClose} aria-label="Close asset details">Close</button>
          </div>
        </div>
        <div className="recon-drawer-body">
          <div className="recon-drawer-summary">
            <span className={`recon-badge ${itemAlive(item) === 'alive' ? 'ok' : itemAlive(item) === 'dead' ? 'failed' : ''}`}>
              {itemAlive(item)}
            </span>
            <span className="recon-chip">confidence {Math.round(itemConfidence(item) * 100)}%</span>
            {itemIssuer(item) && <span className="recon-chip">issuer {itemIssuer(item)}</span>}
            {itemRecordType(item) && <span className="recon-chip">DNS {itemRecordType(item)}</span>}
            {itemTechnologies(item).slice(0, 4).map(t => <span key={t} className="recon-chip">{t}</span>)}
          </div>

          <div className="recon-drawer-attribution">
            <div><span>Sources</span><b>{item.sources.length ? item.sources.join(', ') : '—'}</b></div>
            <div><span>Engine / method</span><b>{String(metadata.engine || metadata.discovery || metadata.intel_kind || metadata.source || '—')}</b></div>
            <div><span>Enrichment</span><b>{item.sources.length} source(s) merged</b></div>
            <div><span>First seen</span><b>{formatTime(item.first_seen)}</b></div>
            <div><span>Last seen</span><b>{formatTime(item.last_seen)}</b></div>
            <div><span>Enrichment source</span><b>{String(metadata.enrichment_source || metadata.source || item.sources[0] || '—')}</b></div>
          </div>

          {loading && <div className="recon-empty">Loading related intelligence…</div>}
          {error && <div className="recon-error">{error}</div>}

          <DrawerSection title="Linked assets and findings" count={related.length + relatedItems.length} defaultOpen>
            {related.length > 0 && (
              <div className="recon-relation-list">
                {related.slice(0, 40).map((r: any, i: number) => (
                  <button key={`${r.value}-${i}`} className="recon-relation-row" onClick={() => onSelectAsset(r.value)}>
                    <span className="recon-chip">{r.relation}</span>
                    <span className="recon-mono">{r.value}</span>
                    <span className="recon-muted">{[r.direction, r.type].filter(Boolean).join(' · ')}</span>
                  </button>
                ))}
              </div>
            )}
            {relatedItems.length > 0 && (
              <div className="recon-relation-list">
                {relatedItems.slice(0, 28).map((r, i) => (
                  <button key={`${r.type}-${r.value}-${i}`} className="recon-relation-row" onClick={() => onSelectAsset(r.value)}>
                    <span className="recon-chip">{r.type}</span>
                    <span className="recon-mono">{r.value}</span>
                    <span className="recon-muted">{r.sources.slice(0, 2).join(', ')}</span>
                  </button>
                ))}
              </div>
            )}
            {!related.length && !relatedItems.length && <div className="recon-empty">No linked assets yet.</div>}
          </DrawerSection>

          {dns.length > 0 && (
            <DrawerSection title="DNS intelligence" count={dns.length} defaultOpen>
              <table className="recon-mini-table">
                <thead><tr><th>Type</th><th>Name</th><th>Value</th><th>TTL</th></tr></thead>
                <tbody>
                  {dns.map((d: any, i: number) => (
                    <tr key={i}><td>{d.record_type}</td><td className="recon-mono">{d.name}</td><td className="recon-mono">{d.value}</td><td>{d.ttl}</td></tr>
                  ))}
                </tbody>
              </table>
            </DrawerSection>
          )}

          {technologies.length > 0 && (
            <DrawerSection title="Technology fingerprint" count={technologies.length} defaultOpen>
              <div className="recon-chip-list">
                {technologies.map((t: any, i: number) => (
                  <span key={i} className="recon-chip">
                    {typeof t === 'string' ? t : `${t.name || t.value || 'technology'}${t.version ? ` ${t.version}` : ''}${t.category ? ` · ${t.category}` : ''}`}
                  </span>
                ))}
              </div>
            </DrawerSection>
          )}

          {services.length > 0 && (
            <DrawerSection title="Network services" count={services.length}>
              <table className="recon-mini-table">
                <thead><tr><th>IP</th><th>Port</th><th>Protocol</th><th>Service</th><th>Version</th></tr></thead>
                <tbody>
                  {services.map((s: any, i: number) => (
                    <tr key={i}><td className="recon-mono">{s.ip || '—'}</td><td>{s.port}</td><td>{s.protocol}</td><td>{s.service}</td><td>{s.version || '—'}</td></tr>
                  ))}
                </tbody>
              </table>
            </DrawerSection>
          )}

          {(certs.length > 0 || metadata.issuer || metadata.sans) && (
            <DrawerSection title="Certificate and TLS" count={certs.length}>
              <KeyValue label="Issuer" value={metadata.issuer} />
              <KeyValue label="Subject" value={metadata.subject} />
              <KeyValue label="SANs" value={metadata.sans} />
              <KeyValue label="Not before" value={metadata.not_before} />
              <KeyValue label="Not after" value={metadata.not_after} />
              <KeyValue label="Protocol" value={metadata.protocol} />
              <KeyValue label="Cipher" value={metadata.cipher} />
              {certs.map((c: any, i: number) => (
                <div key={i} className="recon-kv-row">
                  <span className="recon-kv-key">{c.subject || 'certificate'}</span>
                  <span className="recon-kv-value">{c.issuer} · expires {formatTime(c.not_after)}</span>
                </div>
              ))}
            </DrawerSection>
          )}

          {(emails.length > 0 || intelEmails.length > 0 || metadata.email || metadata.spf || metadata.dmarc || (Array.isArray(metadata.email_infrastructure) && metadata.email_infrastructure.length > 0)) && (
            <DrawerSection title="Email intelligence" count={emails.length + intelEmails.length}>
              <KeyValue label="Email" value={metadata.email} />
              <KeyValue label="MX" value={metadata.mx} />
              <KeyValue label="SPF" value={metadata.spf} />
              <KeyValue label="DKIM" value={metadata.dkim} />
              <KeyValue label="DMARC" value={metadata.dmarc} />
              <KeyValue label="Provider" value={metadata.provider} />
              {emails.map(e => <button key={e.value} className="recon-link-row" onClick={() => onSelectAsset(e.value)}>{e.value}</button>)}
              {intelEmails.map((x: any, i: number) => <div key={i} className="recon-mono">{String(x.data?.email || x.data?.value || '')}</div>)}
            </DrawerSection>
          )}

          {(metadata.registrar || metadata.registration_date || metadata.expiration_date || metadata.nameservers || metadata.organization || metadata.asn) && (
            <DrawerSection title="Domain metadata" defaultOpen>
              <KeyValue label="Registrar" value={metadata.registrar} />
              <KeyValue label="Organization" value={metadata.organization || metadata.org} />
              <KeyValue label="Country" value={metadata.country} />
              <KeyValue label="Created" value={metadata.registration_date} />
              <KeyValue label="Expires" value={metadata.expiration_date} />
              <KeyValue label="Last changed" value={metadata.last_changed} />
              <KeyValue label="Nameservers" value={metadata.nameservers} />
              <KeyValue label="Domain status" value={metadata.domain_status} />
              <KeyValue label="Abuse email" value={metadata.abuse_email} />
              <KeyValue label="ASN" value={metadata.asn} />
              <KeyValue label="AS org" value={metadata.as_org} />
              <KeyValue label="IPs" value={metadata.ips} />
            </DrawerSection>
          )}

          {(urls.length > 0 || params.length > 0 || metadata.url || metadata.endpoint || metadata.historical || screenshots.length > 0) && (
            <DrawerSection title="Web, historical and visual" count={urls.length + params.length + screenshots.length}>
              <KeyValue label="URL" value={metadata.url} />
              <KeyValue label="Endpoint" value={metadata.endpoint} />
              <KeyValue label="Historical" value={metadata.historical ? 'Yes' : ''} />
              {urls.slice(0, 20).map((u: any, i: number) => (
                <div key={i} className="recon-kv-row"><span className="recon-kv-key">{u.status || 'URL'}</span><span className="recon-kv-value recon-mono">{u.url}</span></div>
              ))}
              {params.slice(0, 20).map((p: any, i: number) => (
                <div key={i} className="recon-kv-row"><span className="recon-kv-key">{p.location || 'param'}</span><span className="recon-kv-value recon-mono">{p.name} {p.url ? `· ${p.url}` : ''}</span></div>
              ))}
              {screenshots.map((s: any, i: number) => {
                const shotPath = String(s.data?.screenshot || '')
                return (
                  <div key={i} className="recon-screenshot-preview">
                    <div className="recon-muted">{s.data?.title || s.data?.url || 'Screenshot'}</div>
                    {shotPath && (
                      <img
                        loading="lazy"
                        alt={String(s.data?.title || 'Asset screenshot')}
                        src={`/api/gui/recon/screenshot?path=${encodeURIComponent(shotPath)}`}
                      />
                    )}
                    <div className="recon-mono">{shotPath || 'No screenshot file recorded'}</div>
                  </div>
                )
              })}
            </DrawerSection>
          )}

          {(metadata.headers || metadata.server || metadata.title || metadata.content_type || metadata.status || metadata.status_code) && (
            <DrawerSection title="HTTP fingerprint">
              <KeyValue label="Title" value={metadata.title} />
              <KeyValue label="Server" value={metadata.server} />
              <KeyValue label="Status" value={metadata.status_code ?? metadata.status} />
              <KeyValue label="Content type" value={metadata.content_type} />
              <KeyValue label="Headers" value={metadata.headers} />
              <KeyValue label="Favicon / SHA256" value={metadata.sha256 || metadata.favicon} />
            </DrawerSection>
          )}

          {(timeline.length > 0 || intel.length > 0) && (
            <DrawerSection title="Timeline and linked findings" count={timeline.length + intel.length}>
              {timeline.slice(0, 25).map((t: any, i: number) => (
                <div key={i} className="recon-kv-row">
                  <span className="recon-kv-key">{formatTime(t.created_at)}</span>
                  <span className="recon-kv-value">{t.event} {t.source ? `· ${t.source}` : ''}</span>
                </div>
              ))}
              {intel.slice(0, 25).map((x: any, i: number) => (
                <div key={i} className="recon-kv-row">
                  <span className="recon-kv-key">{x.kind}</span>
                  <span className="recon-kv-value">{x.source} · confidence {x.confidence}%</span>
                </div>
              ))}
              {onRunCapability && (
                <div className="recon-chip-list" style={{ marginTop: 8 }}>
                  <button className="recon-btn" onClick={() => onRunCapability('service-discovery')}>Run Service Discovery</button>
                  <button className="recon-btn" onClick={() => onRunCapability('technology-detection')}>Run Technology Detection</button>
                  <button className="recon-btn" onClick={() => onRunCapability('tls-analysis')}>Run TLS Analysis</button>
                </div>
              )}
            </DrawerSection>
          )}

          <DrawerSection title="All metadata">
            <div className="recon-kv">
              {metadataRows.length === 0 && <div className="recon-empty">No extra metadata.</div>}
              {metadataRows.map(([k, v]) => <KeyValue key={k} label={k} value={v} />)}
            </div>
          </DrawerSection>

          <DrawerSection title="Raw JSON">
            <pre className="recon-json">{JSON.stringify({ item, detail: detail?.metadata || {}, related }, null, 2)}</pre>
          </DrawerSection>
        </div>
      </aside>
    </>
  )
}
