import { useState, useEffect, useCallback } from 'react'
import { useLocation } from 'react-router-dom'
import { useApi } from '../hooks/useApi'
import { useNotifyStore } from '../store/notifyStore'
import { useAppStore } from '../store/appStore'
import { PageHeader } from './PageHeader'
import { Panel } from './Panel'
import { DataTable } from './DataTable'

type ReconResultRow = Record<string, unknown>

export function AssetDetailsScreen({ refreshKey }: { refreshKey: number }) {
  const { notify } = useNotifyStore()
  const { getReconAsset } = useApi()
  const activeProgramId = useAppStore((s) => s.activeProgramId)
  const location = useLocation()

  // Extract asset value from URL path: /recon/recon-results/asset/{asset}
  const pathParts = location.pathname.split('/').filter(Boolean)
  const asset = pathParts.length >= 4 ? decodeURIComponent(pathParts[3]) : ''

  const [results, setResults] = useState<ReconResultRow[]>([])
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const load = useCallback(async () => {
    if (!activeProgramId || !asset) return
    setLoading(true)
    setError(null)
    try {
      const payload = await getReconAsset(asset, activeProgramId)
      setResults(Array.isArray(payload?.results) ? payload.results : [])
    } catch (e) {
      const msg = e instanceof Error && e.message ? e.message : 'Failed to load asset details'
      setError(msg)
      notify('error', 'Asset Details', msg)
    } finally {
      setLoading(false)
    }
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [activeProgramId, asset, refreshKey, getReconAsset, notify])

  useEffect(() => {
    void load()
  }, [load])

  // Categorize results
  const dnsResults = results.filter((r) => String(r.kind || '') === 'dnsx')
  const httpResults = results.filter((r) => String(r.kind || '') === 'httpx' && Boolean(r.url))
  const techResults = results.filter((r) => String(r.kind || '') === 'httpx' && Boolean(r.technologies))
  const tlsResults = results.filter((r) => String(r.kind || '') === 'httpx' && Boolean(r.tls_version))
  const subdomainResults = results.filter((r) => {
    const k = String(r.kind || '')
    return k === 'subfinder' || k === 'permutation'
  })
  const cloudResults = results.filter((r) => String(r.kind || '') === 'cloud')
  const tlsSniResults = results.filter((r) => String(r.kind || '') === 'tls_sni')
  const asnResults = results.filter((r) => String(r.kind || '') === 'asn')
  const portsResults = results.filter((r) => String(r.kind || '') === 'ports')

  // Extract headers from HTTP results
  const headerRows: ReconResultRow[] = []
  for (const r of httpResults) {
    const raw = (r.raw as Record<string, unknown> | undefined) ?? {}
    const headers = raw.headers as Record<string, string> | undefined
    const url = raw.url || r.asset_value
    if (headers) {
      for (const [key, value] of Object.entries(headers)) {
        headerRows.push({ url, header: key, value })
      }
    }
  }

  // General info from the first HTTP result or subdomain result
  const generalInfo: { label: string; value: string }[] = []
  const httpResult = httpResults[0]
  if (httpResult) {
    const raw = (httpResult.raw as Record<string, unknown> | undefined) ?? {}
    generalInfo.push({ label: 'URL', value: String(raw.url || httpResult.asset_value || '') })
    if (raw.scheme) generalInfo.push({ label: 'Protocol', value: String(raw.scheme).toUpperCase() })
    if (raw.status_code !== undefined) generalInfo.push({ label: 'Status Code', value: String(raw.status_code) })
    if (raw.title) generalInfo.push({ label: 'Page Title', value: String(raw.title) })
    if (raw.ip) generalInfo.push({ label: 'IP Address', value: String(raw.ip) })
    if (raw.port !== undefined) generalInfo.push({ label: 'Port', value: String(raw.port) })
    if (raw.tls_version) generalInfo.push({ label: 'TLS Version', value: String(raw.tls_version) })
    if (raw.content_length !== undefined) generalInfo.push({ label: 'Content Length', value: String(raw.content_length) })
    if (raw.response_time !== undefined) generalInfo.push({ label: 'Response Time (ms)', value: String(raw.response_time) })
  } else if (subdomainResults[0]) {
    generalInfo.push({ label: 'Subdomain', value: String(subdomainResults[0].asset_value || '') })
    if (subdomainResults[0].confidence !== undefined)
      generalInfo.push({ label: 'Confidence', value: String(subdomainResults[0].confidence) })
  }
  if (asset) generalInfo.unshift({ label: 'Asset', value: asset })

  const subdomainColumns = [
    { key: 'asset_value', label: 'Subdomain' },
    { key: 'source_engine', label: 'Source' },
    { key: 'confidence', label: 'Confidence' },
    { key: 'timestamp', label: 'First Seen' },
  ]
  const dnsColumns = [
    { key: 'hostname', label: 'Hostname' },
    { key: 'record_type', label: 'Record Type' },
    { key: 'value', label: 'Value' },
    { key: 'ip', label: 'IP' },
    { key: 'confidence', label: 'Confidence' },
  ]
  const httpColumns = [
    { key: 'url', label: 'URL' },
    { key: 'status_code', label: 'Status' },
    { key: 'html_title', label: 'Title' },
    { key: 'technologies', label: 'Technologies' },
    { key: 'response_time', label: 'Time (ms)' },
    { key: 'ip', label: 'IP' },
    { key: 'port', label: 'Port' },
  ]
  const techColumns = [
    { key: 'technology', label: 'Technology' },
    { key: 'version', label: 'Version' },
  ]
  const headerColumns = [
    { key: 'url', label: 'URL' },
    { key: 'header', label: 'Header' },
    { key: 'value', label: 'Value' },
  ]
  const tlsColumns = [
    { key: 'tls_version', label: 'TLS Version' },
    { key: 'cipher_suite', label: 'Cipher' },
    { key: 'tls_subject', label: 'Subject' },
    { key: 'tls_issuer', label: 'Issuer' },
    { key: 'tls_expiration', label: 'Expiration' },
  ]
  const cloudColumns = [
    { key: 'asset_value', label: 'Asset' },
    { key: 'ip', label: 'IP Address' },
    { key: 'cloud', label: 'Cloud/CDN' },
    { key: 'source_engine', label: 'Source' },
    { key: 'confidence', label: 'Confidence' },
  ]
  const tlsSniColumns = [
    { key: 'asset_value', label: 'Host' },
    { key: 'port', label: 'Port' },
    { key: 'protocol', label: 'Protocol' },
    { key: 'source_engine', label: 'Source' },
    { key: 'confidence', label: 'Confidence' },
  ]
  const asnColumns = [
    { key: 'asset_value', label: 'Asset' },
    { key: 'ip', label: 'IP Address' },
    { key: 'asn', label: 'ASN' },
    { key: 'org', label: 'Organization' },
    { key: 'cloud', label: 'Cloud/CDN' },
    { key: 'source_engine', label: 'Source' },
    { key: 'confidence', label: 'Confidence' },
  ]
  const portsColumns = [
    { key: 'asset_value', label: 'Asset' },
    { key: 'ip', label: 'IP Address' },
    { key: 'port', label: 'Port' },
    { key: 'protocol', label: 'Protocol' },
    { key: 'state', label: 'State' },
    { key: 'service', label: 'Service' },
    { key: 'source_engine', label: 'Source' },
    { key: 'confidence', label: 'Confidence' },
  ]

  return (
    <div style={{ padding: 20 }}>
      <PageHeader
        title="Asset Details"
        description={`All known information for asset: ${asset || '—'}`}
        meta={
          <>
            <div>Program: {activeProgramId}</div>
            <div>Asset: {asset || '—'}</div>
          </>
        }
      />
      {loading && <div style={{ color: 'var(--muted)' }}>Loading asset details…</div>}
      {error && (
        <div className="panel" role="alert">
          <div className="panel-h"><span>Backend</span><span className="tag">error</span></div>
          <div className="panel-b">{error}</div>
        </div>
      )}
      {!loading && !error && (
        <>
          {/* General Information */}
          {generalInfo.length > 0 && (
            <Panel title="General Information">
              <DataTable
                columns={[
                  { key: 'label', label: 'Field' },
                  { key: 'value', label: 'Value' },
                ]}
                data={generalInfo}
                loading={false}
              />
            </Panel>
          )}

          {/* Subdomains */}
          {subdomainResults.length > 0 && (
            <Panel title="Subdomains">
              <DataTable columns={subdomainColumns} data={subdomainResults} loading={false} />
            </Panel>
          )}

          {/* DNS Records */}
          {dnsResults.length > 0 && (
            <Panel title="DNS Records">
              <DataTable columns={dnsColumns} data={dnsResults} loading={false} />
            </Panel>
          )}

          {/* Live Hosts / HTTP */}
          {httpResults.length > 0 && (
            <Panel title="HTTP Services">
              <DataTable columns={httpColumns} data={httpResults} loading={false} />
            </Panel>
          )}

          {/* Technologies */}
          {techResults.length > 0 && (
            <Panel title="Technologies">
              <DataTable columns={techColumns} data={techResults} loading={false} />
            </Panel>
          )}

          {/* HTTP Headers */}
          {headerRows.length > 0 && (
            <Panel title="HTTP Headers">
              <DataTable columns={headerColumns} data={headerRows} loading={false} />
            </Panel>
          )}

          {/* TLS Information */}
          {tlsResults.length > 0 && (
            <Panel title="TLS Information">
              <DataTable columns={tlsColumns} data={tlsResults} loading={false} />
            </Panel>
          )}

          {/* Cloud/CDN */}
          {cloudResults.length > 0 && (
            <Panel title="Cloud/CDN">
              <DataTable columns={cloudColumns} data={cloudResults} loading={false} />
            </Panel>
          )}

          {/* TLS SNI Hosts */}
          {tlsSniResults.length > 0 && (
            <Panel title="TLS Hosts">
              <DataTable columns={tlsSniColumns} data={tlsSniResults} loading={false} />
            </Panel>
          )}

          {/* ASN Mapping */}
          {asnResults.length > 0 && (
            <Panel title="ASN Mapping">
              <DataTable columns={asnColumns} data={asnResults} loading={false} />
            </Panel>
          )}

          {/* Open Ports */}
          {portsResults.length > 0 && (
            <Panel title="Open Ports">
              <DataTable columns={portsColumns} data={portsResults} loading={false} />
            </Panel>
          )}

          {!generalInfo.length && !subdomainResults.length && !dnsResults.length &&
            !httpResults.length && !techResults.length && !headerRows.length &&
            !tlsResults.length && !cloudResults.length && !tlsSniResults.length &&
            !asnResults.length && !portsResults.length && (
              <div style={{ color: 'var(--muted)', padding: 20 }}>
                No reconnaissance data found for this asset.
              </div>
            )}
        </>
      )}
    </div>
  )
}

export default AssetDetailsScreen
