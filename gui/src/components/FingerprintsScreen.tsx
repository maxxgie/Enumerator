import { useState, useEffect, useCallback } from 'react'
import { useApi } from '../hooks/useApi'
import { useAppStore } from '../store/appStore'
import { PageHeader } from './PageHeader'
import { Panel } from './Panel'
import { DataTable } from './DataTable'

type RowData = Record<string, unknown>

export function FingerprintsScreen({ refreshKey = 0 }: { refreshKey?: number }) {
  const { getFingerprints } = useApi()
  const activeProgramId = useAppStore((s) => s.activeProgramId)
  const [services, setServices] = useState<RowData[]>([])
  const [favicons, setFavicons] = useState<RowData[]>([])
  const [asset, setAsset] = useState('')
  const [loading, setLoading] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const r = await getFingerprints(activeProgramId ?? undefined, asset || undefined)
      setServices(Array.isArray(r?.services) ? r.services : [])
      setFavicons(Array.isArray(r?.favicons) ? r.favicons : [])
    } catch { setServices([]); setFavicons([]) } finally { setLoading(false) }
  }, [getFingerprints, asset, activeProgramId])

  useEffect(() => { load() }, [load, refreshKey])

  return (
    <div>
      <PageHeader title="Fingerprints" description="Service and favicon fingerprint matches."
        meta={<><div>Services: {services.length}</div><div>Favicons: {favicons.length}</div></>} />
      <Panel title="Filter">
        <div className="rowfoot" style={{ gap: 10 }}>
          <input value={asset} onChange={(e) => setAsset(e.target.value)} placeholder="asset value (optional)" style={{ flex: 1 }} />
          <button className="ghost" onClick={() => setAsset('')}>Clear</button>
        </div>
      </Panel>
      <div className="section-title">Service Fingerprints</div>
      <DataTable columns={[{ key: 'asset_value', label: 'Asset' }, { key: 'port', label: 'Port' }, { key: 'protocol', label: 'Protocol' }, { key: 'service', label: 'Service' }, { key: 'version', label: 'Version' }, { key: 'confidence', label: 'Confidence' }]} data={services} loading={loading} />
      <div className="section-title">Favicon Fingerprints</div>
      <DataTable columns={[{ key: 'asset_value', label: 'Asset' }, { key: 'url', label: 'URL' }, { key: 'sha256', label: 'SHA256' }, { key: 'size', label: 'Size' }, { key: 'source', label: 'Source' }]} data={favicons} loading={loading} />
    </div>
  )
}