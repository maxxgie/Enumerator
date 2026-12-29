import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { useAppStore } from '../store/appStore'
import type { ReconCapability } from './ReconCapabilityScreen'
import { useReconVisible } from './ReconVisibility'

function downloadFile(name: string, content: string, type: string) {
  const blob = new Blob([content], { type })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = name
  a.click()
  URL.revokeObjectURL(url)
}

function csvValue(v: any): string {
  const s = typeof v === 'object' && v != null ? JSON.stringify(v) : String(v ?? '')
  return `"${s.replace(/"/g, '""').replace(/\n/g, ' ')}"`
}

// ---------------------------------------------------------------------------
// 1. Target Management
// ---------------------------------------------------------------------------

export function ReconTargetsScreen() {
  const activeProgramId = useAppStore(s => s.activeProgramId)
  const programQS = activeProgramId != null ? `?program_id=${activeProgramId}` : ''
  const [targets, setTargets] = useState<any[]>([])
  const [recent, setRecent] = useState<any[]>([])
  const [stats, setStats] = useState<any>({ total: 0, active: 0, excluded: 0, out_of_scope: 0 })
  const [loading, setLoading] = useState(false)
  const [q, setQ] = useState('')
  const [typeFilter, setTypeFilter] = useState('')
  const [message, setMessage] = useState('')

  const [value, setValue] = useState('')
  const [ttype, setTtype] = useState('auto')
  const [notes, setNotes] = useState('')
  const [authNotes, setAuthNotes] = useState('')
  const [criticality, setCriticality] = useState(0)
  const [excluded, setExcluded] = useState(false)
  const [addScope, setAddScope] = useState(true)
  const [importContent, setImportContent] = useState('')
  const [importScope, setImportScope] = useState(true)
  const [editId, setEditId] = useState<number | null>(null)
  const [editNotes, setEditNotes] = useState('')
  const [editAuth, setEditAuth] = useState('')

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const qs = [programQS ? programQS.slice(1) : '', q ? `q=${encodeURIComponent(q)}` : '', typeFilter ? `type=${encodeURIComponent(typeFilter)}` : ''].filter(Boolean).join('&')
      const res = await fetch(`/api/gui/recon/targets${qs ? '?' + qs : ''}`)
      const data = await res.json()
      setTargets(Array.isArray(data.targets) ? data.targets : [])
      setRecent(Array.isArray(data.recent_scans) ? data.recent_scans : [])
      setStats(data.stats || { total: 0, active: 0, excluded: 0, out_of_scope: 0 })
    } catch {
      setMessage('Failed to load targets')
    } finally {
      setLoading(false)
    }
  }, [programQS, q, typeFilter])

  useEffect(() => { load() }, [load])

  const addTarget = async () => {
    if (!value.trim()) { setMessage('Enter a target value'); return }
    setMessage('')
    try {
      const res = await fetch('/api/gui/recon/targets', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          value: value.trim(), type: ttype, notes, authorization_notes: authNotes,
          criticality, excluded, add_to_scope: addScope,
          ...(activeProgramId != null ? { program_id: activeProgramId } : {}),
        }),
      })
      const data = await res.json()
      if (res.ok && data.status === 'ok') {
        setMessage(`Added ${value.trim()} (${data.type})${data.in_scope ? '' : ' - OUT OF SCOPE'}`)
        setValue(''); setNotes(''); setAuthNotes(''); setCriticality(0); setExcluded(false)
        load()
      } else {
        setMessage(data.detail || data.error || 'Failed to add target')
      }
    } catch (e: any) {
      setMessage(e?.message || 'Failed to add target')
    }
  }

  const handleFile = async (file: File | null) => {
    if (!file) return
    try {
      const text = await file.text()
      setImportContent(text)
      setMessage(`Loaded ${file.name} (${text.split('\n').filter(l => l.trim()).length} lines). Click Import to add.`)
    } catch (e: any) {
      setMessage(e?.message || 'Could not read file')
    }
  }

  const importTargets = async () => {
    if (!importContent.trim()) { setMessage('Paste targets or choose a file first'); return }
    try {
      const res = await fetch('/api/gui/recon/targets/import', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          content: importContent, add_to_scope: importScope,
          ...(activeProgramId != null ? { program_id: activeProgramId } : {}),
        }),
      })
      const data = await res.json()
      if (data.status === 'ok') {
        setMessage(`Import: ${data.added} added, ${data.updated} updated${data.invalid?.length ? `, ${data.invalid.length} invalid` : ''}`)
        setImportContent('')
        load()
      } else {
        setMessage(data.error || 'Import failed')
      }
    } catch (e: any) {
      setMessage(e?.message || 'Import failed')
    }
  }

  const startEdit = (t: any) => {
    setEditId(t.id); setEditNotes(t.notes || ''); setEditAuth(t.authorization_notes || '')
  }

  const saveEdit = async (t: any) => {
    try {
      await fetch(`/api/gui/recon/targets/${t.id}`, {
        method: 'PATCH', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          notes: editNotes, authorization_notes: editAuth,
          excluded: t.excluded, ...(activeProgramId != null ? { program_id: activeProgramId } : {}),
        }),
      })
      setEditId(null)
      load()
    } catch (e: any) {
      setMessage(e?.message || 'Save failed')
    }
  }

  const toggleExcluded = async (t: any) => {
    try {
      await fetch(`/api/gui/recon/targets/${t.id}`, {
        method: 'PATCH', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          excluded: !t.excluded, ...(activeProgramId != null ? { program_id: activeProgramId } : {}),
        }),
      })
      load()
    } catch (e: any) {
      setMessage(e?.message || 'Update failed')
    }
  }

  const removeTarget = async (t: any) => {
    try {
      await fetch(`/api/gui/recon/targets/${t.id}${programQS}`, { method: 'DELETE' })
      load()
    } catch (e: any) {
      setMessage(e?.message || 'Delete failed')
    }
  }

  const exportTargets = () => {
    downloadFile('targets.json', JSON.stringify(targets, null, 2), 'application/json')
  }

  return (
    <div style={{ padding: 12, display: 'flex', flexDirection: 'column', gap: 12 }}>
      <div>
        <h3 style={{ margin: 0 }}>Target Management</h3>
        <div style={{ color: '#888', fontSize: 12 }}>Domains, subdomains, IPs, CIDR ranges and URLs with scope validation, exclusion lists and notes.</div>
      </div>
      <div className="panel"><div className="panel-b">
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: 8, fontSize: 12 }}>
          <div><span style={{ color: '#888' }}>Total targets:</span> {stats.total}</div>
          <div><span style={{ color: '#888' }}>Active:</span> {stats.active}</div>
          <div><span style={{ color: '#888' }}>Excluded:</span> {stats.excluded}</div>
          <div><span style={{ color: '#888' }}>Out of scope:</span> {stats.out_of_scope}</div>
        </div>
      </div></div>

      <div className="panel">
        <div className="panel-h">Add Target</div>
        <div className="panel-b" style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
            <input value={value} onChange={e => setValue(e.target.value)} placeholder="example.com, 10.0.0.0/24, https://app.example.com" style={{ flex: 1, minWidth: 220, padding: 5, fontFamily: 'monospace', fontSize: 12 }} />
            <select value={ttype} onChange={e => setTtype(e.target.value)} style={{ padding: 5, fontSize: 12 }}>
              <option value="auto">Auto-detect type</option>
              <option value="domain">Domain</option>
              <option value="subdomain">Subdomain</option>
              <option value="ip">IP address</option>
              <option value="cidr">CIDR range</option>
              <option value="url">URL</option>
              <option value="wildcard">Wildcard</option>
              <option value="asn">ASN</option>
              <option value="org">Organization</option>
              <option value="github_org">GitHub Org</option>
              <option value="cloud_account">Cloud Account</option>
            </select>
            <input type="number" value={criticality} onChange={e => setCriticality(Number(e.target.value))} placeholder="Criticality" style={{ width: 90, padding: 5, fontSize: 12 }} />
          </div>
          <div style={{ display: 'flex', gap: 8 }}>
            <input value={notes} onChange={e => setNotes(e.target.value)} placeholder="Target notes" style={{ flex: 1, padding: 5, fontSize: 12 }} />
            <input value={authNotes} onChange={e => setAuthNotes(e.target.value)} placeholder="Authorization notes (scope reference, approval, date)" style={{ flex: 1, padding: 5, fontSize: 12 }} />
          </div>
          <div style={{ display: 'flex', gap: 16, alignItems: 'center', fontSize: 12 }}>
            <label><input type="checkbox" checked={addScope} onChange={e => setAddScope(e.target.checked)} /> Add to scope rules</label>
            <label><input type="checkbox" checked={excluded} onChange={e => setExcluded(e.target.checked)} /> Add to exclusion list</label>
            <button onClick={addTarget} style={{ padding: '4px 14px', marginLeft: 'auto' }}>Add Target</button>
          </div>
        </div>
      </div>

      <div className="panel">
        <div className="panel-h">Import From File Or Text</div>
        <div className="panel-b" style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
          <input type="file" accept=".txt,.csv,.list" onChange={e => handleFile(e.target.files?.[0] || null)} style={{ fontSize: 12 }} />
          <textarea value={importContent} onChange={e => setImportContent(e.target.value)} placeholder="One target per line. Optional: value;type;notes" style={{ width: '100%', minHeight: 70, fontFamily: 'monospace', fontSize: 12, padding: 6 }} />
          <div style={{ display: 'flex', gap: 12, alignItems: 'center', fontSize: 12 }}>
            <label><input type="checkbox" checked={importScope} onChange={e => setImportScope(e.target.checked)} /> Add imported targets to scope</label>
            <button onClick={importTargets} style={{ padding: '4px 14px', marginLeft: 'auto' }}>Import</button>
          </div>
          {message && <div style={{ fontSize: 12, color: '#9cf' }}>{message}</div>}
        </div>
      </div>

      <div className="panel">
        <div className="panel-h">
          <span>Targets ({targets.length})</span>
          <span style={{ display: 'flex', gap: 8 }}>
            <input value={q} onChange={e => setQ(e.target.value)} placeholder="Search..." style={{ padding: 3, fontSize: 11 }} />
            <select value={typeFilter} onChange={e => setTypeFilter(e.target.value)} style={{ padding: 3, fontSize: 11 }}>
              <option value="">All types</option>
              <option value="domain">Domain</option>
              <option value="subdomain">Subdomain</option>
              <option value="ip">IP</option>
              <option value="cidr">CIDR</option>
              <option value="url">URL</option>
              <option value="wildcard">Wildcard</option>
              <option value="hostname">Hostname</option>
              <option value="asn">ASN</option>
              <option value="org">Organization</option>
              <option value="github_org">GitHub Org</option>
              <option value="cloud_account">Cloud Account</option>
            </select>
            <button onClick={load} style={{ padding: '2px 8px', fontSize: 11 }}>Refresh</button>
            <button onClick={exportTargets} style={{ padding: '2px 8px', fontSize: 11 }}>Export</button>
          </span>
        </div>
        <div className="panel-b">
          {loading ? <div style={{ color: '#888', fontSize: 12 }}>Loading...</div> : targets.length === 0 ? (
            <div style={{ color: '#888', fontSize: 12 }}>No targets yet. Add a target above or import from a file.</div>
          ) : (
            <div style={{ maxHeight: 360, overflow: 'auto' }}>
              <table style={{ width: '100%', fontSize: 12, borderCollapse: 'collapse' }}>
                <thead><tr style={{ borderBottom: '1px solid #444' }}>
                  <th style={{ textAlign: 'left', padding: 6 }}>Target</th>
                  <th style={{ textAlign: 'left', padding: 6 }}>Type</th>
                  <th style={{ textAlign: 'left', padding: 6 }}>Scope</th>
                  <th style={{ textAlign: 'left', padding: 6 }}>Notes</th>
                  <th style={{ textAlign: 'left', padding: 6 }}>Auth notes</th>
                  <th style={{ textAlign: 'left', padding: 6 }}>Crit</th>
                  <th style={{ textAlign: 'left', padding: 6 }}>Last seen</th>
                  <th style={{ textAlign: 'left', padding: 6 }}>Actions</th>
                </tr></thead>
                <tbody>
                  {targets.map(t => (
                    <tr key={t.id} style={{ borderBottom: '1px solid #222', opacity: t.excluded ? 0.6 : 1 }}>
                      <td style={{ padding: 6, fontFamily: 'monospace' }}>{t.value}</td>
                      <td style={{ padding: 6, color: '#9cf' }}>{t.type}</td>
                      <td style={{ padding: 6, color: t.in_scope ? '#6f6' : '#f88' }}>{t.in_scope ? 'In scope' : 'Out of scope'}</td>
                      <td style={{ padding: 6 }}>
                        {editId === t.id ? (
                          <input value={editNotes} onChange={e => setEditNotes(e.target.value)} style={{ width: '100%', fontSize: 11, padding: 2 }} />
                        ) : (t.notes || '-')}
                      </td>
                      <td style={{ padding: 6 }}>
                        {editId === t.id ? (
                          <input value={editAuth} onChange={e => setEditAuth(e.target.value)} style={{ width: '100%', fontSize: 11, padding: 2 }} />
                        ) : (t.authorization_notes || '-')}
                      </td>
                      <td style={{ padding: 6 }}>{t.criticality}</td>
                      <td style={{ padding: 6, color: '#666', fontSize: 11 }}>{t.last_seen}</td>
                      <td style={{ padding: 6, display: 'flex', gap: 4, flexWrap: 'wrap' }}>
                        {editId === t.id ? (
                          <>
                            <button style={{ padding: '2px 6px', fontSize: 11 }} onClick={() => saveEdit(t)}>Save</button>
                            <button style={{ padding: '2px 6px', fontSize: 11 }} onClick={() => setEditId(null)}>Cancel</button>
                          </>
                        ) : (
                          <button style={{ padding: '2px 6px', fontSize: 11 }} onClick={() => startEdit(t)}>Notes</button>
                        )}
                        <button style={{ padding: '2px 6px', fontSize: 11 }} onClick={() => toggleExcluded(t)}>{t.excluded ? 'Include' : 'Exclude'}</button>
                        <button style={{ padding: '2px 6px', fontSize: 11 }} onClick={() => removeTarget(t)}>Delete</button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>

      <div className="panel">
        <div className="panel-h">Recently Scanned Targets</div>
        <div className="panel-b">
          {recent.length === 0 ? <div style={{ color: '#888', fontSize: 12 }}>No recon runs recorded yet.</div> : (
            <table style={{ width: '100%', fontSize: 12, borderCollapse: 'collapse' }}>
              <thead><tr style={{ borderBottom: '1px solid #444' }}>
                <th style={{ textAlign: 'left', padding: 6 }}>Capability</th>
                <th style={{ textAlign: 'left', padding: 6 }}>Targets</th>
                <th style={{ textAlign: 'left', padding: 6 }}>Status</th>
                <th style={{ textAlign: 'left', padding: 6 }}>Results</th>
                <th style={{ textAlign: 'left', padding: 6 }}>Started</th>
              </tr></thead>
              <tbody>
                {recent.map(r => (
                  <tr key={r.id} style={{ borderBottom: '1px solid #222' }}>
                    <td style={{ padding: 6, color: '#9cf' }}>{r.kind}</td>
                    <td style={{ padding: 6, fontFamily: 'monospace', maxWidth: 360, wordBreak: 'break-all' }}>{r.query}</td>
                    <td style={{ padding: 6 }}>{r.status}</td>
                    <td style={{ padding: 6 }}>{r.result_count}</td>
                    <td style={{ padding: 6, color: '#666', fontSize: 11 }}>{r.started_at}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>
    </div>
  )
}

// ---------------------------------------------------------------------------
// 2. Asset Inventory
// ---------------------------------------------------------------------------

export function ReconInventoryScreen() {
  const activeProgramId = useAppStore(s => s.activeProgramId)
  const [items, setItems] = useState<any[]>([])
  const [stats, setStats] = useState<any>({ total: 0, by_type: {}, by_source: {} })
  const [q, setQ] = useState('')
  const [typeFilter, setTypeFilter] = useState('all')
  const [group, setGroup] = useState<'type' | 'none'>('type')
  const [loading, setLoading] = useState(false)
  const [searchInput, setSearchInput] = useState('')

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const params = new URLSearchParams()
      if (activeProgramId != null) params.set('program_id', String(activeProgramId))
      if (q) params.set('q', q)
      if (typeFilter && typeFilter !== 'all') params.set('type', typeFilter)
      params.set('limit', '2000')
      const res = await fetch(`/api/gui/recon/inventory?${params.toString()}`)
      const data = await res.json()
      setItems(Array.isArray(data.items) ? data.items : [])
      setStats(data.stats || { total: 0, by_type: {}, by_source: {} })
    } catch {
      setItems([])
    } finally {
      setLoading(false)
    }
  }, [activeProgramId, q, typeFilter])

  useEffect(() => { load() }, [load])

  const types = useMemo(() => Object.keys(stats.by_type || {}).sort(), [stats])

  const grouped = useMemo(() => {
    const map: Record<string, any[]> = {}
    for (const it of items) {
      const key = group === 'type' ? it.type : 'all'
      if (!map[key]) map[key] = []
      map[key].push(it)
    }
    return map
  }, [items, group])

  const exportJSON = () => downloadFile('asset-inventory.json', JSON.stringify(items, null, 2), 'application/json')
  const exportCSV = () => {
    const header = 'value,type,sources,first_seen,last_seen,metadata'
    const lines = items.map(it => [
      csvValue(it.value), csvValue(it.type), csvValue((it.sources || []).join(';')),
      csvValue(it.first_seen), csvValue(it.last_seen), csvValue(it.metadata || {}),
    ].join(','))
    downloadFile('asset-inventory.csv', [header, ...lines].join('\n'), 'text/csv')
  }

  return (
    <div style={{ padding: 12, display: 'flex', flexDirection: 'column', gap: 12 }}>
      <div>
        <h3 style={{ margin: 0 }}>Asset Inventory</h3>
        <div style={{ color: '#888', fontSize: 12 }}>Deduplicated inventory of domains, subdomains, IPs, hostnames, URLs, services, technologies, certificates, APIs and parameters.</div>
      </div>
      <div className="panel"><div className="panel-b">
        <div style={{ fontSize: 12, marginBottom: 8 }}><span style={{ color: '#888' }}>Total unique assets:</span> <b>{stats.total}</b></div>
        <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
          {Object.entries(stats.by_type || {}).sort((a: any, b: any) => b[1] - a[1]).map(([k, v]: any) => (
            <span key={k} onClick={() => setTypeFilter(k === typeFilter ? 'all' : k)} style={{
              cursor: 'pointer', padding: '2px 8px', borderRadius: 10, fontSize: 11,
              background: typeFilter === k ? '#2a4a6a' : '#222', border: '1px solid #333',
            }}>{k}: {v}</span>
          ))}
        </div>
      </div></div>
      <div className="panel">
        <div className="panel-h">
          <span>Assets ({items.length})</span>
          <span style={{ display: 'flex', gap: 8 }}>
            <input value={searchInput} onChange={e => setSearchInput(e.target.value)} onKeyDown={e => { if (e.key === 'Enter') setQ(searchInput) }} placeholder="Search value, source, metadata..." style={{ padding: 3, fontSize: 11, width: 200 }} />
            <button onClick={() => setQ(searchInput)} style={{ padding: '2px 8px', fontSize: 11 }}>Search</button>
            <select value={typeFilter} onChange={e => setTypeFilter(e.target.value)} style={{ padding: 3, fontSize: 11 }}>
              <option value="all">All types</option>
              {types.map(t => <option key={t} value={t}>{t}</option>)}
            </select>
            <select value={group} onChange={e => setGroup(e.target.value as 'type' | 'none')} style={{ padding: 3, fontSize: 11 }}>
              <option value="type">Group by type</option>
              <option value="none">No grouping</option>
            </select>
            <button onClick={load} style={{ padding: '2px 8px', fontSize: 11 }}>Refresh</button>
            <button onClick={exportJSON} style={{ padding: '2px 8px', fontSize: 11 }}>Export JSON</button>
            <button onClick={exportCSV} style={{ padding: '2px 8px', fontSize: 11 }}>Export CSV</button>
          </span>
        </div>
        <div className="panel-b">
          {loading ? <div style={{ color: '#888', fontSize: 12 }}>Loading...</div> : items.length === 0 ? (
            <div style={{ color: '#888', fontSize: 12 }}>No assets discovered yet. Run a reconnaissance capability first.</div>
          ) : (
            <div style={{ maxHeight: 460, overflow: 'auto' }}>
              {Object.entries(grouped).map(([g, rows]) => (
                <div key={g} style={{ marginBottom: 12 }}>
                  {group === 'type' && <div style={{ fontSize: 12, fontWeight: 'bold', color: '#9cf', marginBottom: 4 }}>{g} ({rows.length})</div>}
                  <table style={{ width: '100%', fontSize: 12, borderCollapse: 'collapse' }}>
                    <thead><tr style={{ borderBottom: '1px solid #444' }}>
                      <th style={{ textAlign: 'left', padding: 5 }}>Value</th>
                      <th style={{ textAlign: 'left', padding: 5, width: 110 }}>Type</th>
                      <th style={{ textAlign: 'left', padding: 5, width: 180 }}>Sources</th>
                      <th style={{ textAlign: 'left', padding: 5, width: 150 }}>Last seen</th>
                      <th style={{ textAlign: 'left', padding: 5 }}>Metadata</th>
                    </tr></thead>
                    <tbody>
                      {rows.map((it: any) => (
                        <tr key={`${it.type}:${it.value}`} style={{ borderBottom: '1px solid #222' }}>
                          <td style={{ padding: 5, fontFamily: 'monospace', wordBreak: 'break-all' }}>{it.value}</td>
                          <td style={{ padding: 5, color: '#9cf' }}>{it.type}</td>
                          <td style={{ padding: 5, color: '#888' }}>{(it.sources || []).join(', ')}</td>
                          <td style={{ padding: 5, color: '#666', fontSize: 11 }}>{it.last_seen}</td>
                          <td style={{ padding: 5, fontSize: 11, color: '#aaa' }}>
                            <details>
                              <summary style={{ cursor: 'pointer', color: '#4a9eff' }}>View</summary>
                              <pre style={{ margin: 0, whiteSpace: 'pre-wrap', wordBreak: 'break-all', fontSize: 10 }}>{JSON.stringify(it.metadata || {}, null, 1)}</pre>
                            </details>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  )
}

// ---------------------------------------------------------------------------
// 16. Asset Relationship Mapping
// ---------------------------------------------------------------------------

const TYPE_COLORS: Record<string, string> = {
  domain: '#4a9eff', subdomain: '#9cf', ip: '#f0ad4e', service: '#5bc0de',
  technology: '#9b59b6', url: '#2ecc71', certificate: '#e67e22',
  api_endpoint: '#e84393', parameter: '#f1c40f', cloud_provider: '#1abc9c',
  nameserver: '#aaa', mailserver: '#bbb', port: '#f0ad4e',
}

export function ReconRelationshipsScreen() {
  const activeProgramId = useAppStore(s => s.activeProgramId)
  const programQS = activeProgramId != null ? `?program_id=${activeProgramId}` : ''
  const [graph, setGraph] = useState<any>({ nodes: [], edges: [] })
  const [selected, setSelected] = useState('')
  const [detail, setDetail] = useState<any>(null)
  const [search, setSearch] = useState('')
  const [loading, setLoading] = useState(false)

  const loadGraph = useCallback(async () => {
    setLoading(true)
    try {
      const res = await fetch(`/api/gui/recon/relationships${programQS}`)
      setGraph(await res.json())
    } catch {
      setGraph({ nodes: [], edges: [] })
    } finally {
      setLoading(false)
    }
  }, [programQS])

  useEffect(() => { loadGraph() }, [loadGraph])

  const selectAsset = async (value: string) => {
    setSelected(value)
    try {
      const res = await fetch(`/api/gui/recon/relationships?asset=${encodeURIComponent(value)}${activeProgramId != null ? `&program_id=${activeProgramId}` : ''}`)
      setDetail(await res.json())
    } catch {
      setDetail({ related: [], metadata: {} })
    }
  }

  const nodes = useMemo(() => {
    const all: any[] = graph.nodes || []
    const q = search.trim().toLowerCase()
    return q ? all.filter((n: any) => String(n.value).toLowerCase().includes(q)) : all
  }, [graph, search])

  const related: any[] = detail?.related || []
  const cx = 300
  const cy = 170
  const radius = 125

  return (
    <div style={{ padding: 12, display: 'flex', flexDirection: 'column', gap: 12 }}>
      <div>
        <h3 style={{ margin: 0 }}>Asset Relationship Mapping</h3>
        <div style={{ color: '#888', fontSize: 12 }}>Select an asset to visualize and inspect its related entities and metadata.</div>
      </div>
      <div style={{ display: 'grid', gridTemplateColumns: '260px 1fr', gap: 12 }}>
        <div className="panel">
          <div className="panel-h">
            <span>Assets ({nodes.length})</span>
            <button onClick={loadGraph} style={{ padding: '2px 8px', fontSize: 11 }}>Refresh</button>
          </div>
          <div className="panel-b">
            <input value={search} onChange={e => setSearch(e.target.value)} placeholder="Filter assets..." style={{ width: '100%', padding: 4, fontSize: 11, marginBottom: 8 }} />
            {loading ? <div style={{ color: '#888', fontSize: 12 }}>Loading...</div> : nodes.length === 0 ? (
              <div style={{ color: '#888', fontSize: 12 }}>No relationships yet. Run recon capabilities to build relationships.</div>
            ) : (
              <div style={{ maxHeight: 460, overflow: 'auto' }}>
                {nodes.map((n: any) => (
                  <div key={n.id} onClick={() => selectAsset(n.value)} style={{
                    cursor: 'pointer', padding: '4px 6px', fontSize: 12, borderRadius: 4,
                    background: selected === n.value ? '#2a4a6a' : 'transparent',
                  }}>
                    <span style={{ color: TYPE_COLORS[n.type] || '#aaa', marginRight: 6 }}>●</span>
                    <span style={{ fontFamily: 'monospace' }}>{n.value}</span>
                    <span style={{ color: '#666', fontSize: 10, marginLeft: 6 }}>{n.type}</span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>

        <div className="panel">
          <div className="panel-h">{selected ? `Relations for ${selected}` : 'Relationship View'}</div>
          <div className="panel-b">
            {!selected ? (
              <div style={{ color: '#888', fontSize: 12 }}>
                Select an asset from the list to see its relationships and metadata. Total relations: {(graph.edges || []).length}.
                {Array.isArray(detail?.related) && detail.related.length === 0 && detail ? <div style={{ marginTop: 8 }}>No relationships recorded for this asset.</div> : null}
              </div>
            ) : (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
                <svg viewBox="0 0 600 340" style={{ width: '100%', maxHeight: 360, background: '#111', borderRadius: 6, border: '1px solid #222' }}>
                  {related.slice(0, 12).map((r: any, i: number) => {
                    const total = Math.min(related.length, 12)
                    const angle = (2 * Math.PI * i) / Math.max(1, total) - Math.PI / 2
                    const x = cx + radius * Math.cos(angle)
                    const y = cy + radius * Math.sin(angle)
                    return (
                      <g key={`${r.value}-${i}`} onClick={() => selectAsset(r.value)} style={{ cursor: 'pointer' }}>
                        <line x1={cx} y1={cy} x2={x} y2={y} stroke="#555" strokeWidth="1" />
                        <circle cx={x} cy={y} r="10" fill={TYPE_COLORS[r.type] || '#888'} />
                        <text x={x} y={y + 22} textAnchor="middle" fontSize="8" fill="#ccc">{(r.value || '').slice(0, 26)}</text>
                        <text x={x} y={y + 31} textAnchor="middle" fontSize="7" fill="#777">{r.relation}</text>
                      </g>
                    )
                  })}
                  <circle cx={cx} cy={cy} r="16" fill="#4a9eff" />
                  <text x={cx} y={cy + 30} textAnchor="middle" fontSize="9" fill="#fff">{selected.slice(0, 34)}</text>
                </svg>
                <div>
                  <div style={{ fontSize: 12, fontWeight: 'bold', marginBottom: 4 }}>Related entities ({related.length})</div>
                  {related.length === 0 ? <div style={{ color: '#888', fontSize: 12 }}>No direct relations.</div> : (
                    <table style={{ width: '100%', fontSize: 12, borderCollapse: 'collapse' }}>
                      <thead><tr style={{ borderBottom: '1px solid #444' }}>
                        <th style={{ textAlign: 'left', padding: 5 }}>Relation</th>
                        <th style={{ textAlign: 'left', padding: 5 }}>Entity</th>
                        <th style={{ textAlign: 'left', padding: 5 }}>Type</th>
                        <th style={{ textAlign: 'left', padding: 5 }}>Direction</th>
                      </tr></thead>
                      <tbody>
                        {related.map((r: any, i: number) => (
                          <tr key={i} style={{ borderBottom: '1px solid #222', cursor: 'pointer' }} onClick={() => selectAsset(r.value)}>
                            <td style={{ padding: 5 }}>{r.relation}</td>
                            <td style={{ padding: 5, fontFamily: 'monospace' }}>{r.value}</td>
                            <td style={{ padding: 5, color: '#9cf' }}>{r.type}</td>
                            <td style={{ padding: 5, color: '#888' }}>{r.direction}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  )}
                </div>
                <div>
                  <div style={{ fontSize: 12, fontWeight: 'bold', marginBottom: 4 }}>Metadata</div>
                  <pre style={{ background: '#111', padding: 8, borderRadius: 4, fontSize: 10, maxHeight: 160, overflow: 'auto', margin: 0 }}>{JSON.stringify(detail?.metadata || {}, null, 2)}</pre>
                </div>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  )
}

// ---------------------------------------------------------------------------
// 17. Recon Statistics
// ---------------------------------------------------------------------------

const STAT_LABELS: Array<[string, string]> = [
  ['assets', 'Assets discovered'], ['targets', 'Targets'], ['domains', 'Domains'],
  ['subdomains', 'Subdomains'], ['hostnames', 'Hostnames'], ['ips', 'IP addresses'],
  ['urls', 'URLs'], ['services', 'Services'], ['technologies', 'Technologies'],
  ['certificates', 'Certificates'], ['dns_records', 'DNS records'],
  ['port_observations', 'Port observations'], ['parameters', 'Parameters'],
  ['apis', 'APIs'], ['auth_surfaces', 'Auth surfaces'], ['cloud', 'Cloud assets'],
  ['relationships', 'Relationships'], ['recon_runs', 'Recon runs'],
  ['active_scans', 'Active scans'], ['completed_runs', 'Completed runs'],
  ['failed_runs', 'Failed runs'], ['errors', 'Errors'], ['warnings', 'Warnings'],
]

export function ReconStatsScreen() {
  const activeProgramId = useAppStore(s => s.activeProgramId)
  const [stats, setStats] = useState<Record<string, number>>({})
  const [updatedAt, setUpdatedAt] = useState('')

  const load = useCallback(async () => {
    try {
      const res = await fetch(`/api/gui/recon/stats${activeProgramId != null ? `?program_id=${activeProgramId}` : ''}`)
      const data = await res.json()
      setStats(data.stats || {})
      setUpdatedAt(new Date().toLocaleTimeString())
    } catch {
      // ignore
    }
  }, [activeProgramId])

  const visible = useReconVisible()

  useEffect(() => {
    if (!visible) return
    load()
    const t = window.setInterval(load, 5000)
    return () => window.clearInterval(t)
  }, [load, visible])

  return (
    <div style={{ padding: 12, display: 'flex', flexDirection: 'column', gap: 12 }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <div>
          <h3 style={{ margin: 0 }}>Recon Statistics</h3>
          <div style={{ color: '#888', fontSize: 12 }}>Live counts updated every 5 seconds. Last update: {updatedAt || '-'}</div>
        </div>
        <button onClick={load} style={{ padding: '4px 12px', fontSize: 12 }}>Refresh</button>
      </div>
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(170px, 1fr))', gap: 10 }}>
        {STAT_LABELS.map(([key, label]) => (
          <div className="panel" key={key}>
            <div className="panel-b" style={{ padding: 10 }}>
              <div style={{ fontSize: 11, color: '#888' }}>{label}</div>
              <div style={{ fontSize: 22, fontWeight: 'bold' }}>{stats[key] ?? 0}</div>
            </div>
          </div>
        ))}
      </div>
    </div>
  )
}

// ---------------------------------------------------------------------------
// 18. Recon History
// ---------------------------------------------------------------------------

interface ReconHistoryScreenProps {
  capabilities: Array<{ id: string; label: string }>
  onRerun: (capId: string, targets: string[]) => void
}

export function ReconHistoryScreen({ capabilities, onRerun }: ReconHistoryScreenProps) {
  const activeProgramId = useAppStore(s => s.activeProgramId)
  const [runs, setRuns] = useState<any[]>([])
  const [loading, setLoading] = useState(false)
  const [capFilter, setCapFilter] = useState('')
  const [statusFilter, setStatusFilter] = useState('')
  const [search, setSearch] = useState('')
  const [details, setDetails] = useState<any>(null)
  const [compareIds, setCompareIds] = useState<number[]>([])
  const [compareResult, setCompareResult] = useState<any>(null)
  const [message, setMessage] = useState('')

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const params = new URLSearchParams()
      if (activeProgramId != null) params.set('program_id', String(activeProgramId))
      if (capFilter) params.set('capability', capFilter)
      const res = await fetch(`/api/gui/recon/history?${params.toString()}`)
      const data = await res.json()
      setRuns(Array.isArray(data.runs) ? data.runs : [])
    } catch {
      setRuns([])
    } finally {
      setLoading(false)
    }
  }, [activeProgramId, capFilter])

  useEffect(() => { load() }, [load])

  const capLabel = (id: string) => capabilities.find(c => c.id === id)?.label || id

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase()
    return runs.filter(r => {
      if (statusFilter && r.status !== statusFilter) return false
      if (!q) return true
      return `${r.kind} ${r.query} ${r.status}`.toLowerCase().includes(q)
    })
  }, [runs, search, statusFilter])

  const viewDetails = async (run: any) => {
    if (!run.run_id) { setDetails({ status: 'error', error: 'This run has no stored logs.' }); return }
    try {
      const res = await fetch(`/api/gui/recon/runs/details?run_id=${encodeURIComponent(run.run_id)}${activeProgramId != null ? `&program_id=${activeProgramId}` : ''}`)
      setDetails(await res.json())
    } catch (e: any) {
      setDetails({ status: 'error', error: e?.message || 'failed' })
    }
  }

  const toggleCompare = (id: number) => {
    setCompareIds(prev => prev.includes(id) ? prev.filter(x => x !== id) : [...prev.slice(-1), id])
    setCompareResult(null)
  }

  const compare = async () => {
    if (compareIds.length < 2) return
    try {
      const res = await fetch('/api/gui/recon/history/compare', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ source_ids: compareIds, ...(activeProgramId != null ? { program_id: activeProgramId } : {}) }),
      })
      setCompareResult(await res.json())
    } catch (e: any) {
      setCompareResult({ status: 'error', error: e?.message || 'compare failed' })
    }
  }

  const deleteRun = async (id: number) => {
    try {
      const res = await fetch(`/api/gui/recon/history/${id}`, { method: 'DELETE' })
      const data = await res.json()
      if (data.status === 'ok') {
        setRuns(prev => prev.filter(r => r.id !== id))
        setMessage(`Deleted run #${id}`)
      }
    } catch (e: any) {
      setMessage(e?.message || 'Delete failed')
    }
  }

  const rerun = (run: any) => {
    if (!capabilities.some(c => c.id === run.kind)) {
      setMessage(`Capability ${run.kind} is not a streaming capability.`)
      return
    }
    const targets = String(run.query || '').split(',').map((s: string) => s.trim()).filter(Boolean)
    if (!targets.length) { setMessage('No targets stored for this run.'); return }
    onRerun(run.kind, targets)
  }

  const exportRun = async (run: any) => {
    try {
      const res = await fetch(`/api/gui/recon/runs/details?run_id=${encodeURIComponent(run.run_id || '')}${activeProgramId != null ? `&program_id=${activeProgramId}` : ''}`)
      const data = await res.json()
      downloadFile(`run-${run.id}.json`, JSON.stringify(data, null, 2), 'application/json')
    } catch (e: any) {
      setMessage(e?.message || 'Export failed')
    }
  }

  return (
    <div style={{ padding: 12, display: 'flex', flexDirection: 'column', gap: 12 }}>
      <div>
        <h3 style={{ margin: 0 }}>Recon History</h3>
        <div style={{ color: '#888', fontSize: 12 }}>Stored execution history: target, configuration query, timing, results, logs and statistics. Re-run, compare, export or delete runs.</div>
      </div>
      <div className="panel">
        <div className="panel-h">
          <span>Runs ({filtered.length})</span>
          <span style={{ display: 'flex', gap: 8 }}>
            <input value={search} onChange={e => setSearch(e.target.value)} placeholder="Search targets..." style={{ padding: 3, fontSize: 11 }} />
            <select value={capFilter} onChange={e => setCapFilter(e.target.value)} style={{ padding: 3, fontSize: 11 }}>
              <option value="">All capabilities</option>
              {capabilities.map(c => <option key={c.id} value={c.id}>{c.label}</option>)}
            </select>
            <select value={statusFilter} onChange={e => setStatusFilter(e.target.value)} style={{ padding: 3, fontSize: 11 }}>
              <option value="">All status</option>
              <option value="completed">completed</option>
              <option value="running">running</option>
              <option value="failed">failed</option>
              <option value="cancelled">cancelled</option>
            </select>
            <button onClick={load} style={{ padding: '2px 8px', fontSize: 11 }}>Refresh</button>
            <button onClick={compare} disabled={compareIds.length < 2} style={{ padding: '2px 8px', fontSize: 11 }}>Compare ({compareIds.length})</button>
          </span>
        </div>
        <div className="panel-b">
          {message && <div style={{ fontSize: 12, color: '#9cf', marginBottom: 8 }}>{message}</div>}
          {loading ? <div style={{ color: '#888', fontSize: 12 }}>Loading...</div> : filtered.length === 0 ? (
            <div style={{ color: '#888', fontSize: 12 }}>No recon runs recorded yet.</div>
          ) : (
            <div style={{ maxHeight: 380, overflow: 'auto' }}>
              <table style={{ width: '100%', fontSize: 12, borderCollapse: 'collapse' }}>
                <thead><tr style={{ borderBottom: '1px solid #444', position: 'sticky', top: 0, background: '#1a1a1a' }}>
                  <th style={{ width: 24, padding: 6 }}></th>
                  <th style={{ textAlign: 'left', padding: 6 }}>Capability</th>
                  <th style={{ textAlign: 'left', padding: 6 }}>Targets</th>
                  <th style={{ textAlign: 'left', padding: 6 }}>Status</th>
                  <th style={{ textAlign: 'left', padding: 6 }}>Results</th>
                  <th style={{ textAlign: 'left', padding: 6 }}>Duration</th>
                  <th style={{ textAlign: 'left', padding: 6 }}>Start</th>
                  <th style={{ textAlign: 'left', padding: 6 }}>End</th>
                  <th style={{ textAlign: 'left', padding: 6 }}>Actions</th>
                </tr></thead>
                <tbody>
                  {filtered.map(r => (
                    <tr key={r.id} style={{ borderBottom: '1px solid #222' }}>
                      <td style={{ padding: 6 }}><input type="checkbox" checked={compareIds.includes(r.id)} onChange={() => toggleCompare(r.id)} /></td>
                      <td style={{ padding: 6, color: '#9cf' }}>{capLabel(r.kind)}</td>
                      <td style={{ padding: 6, fontFamily: 'monospace', maxWidth: 260, wordBreak: 'break-all' }}>{r.query}</td>
                      <td style={{ padding: 6 }}>{r.status}</td>
                      <td style={{ padding: 6 }}>{r.result_count}</td>
                      <td style={{ padding: 6 }}>{r.duration_seconds != null ? `${r.duration_seconds}s` : '-'}</td>
                      <td style={{ padding: 6, color: '#666', fontSize: 11 }}>{r.started_at}</td>
                      <td style={{ padding: 6, color: '#666', fontSize: 11 }}>{r.finished_at || '-'}</td>
                      <td style={{ padding: 6, display: 'flex', gap: 4, flexWrap: 'wrap' }}>
                        <button style={{ padding: '2px 6px', fontSize: 11 }} onClick={() => viewDetails(r)}>View</button>
                        <button style={{ padding: '2px 6px', fontSize: 11 }} onClick={() => rerun(r)}>Re-run</button>
                        <button style={{ padding: '2px 6px', fontSize: 11 }} onClick={() => exportRun(r)}>Export</button>
                        <button style={{ padding: '2px 6px', fontSize: 11 }} onClick={() => deleteRun(r.id)}>Delete</button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {details && (
            <div className="panel" style={{ marginTop: 10 }}>
              <div className="panel-h">
                <span>Run Details{details.run_id ? `: ${details.run_id}` : ''}</span>
                <button style={{ padding: '2px 8px', fontSize: 11 }} onClick={() => setDetails(null)}>Close</button>
              </div>
              <div className="panel-b">
                {details.status === 'error' ? <div style={{ color: '#f66', fontSize: 12 }}>{details.error}</div> : (
                  <>
                    <div style={{ fontSize: 12, color: '#888', marginBottom: 8 }}>
                      Findings: {details.findings?.length || 0} | Logs: {details.logs?.length || 0}
                      {details.source?.duration_seconds != null ? ` | Duration: ${details.source.duration_seconds}s` : ''}
                    </div>
                    <details open>
                      <summary style={{ cursor: 'pointer', fontSize: 12, color: '#4a9eff' }}>Logs</summary>
                      <div style={{ maxHeight: 180, overflow: 'auto', background: '#111', padding: 8, borderRadius: 4, marginTop: 4, fontFamily: 'monospace', fontSize: 10 }}>
                        {(details.logs || []).map((l: string, i: number) => <div key={i}>{l}</div>)}
                        {(details.logs || []).length === 0 && <div style={{ color: '#555' }}>No logs stored.</div>}
                      </div>
                    </details>
                    <details style={{ marginTop: 8 }}>
                      <summary style={{ cursor: 'pointer', fontSize: 12, color: '#4a9eff' }}>Results</summary>
                      <div style={{ maxHeight: 200, overflow: 'auto', background: '#111', padding: 8, borderRadius: 4, marginTop: 4, fontSize: 11 }}>
                        {(details.findings || []).map((f: any, i: number) => (
                          <div key={i} style={{ borderBottom: '1px solid #222', padding: '3px 0' }}>
                            <span style={{ fontFamily: 'monospace' }}>{f.value}</span>
                            <span style={{ color: '#9cf', marginLeft: 8 }}>{f.kind || f.type || ''}</span>
                          </div>
                        ))}
                      </div>
                    </details>
                  </>
                )}
              </div>
            </div>
          )}
          {compareResult && (
            <div className="panel" style={{ marginTop: 10 }}>
              <div className="panel-h">
                <span>Compare</span>
                <button style={{ padding: '2px 8px', fontSize: 11 }} onClick={() => setCompareResult(null)}>Close</button>
              </div>
              <div className="panel-b" style={{ fontSize: 12 }}>
                {compareResult.status === 'error' ? <div style={{ color: '#f66' }}>{compareResult.error}</div> : (
                  <>
                    <div style={{ marginBottom: 6 }}>Run A #{compareResult.run_a} ({compareResult.counts.a}) vs Run B #{compareResult.run_b} ({compareResult.counts.b})</div>
                    <div style={{ color: '#6f6' }}>Added: {compareResult.counts.added}</div>
                    <div style={{ fontFamily: 'monospace', fontSize: 11, maxHeight: 80, overflow: 'auto' }}>{(compareResult.added || []).join(', ') || '-'}</div>
                    <div style={{ color: '#f88', marginTop: 6 }}>Removed: {compareResult.counts.removed}</div>
                    <div style={{ fontFamily: 'monospace', fontSize: 11, maxHeight: 80, overflow: 'auto' }}>{(compareResult.removed || []).join(', ') || '-'}</div>
                    <div style={{ color: '#aaa', marginTop: 6 }}>Common: {compareResult.counts.common}</div>
                  </>
                )}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  )
}

// ---------------------------------------------------------------------------
// 19. Feed Results (handoff queue)
// ---------------------------------------------------------------------------

interface ReconFeedResultsScreenProps {
  capabilities: ReconCapability[]
  fedValues: Record<string, string[]>
  onOpen: (capId: string) => void
  onClear: (capId: string) => void
}

export function ReconFeedResultsScreen({ capabilities, fedValues, onOpen, onClear }: ReconFeedResultsScreenProps) {
  const entries = Object.entries(fedValues).filter(([, vals]) => vals && vals.length > 0)
  const labelFor = (id: string) => capabilities.find(c => c.id === id)?.label || id
  const ref = useRef<HTMLDivElement | null>(null)
  useEffect(() => { ref.current?.focus() }, [])
  return (
    <div style={{ padding: 12, display: 'flex', flexDirection: 'column', gap: 12 }} ref={ref}>
      <div>
        <h3 style={{ margin: 0 }}>Feed Results</h3>
        <div style={{ color: '#888', fontSize: 12 }}>
          Every capability can forward selected, filtered or full result sets to another capability. Forwarding only prepares the target input. It never runs the next capability automatically.
        </div>
      </div>
      <div className="panel">
        <div className="panel-h">Prepared Input Queues ({entries.length})</div>
        <div className="panel-b">
          {entries.length === 0 ? (
            <div style={{ color: '#888', fontSize: 12 }}>
              No fed inputs yet. Open any capability, run it, then use the "Feed Results To" panel in its Findings tab.
            </div>
          ) : entries.map(([capId, vals]) => (
            <div key={capId} style={{ border: '1px solid #333', borderRadius: 6, padding: 8, marginBottom: 8 }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 4 }}>
                <b style={{ fontSize: 12 }}>{labelFor(capId)}</b>
                <span style={{ display: 'flex', gap: 6 }}>
                  <button style={{ padding: '2px 8px', fontSize: 11 }} onClick={() => onOpen(capId)}>Open Workspace</button>
                  <button style={{ padding: '2px 8px', fontSize: 11 }} onClick={() => onClear(capId)}>Clear</button>
                </span>
              </div>
              <div style={{ fontSize: 11, color: '#888', fontFamily: 'monospace', maxHeight: 80, overflow: 'auto' }}>
                {vals.slice(0, 40).join(', ')}{vals.length > 40 ? ` ... (+${vals.length - 40})` : ''}
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  )
}
