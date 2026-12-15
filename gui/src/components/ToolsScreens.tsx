import { useState, useEffect, useCallback } from 'react'
import { useApi } from '../hooks/useApi'
import { useAppStore } from '../store/appStore'
import { useNotifyStore } from '../store/notifyStore'
import { PageHeader } from './PageHeader'
import { Panel } from './Panel'
import { DataTable } from './DataTable'

function pretty(value: unknown): string {
  try {
    return JSON.stringify(value, null, 2)
  } catch {
    return String(value ?? '')
  }
}

function PreBlock({ value }: { value: unknown }) {
  return (
    <pre style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-word', maxHeight: 360, overflow: 'auto', marginTop: 10 }}>
      {typeof value === 'string' ? value : pretty(value)}
    </pre>
  )
}

type RowData = Record<string, unknown>

interface PreviewData {
  status: string
  lines?: string[]
  error?: string
  [k: string]: unknown
}

interface ScopeResult {
  status?: string
  in_scope?: unknown
  host?: unknown
  verdicts?: Array<Record<string, unknown>>
  [k: string]: unknown
}
// ---------------------------------------------------------------------------
export function ToolsScreen({ subtabId }: { subtabId?: string }) {
  const tab = subtabId && ['proxy', 'wordlists', 'webhook'].includes(subtabId) ? subtabId : 'proxy'
  return (
    <div>
      <PageHeader
        title="Tools"
        description="Operator testers: proxy connectivity, wordlist management and webhook delivery checks."
        meta={<div>{tab}</div>}
      />
      {tab === 'proxy' && <ProxyPanel />}
      {tab === 'wordlists' && <WordlistPanel />}
      {tab === 'webhook' && <WebhookPanel />}
    </div>
  )
}

function ProxyPanel() {
  const { guiPost } = useApi()
  const { notify } = useNotifyStore()
  const [proxy, setProxy] = useState('')
  const [url, setUrl] = useState('https://api.ipify.org/?format=json')
  const [result, setResult] = useState<unknown>(null)
  const [busy, setBusy] = useState(false)

  const test = async () => {
    setBusy(true)
    try {
      const r = await guiPost('/gui/tools/proxy-test', { proxy: proxy.trim(), url: url.trim() })
      setResult(r)
      if (r?.status !== 'ok') notify('error', 'Proxy Tester', r?.error || 'Proxy test failed')
    } catch (e) {
      notify('error', 'Proxy Tester', (e as Error)?.message || 'Proxy test failed')
    } finally {
      setBusy(false)
    }
  }

  return (
    <Panel title="Proxy Tester">
      <div className="formgrid">
        <label>Proxy URL
          <input value={proxy} onChange={(e) => setProxy(e.target.value)} placeholder="http://127.0.0.1:8080" />
        </label>
        <label>Target URL
          <input value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://api.ipify.org/?format=json" />
        </label>
      </div>
      <div className="rowfoot" style={{ marginTop: 10 }}>
        <button className="primary" onClick={test} disabled={busy || !proxy.trim()}>Test Proxy</button>
      </div>
      {result != null && <PreBlock value={result} />}
    </Panel>
  )
}

function WordlistPanel() {
  const { guiGet, guiPost, guiDelete } = useApi()
  const { notify } = useNotifyStore()
  const [lists, setLists] = useState<RowData[]>([])
  const [name, setName] = useState('')
  const [content, setContent] = useState('')
  const [preview, setPreview] = useState<PreviewData | null>(null)
  const [loading, setLoading] = useState(false)
  const [busy, setBusy] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const r = await guiGet('/gui/tools/wordlists')
      setLists(Array.isArray(r?.wordlists) ? r.wordlists : [])
    } catch {
      setLists([])
    } finally {
      setLoading(false)
    }
  }, [guiGet])

  useEffect(() => { load() }, [load])

  const upload = async () => {
    if (!name.trim()) { notify('error', 'Wordlists', 'File name required'); return }
    setBusy(true)
    try {
      const r = await guiPost('/gui/tools/wordlists/upload', { name: name.trim(), content })
      if (r?.status === 'ok') {
        notify('success', 'Wordlists', `Saved ${r.name} (${r.lines} lines)`)
        setName(''); setContent('')
        await load()
      } else {
        notify('error', 'Wordlists', r?.error || 'Upload failed')
      }
    } catch (e) {
      notify('error', 'Wordlists', (e as Error)?.message || 'Upload failed')
    } finally {
      setBusy(false)
    }
  }

  const showPreview = async (path: string) => {
    try {
      const r = await guiGet(`/gui/tools/wordlists/preview?path=${encodeURIComponent(path)}&limit=100`)
      setPreview(r?.status === 'ok' ? r : { status: 'error', error: r?.error || 'Preview failed' })
    } catch (e) {
      notify('error', 'Wordlists', (e as Error)?.message || 'Preview failed')
    }
  }

  const remove = async (path: string) => {
    if (!window.confirm(`Delete managed wordlist "${path}"?`)) return
    setBusy(true)
    try {
      const r = await guiDelete(`/gui/tools/wordlists?path=${encodeURIComponent(path)}`)
      if (r?.status === 'ok') {
        notify('info', 'Wordlists', 'Wordlist deleted')
        setPreview(null)
        await load()
      } else {
        notify('error', 'Wordlists', r?.error || 'Delete failed')
      }
    } catch (e) {
      notify('error', 'Wordlists', (e as Error)?.message || 'Delete failed')
    } finally {
      setBusy(false)
    }
  }

  return (
    <>
      <Panel title="Upload Wordlist">
        <div className="formgrid">
          <label>File name
            <input value={name} onChange={(e) => setName(e.target.value)} placeholder="custom.txt" />
          </label>
          <label>Content (one entry per line)
            <textarea value={content} onChange={(e) => setContent(e.target.value)} rows={6} placeholder={'admin\nlogin\n…'} />
          </label>
        </div>
        <div className="rowfoot" style={{ marginTop: 10 }}>
          <button className="primary" onClick={upload} disabled={busy}>Upload</button>
        </div>
      </Panel>
      <div className="section-title">Wordlists</div>
      <DataTable
        columns={[
          { key: 'name', label: 'Name' },
          { key: 'path', label: 'Path' },
          { key: 'size', label: 'Size (bytes)' },
          { key: 'lines', label: 'Lines' },
          { key: 'managed', label: 'Managed' },
          { key: 'actions', label: '' }
        ]}
        data={lists.map((l) => ({
          ...l,
          managed: l.managed ? 'yes' : 'config',
          actions: (
            <span>
              <button className="ghost" onClick={() => showPreview(String(l.path))}>Preview</button>{' '}
              {!!l.managed && <button className="ghost" onClick={() => remove(String(l.path))} disabled={busy}>Delete</button>}
            </span>
          )
        }))}
        loading={loading}
      />
      {preview && (
        <Panel title="Preview">
          {preview.status === 'ok' ? (
            <pre style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-word', maxHeight: 300, overflow: 'auto', margin: 0 }}>
              {(preview.lines ?? []).join('\n')}
            </pre>
          ) : (
            <div role="alert">{preview.error}</div>
          )}
        </Panel>
      )}
    </>
  )
}

function WebhookPanel() {
  const { guiPost } = useApi()
  const { notify } = useNotifyStore()
  const [url, setUrl] = useState('')
  const [method, setMethod] = useState('POST')
  const [headers, setHeaders] = useState('{}')
  const [body, setBody] = useState('')
  const [result, setResult] = useState<unknown>(null)
  const [busy, setBusy] = useState(false)

  const send = async () => {
    let parsedHeaders: unknown = {}
    try {
      parsedHeaders = headers.trim() ? JSON.parse(headers) : {}
    } catch {
      notify('error', 'Webhook Tester', 'Headers must be valid JSON')
      return
    }
    let parsedBody: unknown = body
    if (body.trim()) {
      try {
        parsedBody = JSON.parse(body)
      } catch {
        parsedBody = body
      }
    }
    setBusy(true)
    try {
      const r = await guiPost('/gui/tools/webhook-test', {
        url: url.trim(), method, headers: parsedHeaders, body: parsedBody
      })
      setResult(r)
      if (r?.status !== 'ok') notify('error', 'Webhook Tester', r?.error || 'Webhook test failed')
    } catch (e) {
      notify('error', 'Webhook Tester', (e as Error)?.message || 'Webhook test failed')
    } finally {
      setBusy(false)
    }
  }

  return (
    <Panel title="Webhook Tester">
      <div className="formgrid">
        <label>Method
          <select value={method} onChange={(e) => setMethod(e.target.value)}>
            {['GET', 'POST', 'PUT', 'PATCH', 'DELETE'].map((m) => <option key={m} value={m}>{m}</option>)}
          </select>
        </label>
        <label>URL
          <input value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://example.com/hook" />
        </label>
        <label>Headers (JSON)
          <textarea value={headers} onChange={(e) => setHeaders(e.target.value)} rows={3} />
        </label>
        <label>Body (JSON or text)
          <textarea value={body} onChange={(e) => setBody(e.target.value)} rows={5} placeholder='{"hello": "world"}' />
        </label>
      </div>
      <div className="rowfoot" style={{ marginTop: 10 }}>
        <button className="primary" onClick={send} disabled={busy || !url.trim()}>Send Request</button>
      </div>
      {result != null && <PreBlock value={result} />}
    </Panel>
  )
}

// ---------------------------------------------------------------------------
// Scope tester: explains the verdict for a host against program scope rules.
// ---------------------------------------------------------------------------
export function ScopeTesterScreen() {
  const { guiPost } = useApi()
  const { activeProgramId } = useAppStore()
  const { notify } = useNotifyStore()
  const [host, setHost] = useState('')
  const [result, setResult] = useState<ScopeResult | null>(null)
  const [busy, setBusy] = useState(false)

  const test = async () => {
    setBusy(true)
    try {
      const r = await guiPost('/gui/scope-test', { program_id: activeProgramId, host: host.trim() })
      setResult(r)
      if (r?.status !== 'ok') notify('error', 'Scope Tester', r?.error || 'Scope test failed')
    } catch (e) {
      notify('error', 'Scope Tester', (e as Error)?.message || 'Scope test failed')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div>
      <PageHeader
        title="Scope Tester"
        description="Check whether a host, URL or API operation is in scope for the active program, rule by rule."
        meta={<div>{result ? `in_scope: ${String(result.in_scope)}` : 'no test yet'}</div>}
      />
      <Panel title="Test Host">
        <div className="formgrid">
          <label>Host / URL / API operation
            <input value={host} onChange={(e) => setHost(e.target.value)}
              onKeyDown={(e) => { if (e.key === 'Enter') test() }}
              placeholder="api.example.com · example.com:8080/v1 · GET example.com/api/*" />
          </label>
        </div>
        <div className="rowfoot" style={{ marginTop: 10 }}>
          <button className="primary" onClick={test} disabled={busy || !host.trim()}>Test Scope</button>
        </div>
        {result?.status === 'ok' && (
          <div style={{ marginTop: 10 }}>
            <strong>{String(result.host ?? '')}</strong> → {result.in_scope ? 'IN SCOPE' : 'OUT OF SCOPE'}
          </div>
        )}
      </Panel>
      <DataTable
        columns={[
          { key: 'kind', label: 'Type' },
          { key: 'target_type', label: 'Target Type' },
          { key: 'value', label: 'Rule' },
          { key: 'matched', label: 'Matched' }
        ]}
        data={(result?.verdicts ?? []).map((v) => ({ ...v, matched: String(v.matched) }))}
      />
    </div>
  )
}
