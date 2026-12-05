import { useCallback } from 'react'

const API_BASE = '/api'

export function useApi() {
  const fetchModuleData = useCallback(async (moduleId: string, subtabId: string, programId?: number | null) => {
    try {
      const qs = programId != null ? `?program_id=${programId}` : ''
      const response = await fetch(`${API_BASE}/modules/${moduleId}/subtabs/${subtabId}${qs}`)
      if (!response.ok) {
        throw new Error(`HTTP ${response.status}`)
      }
      const payload = await response.json()
      const rows = Array.isArray(payload) ? payload : payload?.data
      // Live response: trust the backend even when empty (honest empty state).
      return { rows: Array.isArray(rows) ? rows : [], live: true }
    } catch (error) {
      console.warn(`API not available for ${moduleId}/${subtabId}, using mock data:`, error)
      return { rows: generateMockData(moduleId, subtabId), live: false }
    }
  }, [])

  const fetchModuleConfig = useCallback(async (moduleId: string) => {
    try {
      const response = await fetch(`${API_BASE}/modules/${moduleId}/config`)
      if (!response.ok) throw new Error(`HTTP ${response.status}`)
      return await response.json()
    } catch {
      return {}
    }
  }, [])

  const runModuleAction = useCallback(async (moduleId: string, action: string, programId?: number | null, extra?: Record<string, any>) => {
    try {
      const body: Record<string, any> = { action, ...(extra || {}) }
      if (programId != null) body.program_id = programId
      const response = await fetch(`${API_BASE}/modules/${moduleId}/run`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body)
      })
      return await response.json()
    } catch (error) {
      console.error('Failed to run action:', error)
      throw error
    }
  }, [])

  // --- Target / scope management -------------------------------------------
  const listPrograms = useCallback(async () => {
    const response = await fetch(`${API_BASE}/gui/programs`)
    if (!response.ok) throw new Error(`HTTP ${response.status}`)
    const payload = await response.json()
    const rows = payload?.result?.programs ?? payload?.programs ?? []
    return Array.isArray(rows) ? rows : []
  }, [])

  const createProgram = useCallback(async (body: { name: string; platform?: string; url?: string; notes?: string }) => {
    const response = await fetch(`${API_BASE}/gui/programs`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body)
    })
    if (!response.ok) throw new Error(`HTTP ${response.status}`)
    return await response.json()
  }, [])

  const addScopeRule = useCallback(async (programId: number, rule: { kind?: string; target_type?: string; value: string; source?: string }) => {
    const response = await fetch(`${API_BASE}/gui/programs/${programId}/scope`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(rule)
    })
    if (!response.ok) throw new Error(`HTTP ${response.status}`)
    return await response.json()
  }, [])

  const removeScopeRule = useCallback(async (programId: number, ruleId: number) => {
    const response = await fetch(`${API_BASE}/gui/programs/${programId}/scope/${ruleId}`, {
      method: 'DELETE'
    })
    if (!response.ok) throw new Error(`HTTP ${response.status}`)
    return await response.json()
  }, [])

  const exportProgram = useCallback(async (programId: number) => {
    const response = await fetch(`${API_BASE}/gui/programs/${programId}/export`)
    if (!response.ok) throw new Error(`HTTP ${response.status}`)
    return await response.json()
  }, [])

  const getProgramHistory = useCallback(async (programId: number) => {
    const response = await fetch(`${API_BASE}/gui/programs/${programId}/history`)
    if (!response.ok) throw new Error(`HTTP ${response.status}`)
    const payload = await response.json()
    const rows = payload?.result?.history ?? payload?.history ?? []
    return Array.isArray(rows) ? rows : []
  }, [])

  // --- Queue control (toolbar Stop/Pause/Resume) --------------------------
  const getQueue = useCallback(async () => {
    const response = await fetch(`${API_BASE}/gui/queue`)
    if (!response.ok) throw new Error(`HTTP ${response.status}`)
    return await response.json()
  }, [])

  const queueControl = useCallback(async (action: 'pause' | 'resume' | 'cancel') => {
    const response = await fetch(`${API_BASE}/gui/queue/${action}`, { method: 'POST' })
    if (!response.ok) throw new Error(`HTTP ${response.status}`)
    return await response.json()
  }, [])

  // --- Integrations -------------------------------------------------------
  const listIntegrations = useCallback(async () => {
    const response = await fetch(`${API_BASE}/gui/integrations`)
    if (!response.ok) throw new Error(`HTTP ${response.status}`)
    const payload = await response.json()
    return Array.isArray(payload?.integrations) ? payload.integrations : []
  }, [])

  const saveIntegration = useCallback(async (body: { name: string; type?: string; [k: string]: any }) => {
    const response = await fetch(`${API_BASE}/gui/integrations`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body)
    })
    if (!response.ok) throw new Error(`HTTP ${response.status}`)
    return await response.json()
  }, [])

  // --- Schedule / workflows ----------------------------------------------
  const listSchedule = useCallback(async () => {
    const response = await fetch(`${API_BASE}/gui/schedule`)
    if (!response.ok) throw new Error(`HTTP ${response.status}`)
    const payload = await response.json()
    const rows = payload?.result?.schedules ?? payload?.schedules ?? []
    return Array.isArray(rows) ? rows : []
  }, [])

  const createSchedule = useCallback(async (body: { name: string; cron?: string; task_name?: string; payload?: Record<string, any> }) => {
    const response = await fetch(`${API_BASE}/gui/schedule`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body)
    })
    if (!response.ok) throw new Error(`HTTP ${response.status}`)
    return await response.json()
  }, [])

  const runSchedule = useCallback(async () => {
    const response = await fetch(`${API_BASE}/gui/schedule/run`, { method: 'POST' })
    if (!response.ok) throw new Error(`HTTP ${response.status}`)
    return await response.json()
  }, [])

  const getJob = useCallback(async (jobId: number) => {
    const response = await fetch(`${API_BASE}/gui/jobs/${jobId}`)
    if (!response.ok) throw new Error(`HTTP ${response.status}`)
    return await response.json()
  }, [])

  // --- Real configuration (existing Settings/Config system) --------------
  const getConfig = useCallback(async () => {
    const response = await fetch(`${API_BASE}/gui/config`)
    if (!response.ok) throw new Error(`HTTP ${response.status}`)
    return await response.json()
  }, [])

  const saveConfig = useCallback(async (settings: Record<string, any>) => {
    const response = await fetch(`${API_BASE}/gui/config`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(settings)
    })
    return await response.json()
  }, [])

  // --- Reports (existing report builders) --------------------------------
  const listReports = useCallback(async () => {
    const response = await fetch(`${API_BASE}/gui/reports`)
    if (!response.ok) throw new Error(`HTTP ${response.status}`)
    return await response.json()
  }, [])

  const generateReport = useCallback(async (body: { program_id?: number | null; kind: string }) => {
    const response = await fetch(`${API_BASE}/gui/reports/generate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body)
    })
    return await response.json()
  }, [])

  const getActivity = useCallback(async () => {
    const response = await fetch(`${API_BASE}/gui/activity`)
    if (!response.ok) throw new Error(`HTTP ${response.status}`)
    return await response.json()
  }, [])

  const listApiKeys = useCallback(async () => {
    const response = await fetch(`${API_BASE}/gui/apikeys`)
    if (!response.ok) throw new Error(`HTTP ${response.status}`)
    return await response.json()
  }, [])

  const generateApiKey = useCallback(async (body: { username: string; scopes?: string[] | null; expires_at?: string | null }) => {
    const response = await fetch(`${API_BASE}/gui/apikeys/generate`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body)
    })
    return await response.json()
  }, [])

  const revokeApiKey = useCallback(async (key_prefix: string) => {
    const response = await fetch(`${API_BASE}/gui/apikeys/revoke`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ key_prefix })
    })
    return await response.json()
  }, [])

  const getClaims = useCallback(async () => {
    const r = await fetch(`${API_BASE}/gui/claims`); return await r.json()
  }, [])
  const initClaim = useCallback(async (body: { host: string; service?: string | null }) => {
    const r = await fetch(`${API_BASE}/gui/claims/init`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }); return await r.json()
  }, [])
  const verifyClaim = useCallback(async (body: { host: string; token?: string | null }) => {
    const r = await fetch(`${API_BASE}/gui/claims/verify`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }); return await r.json()
  }, [])
  const getValidate = useCallback(async (programId?: number | null) => {
    const q = programId ? `?program_id=${programId}` : ''
    const r = await fetch(`${API_BASE}/gui/validate${q}`); return await r.json()
  }, [])
  const runValidate = useCallback(async (body: { program_id?: number | null; candidate_id: number }) => {
    const r = await fetch(`${API_BASE}/gui/validate/run`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }); return await r.json()
  }, [])
  const getKb = useCallback(async (params?: { program_id?: number | null; kind?: string; tag?: string; q?: string }) => {
    const q = new URLSearchParams()
    if (params?.program_id) q.set('program_id', String(params.program_id))
    if (params?.kind) q.set('kind', params.kind)
    if (params?.tag) q.set('tag', params.tag)
    if (params?.q) q.set('q', params.q)
    const s = q.toString()
    const r = await fetch(`${API_BASE}/gui/kb${s ? '?' + s : ''}`); return await r.json()
  }, [])
  const addKb = useCallback(async (body: { program_id?: number | null; kind?: string; title?: string; body?: string; tags?: string[] }) => {
    const r = await fetch(`${API_BASE}/gui/kb`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }); return await r.json()
  }, [])
  const getAnalytics = useCallback(async (programId?: number | null, metric?: string) => {
    const q = new URLSearchParams()
    if (programId) q.set('program_id', String(programId))
    if (metric) q.set('metric', metric)
    const s = q.toString()
    const r = await fetch(`${API_BASE}/gui/analytics${s ? '?' + s : ''}`); return await r.json()
  }, [])
  const getQuality = useCallback(async (programId?: number | null) => {
    const q = programId ? `?program_id=${programId}` : ''
    const r = await fetch(`${API_BASE}/gui/quality${q}`); return await r.json()
  }, [])
  const getFingerprints = useCallback(async (programId?: number | null, asset?: string) => {
    const q = new URLSearchParams()
    if (programId) q.set('program_id', String(programId))
    if (asset) q.set('asset', asset)
    const s = q.toString()
    const r = await fetch(`${API_BASE}/gui/fingerprints${s ? '?' + s : ''}`); return await r.json()
  }, [])

  const getFindings = useCallback(async (programId?: number | null) => {
    const q = programId ? `?program_id=${programId}` : ''
    const r = await fetch(`${API_BASE}/gui/detect/findings${q}`); return await r.json()
  }, [])
  const getVulnCandidates = useCallback(async (programId?: number | null) => {
    const q = programId ? `?program_id=${programId}` : ''
    const r = await fetch(`${API_BASE}/gui/detect/candidates${q}`); return await r.json()
  }, [])
  const runDetection = useCallback(async (body: { engine: string; program_id?: number | null; kind?: string; authorized?: boolean; limit?: number; classes?: string[]; location?: string; param?: string; token?: string; discover?: boolean; profile_names?: string[]; identities?: string[]; scenario?: any }) => {
    const r = await fetch(`${API_BASE}/gui/detect/run`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }); return await r.json()
  }, [])
  const getEvidence = useCallback(async (programId?: number | null, kind?: string) => {
    const p = new URLSearchParams(); if (programId) p.set('program_id', String(programId)); if (kind) p.set('kind', kind)
    const r = await fetch(`${API_BASE}/gui/evidence?${p}`); return await r.json()
  }, [])
  const getEvidenceItem = useCallback(async (id: number, programId?: number | null) => {
    const q = programId ? `?program_id=${programId}` : ''
    const r = await fetch(`${API_BASE}/gui/evidence/${id}${q}`); return await r.json()
  }, [])
  const getAttackPath = useCallback(async (programId?: number | null, limit = 200) => {
    const q = programId ? `?program_id=${programId}&limit=${limit}` : `?limit=${limit}`
    const r = await fetch(`${API_BASE}/gui/attackpath${q}`); return await r.json()
  }, [])
  const getAccuracy = useCallback(async (programId?: number | null) => {
    const q = programId ? `?program_id=${programId}` : ''
    const r = await fetch(`${API_BASE}/gui/accuracy${q}`); return await r.json()
  }, [])
  const runWorkflow = useCallback(async (programId?: number | null) => {
    const r = await fetch(`${API_BASE}/gui/workflow/run`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ program_id: programId }) }); return await r.json()
  }, [])

  return { fetchModuleData, fetchModuleConfig, runModuleAction, listPrograms, createProgram, addScopeRule, removeScopeRule, exportProgram, getProgramHistory, getQueue, queueControl, listIntegrations, saveIntegration, listSchedule, createSchedule, runSchedule, getJob, getConfig, saveConfig, listReports, generateReport, getActivity, listApiKeys, generateApiKey, revokeApiKey, getClaims, initClaim, verifyClaim, getValidate, runValidate, getKb, addKb, getAnalytics, getQuality, getFingerprints, getFindings, getVulnCandidates, runDetection, getEvidence, getEvidenceItem, getAttackPath, getAccuracy, runWorkflow }
}

export function generateMockData(moduleId: string, subtabId: string): any[] {
  const mockData: Record<string, any[]> = {
    'dashboard-findings': [
      { subdomain: 'api.example.com', severity: 'High', status: 'Open' },
      { subdomain: 'app.example.com', severity: 'Medium', status: 'Triaged' },
      { subdomain: 'cdn.example.com', severity: 'Low', status: 'Resolved' },
      { subdomain: 'staging.example.com', severity: 'Critical', status: 'Open' }
    ],
    'dashboard-tasks': [
      { id: '1', name: 'Full Recon', status: 'Running', queue: 'recon' },
      { id: '2', name: 'Security Scan', status: 'Queued', queue: 'security' },
      { id: '3', name: 'Crawl', status: 'Pending', queue: 'crawl' }
    ],
    'target-programs': [
      { id: '1', name: 'Example Bug Bounty', status: 'Active' },
      { id: '2', name: 'Internal Pentest', status: 'Planning' }
    ],
    'target-targets': [
      { id: '1', value: 'example.com', type: 'Domain', criticality: 'High' },
      { id: '2', value: 'api.example.com', type: 'Subdomain', criticality: 'High' },
      { id: '3', value: 'app.example.com', type: 'Subdomain', criticality: 'Medium' }
    ],
    'target-scope': [
      { id: '1', kind: 'Include', target_type: 'Domain', value: '*.example.com' },
      { id: '2', kind: 'Exclude', target_type: 'Subdomain', value: 'cdn.example.com' }
    ],
    'recon-passive': [
      { id: '1', kind: 'Certificate Transparency', query: 'example.com', status: 'Completed' },
      { id: '2', kind: 'DNS Dumpster', query: 'example.com', status: 'Completed' },
      { id: '3', kind: 'Wayback Machine', query: 'example.com', status: 'Running' }
    ],
    'recon-active': [
      { asset_value: 'api.example.com', source_id: 'dns-brute', confidence: 95 },
      { asset_value: 'staging.example.com', source_id: 'dns-brute', confidence: 87 },
      { asset_value: 'dev.example.com', source_id: 'dns-brute', confidence: 72 }
    ],
    'recon-dns': [
      { asset_value: 'api.example.com', source_id: 'dns-resolve', confidence: 100 },
      { asset_value: 'app.example.com', source_id: 'dns-resolve', confidence: 100 }
    ],
    'recon-certs': [
      { asset_value: 'api.example.com', source_id: 'ct-logs', confidence: 100 },
      { asset_value: 'app.example.com', source_id: 'ct-logs', confidence: 100 }
    ],
    'recon-subdomains': [
      { asset_value: 'api.example.com', source_id: 'dns-brute', confidence: 95 },
      { asset_value: 'staging.example.com', source_id: 'dns-brute', confidence: 87 },
      { asset_value: 'dev.example.com', source_id: 'dns-brute', confidence: 72 },
      { asset_value: 'test.example.com', source_id: 'ct-logs', confidence: 100 }
    ],
    'recon-tech': [
      { asset_value: 'api.example.com', technology: 'nginx', version: '1.24.0' },
      { asset_value: 'api.example.com', technology: 'Node.js', version: '18.17.0' },
      { asset_value: 'app.example.com', technology: 'React', version: '18.2.0' },
      { asset_value: 'app.example.com', technology: 'Next.js', version: '14.0.0' }
    ],
    'discovery-subdomains': [
      { host: 'api.example.com', service: 'HTTPS', status: 'Up', last_seen: '2024-12-04 10:30' },
      { host: 'staging.example.com', service: 'HTTPS', status: 'Up', last_seen: '2024-12-04 10:25' },
      { host: 'dev.example.com', service: 'HTTP', status: 'Down', last_seen: '2024-12-03 15:00' }
    ],
    'discovery-recon': [
      { asset_value: 'api.example.com', source_id: 'dns-brute', confidence: 95 },
      { asset_value: 'staging.example.com', source_id: 'dns-brute', confidence: 87 }
    ],
    'discovery-assets': [
      { value: 'api.example.com', type: 'Web App', criticality: 'High' },
      { value: 'staging.example.com', type: 'Web App', criticality: 'Medium' },
      { value: 'cdn.example.com', type: 'CDN', criticality: 'Low' }
    ],
    'dns-records': [
      { record_type: 'A', name: 'api.example.com', value: '192.0.2.1', ttl: 300 },
      { record_type: 'A', name: 'app.example.com', value: '192.0.2.2', ttl: 300 },
      { record_type: 'CNAME', name: 'cdn.example.com', value: 'd123.cloudfront.net', ttl: 3600 },
      { record_type: 'MX', name: 'example.com', value: 'mail.example.com', ttl: 3600 },
      { record_type: 'TXT', name: 'example.com', value: 'v=spf1 include:_spf.google.com ~all', ttl: 3600 }
    ],
    'dns-certs': [
      { subject: 'api.example.com', issuer: 'Let\'s Encrypt', not_after: '2025-03-15' },
      { subject: 'app.example.com', issuer: 'DigiCert', not_after: '2025-06-20' }
    ],
    'technologies-stacks': [
      { asset_value: 'api.example.com', name: 'nginx', category: 'Web Server', version: '1.24.0' },
      { asset_value: 'api.example.com', name: 'Node.js', category: 'Runtime', version: '18.17.0' },
      { asset_value: 'app.example.com', name: 'React', category: 'Frontend', version: '18.2.0' },
      { asset_value: 'app.example.com', name: 'Next.js', category: 'Framework', version: '14.0.0' }
    ],
    'email-infra': [
      { domain: 'example.com', provider: 'Google Workspace', mx: 'aspmx.l.google.com', spf: 'Pass', dmarc: 'Pass' }
    ],
    'email-findings': [
      { domain: 'example.com', check: 'SPF Record', severity: 'Low', score: 10 },
      { domain: 'example.com', check: 'DMARC Policy', severity: 'Medium', score: 40 }
    ],
    'email-meta': [
      { domain: 'example.com', registrar: 'GoDaddy', country: 'US', asn: 'AS12345' }
    ],
    'email-whois': [
      { domain: 'example.com', registrar: 'GoDaddy', registrant_org: 'Example Corp' }
    ],
    'historical-historical': [
      { url: 'https://app.example.com/admin', method: 'GET', status: 404, first_seen: '2024-01-15', last_seen: '2024-12-01' },
      { url: 'https://api.example.com/v1/users', method: 'GET', status: 200, first_seen: '2024-03-20', last_seen: '2024-12-04' }
    ],
    'attack-surface-domains': [
      { value: 'example.com', type: 'Primary', criticality: 'High' },
      { value: 'test.example.com', type: 'Staging', criticality: 'Medium' }
    ],
    'attack-surface-subdomains': [
      { host: 'api.example.com', service: 'HTTPS', status: 'Up' },
      { host: 'app.example.com', service: 'HTTPS', status: 'Up' },
      { host: 'staging.example.com', service: 'HTTPS', status: 'Up' },
      { host: 'cdn.example.com', service: 'HTTPS', status: 'Up' }
    ],
    'attack-surface-applications': [
      { name: 'API Gateway', asset_value: 'api.example.com', tech: 'Node.js/Express' },
      { name: 'Web App', asset_value: 'app.example.com', tech: 'React/Next.js' },
      { name: 'Staging', asset_value: 'staging.example.com', tech: 'React/Next.js' }
    ],
    'attack-surface-apis': [
      { method: 'GET', path: '/api/v1/users', auth: 'Bearer' },
      { method: 'POST', path: '/api/v1/login', auth: 'None' },
      { method: 'GET', path: '/api/v1/products', auth: 'Bearer' }
    ],
    'attack-surface-technologies': [
      { asset_value: 'api.example.com', name: 'nginx', version: '1.24.0' },
      { asset_value: 'api.example.com', name: 'Node.js', version: '18.17.0' }
    ],
    'attack-surface-relationships': [
      { source: 'example.com', relation: 'CNAME', target: 'cdn.example.com' },
      { source: 'api.example.com', relation: 'A', target: '192.0.2.1' }
    ],
    'attack-surface-risk': [
      { id: '1', subdomain: 'api.example.com', severity: 'High', score: 75 },
      { id: '2', subdomain: 'staging.example.com', severity: 'Medium', score: 45 }
    ],
    'crawler-urls': [
      { url: 'https://app.example.com/', method: 'GET', status: 200 },
      { url: 'https://app.example.com/dashboard', method: 'GET', status: 200 },
      { url: 'https://app.example.com/login', method: 'GET', status: 200 },
      { url: 'https://app.example.com/admin', method: 'GET', status: 403 }
    ],
    'crawler-endpoints': [
      { method: 'GET', path: '/api/v1/users', auth: 'Bearer' },
      { method: 'POST', path: '/api/v1/login', auth: 'None' }
    ],
    'crawler-params': [
      { name: 'page', location: 'query', value: '1', source: 'crawler' },
      { name: 'limit', location: 'query', value: '20', source: 'crawler' },
      { name: 'token', location: 'header', value: '[redacted]', source: 'crawler' }
    ],
    'crawler-js': [
      { url: 'https://app.example.com/main.js', size: '245KB', sha256: 'a1b2c3d4...' },
      { url: 'https://app.example.com/vendor.js', size: '1.2MB', sha256: 'e5f6g7h8...' }
    ],
    'crawler-forms': [
      { url: 'https://app.example.com/login', method: 'POST', action: '/api/v1/login' },
      { url: 'https://app.example.com/search', method: 'GET', action: '/api/v1/search' }
    ],
    'crawler-jobs': [
      { id: '1', seed: 'https://app.example.com', status: 'Completed', pages: 142 },
      { id: '2', seed: 'https://api.example.com', status: 'Running', pages: 67 }
    ],
    'api-specs': [
      { id: '1', format: 'OpenAPI 3.0', source: 'https://api.example.com/openapi.json', content_hash: 'abc123...' }
    ],
    'api-rest': [
      { method: 'GET', path: '/api/v1/users', auth_type: 'Bearer', source: 'openapi' },
      { method: 'POST', path: '/api/v1/login', auth_type: 'None', source: 'crawler' }
    ],
    'api-graphql': [
      { id: '1', endpoint_id: '1', schema_hash: 'def456...', types: 42 }
    ],
    'api-tests': [
      { id: '1', endpoint_id: '1', kind: 'Auth Bypass', status: 'Passed', created_at: '2024-12-04' },
      { id: '2', endpoint_id: '2', kind: 'Rate Limit', status: 'Failed', created_at: '2024-12-04' }
    ],
    'api-profiles': [
      { id: '1', name: 'Admin User', role: 'admin', user_ref: 'user_1', scopes: 'read,write,admin' },
      { id: '2', name: 'Regular User', role: 'user', user_ref: 'user_2', scopes: 'read' }
    ],
    'api-access': [
      { id: '1', endpoint_id: '1', kind: 'RBAC', status: 'Allowed', created_at: '2024-12-04' }
    ],
    'api-map': [
      { endpoint_id: '1', role: 'admin', method: 'GET', allowed: true, status: 'Tested' },
      { endpoint_id: '1', role: 'user', method: 'GET', allowed: true, status: 'Tested' },
      { endpoint_id: '1', role: 'user', method: 'DELETE', allowed: false, status: 'Tested' }
    ],
    'graphql-endpoints': [
      { method: 'POST', path: '/graphql', auth_type: 'Bearer', source: 'introspection' }
    ],
    'graphql-schemas': [
      { id: '1', endpoint_id: '1', schema_hash: 'ghi789...', types: 28, queries: 15 }
    ],
    'parameters-params': [
      { name: 'id', location: 'path', value: '123', source: 'crawler' },
      { name: 'filter', location: 'query', value: 'active', source: 'crawler' },
      { name: 'Authorization', location: 'header', value: '[Bearer token]', source: 'crawler' }
    ],
    'javascript-files': [
      { url: 'https://app.example.com/main.js', size: '245KB', sha256: 'a1b2c3d4...', source_map_url: 'https://app.example.com/main.js.map' },
      { url: 'https://app.example.com/vendor.js', size: '1.2MB', sha256: 'e5f6g7h8...', source_map_url: null }
    ],
    'javascript-endpoints': [
      { method: 'GET', url: '/api/v1/user/profile', line: 142, confidence: 90 },
      { method: 'POST', url: '/api/v1/auth/refresh', line: 287, confidence: 95 }
    ],
    'javascript-secrets': [
      { kind: 'API Key', redacted_preview: 'sk_live_****1234', entropy: 4.2, line: 56 },
      { kind: 'JWT Secret', redacted_preview: 'secret_****', entropy: 3.8, line: 23 }
    ],
    'javascript-libraries': [
      { name: 'lodash', version: '4.17.21', source: 'npm' },
      { name: 'axios', version: '1.6.0', source: 'npm' },
      { name: 'react', version: '18.2.0', source: 'npm' }
    ],
    'network-ports': [
      { asset_value: 'api.example.com', ip: '192.0.2.1', port: 443, service: 'HTTPS', version: 'nginx/1.24.0' },
      { asset_value: 'api.example.com', ip: '192.0.2.1', port: 80, service: 'HTTP', version: 'nginx/1.24.0' },
      { asset_value: 'app.example.com', ip: '192.0.2.2', port: 443, service: 'HTTPS', version: 'nginx/1.24.0' }
    ],
    'network-services': [
      { asset_value: 'api.example.com', port: 443, service: 'HTTPS', banner: 'nginx/1.24.0' },
      { asset_value: 'api.example.com', port: 22, service: 'SSH', banner: 'OpenSSH_9.2p1' }
    ],
    'network-exposures': [
      { asset_value: 'api.example.com', exposure_type: 'SSH Exposed', severity: 'Medium', score: 50 },
      { asset_value: 'dev.example.com', exposure_type: 'Debug Endpoint', severity: 'High', score: 80 }
    ],
    'network-assets': [
      { asset_value: 'api.example.com', ip: '192.0.2.1', asn: 'AS12345', org: 'Example Corp' },
      { asset_value: 'app.example.com', ip: '192.0.2.2', asn: 'AS12345', org: 'Example Corp' }
    ],
    'cloud-cloud': [
      { asset_value: 'cdn.example.com', cloud: 'Cloudflare', asn: 'AS13335', org: 'Cloudflare Inc' },
      { asset_value: 'storage.example.com', cloud: 'AWS S3', asn: 'AS16509', org: 'Amazon' }
    ],
    'storage-storage': [
      { asset_value: 'storage.example.com', exposure_type: 'Public Bucket', severity: 'Critical', score: 90 },
      { asset_value: 'backup.example.com', exposure_type: 'Directory Listing', severity: 'Medium', score: 40 }
    ],
    'security-findings': [
      { id: '1', title: 'Missing CSP Header', asset: 'app.example.com', severity: 'Medium', confidence: 90 },
      { id: '2', title: 'Weak TLS Cipher', asset: 'api.example.com', severity: 'High', confidence: 95 },
      { id: '3', title: 'Information Disclosure', asset: 'api.example.com', severity: 'Low', confidence: 80 }
    ],
    'security-evidence': [
      { id: '1', check_name: 'CSP Check', asset: 'app.example.com', description: 'No CSP header present', created_at: '2024-12-04' },
      { id: '2', check_name: 'TLS Check', asset: 'api.example.com', description: 'TLS 1.0/1.1 enabled', created_at: '2024-12-04' }
    ],
    'auth-findings': [
      { id: '1', title: 'Weak Password Policy', asset: 'app.example.com', severity: 'Medium', confidence: 85 },
      { id: '2', title: 'No MFA Enforcement', asset: 'api.example.com', severity: 'High', confidence: 90 }
    ],
    'auth-evidence': [
      { id: '1', check_name: 'Auth Check', asset: 'app.example.com', description: 'Password min length 6', created_at: '2024-12-04' }
    ],
    'authz-findings': [
      { id: '1', title: 'IDOR Vulnerability', asset: 'api.example.com', severity: 'High', confidence: 88 },
      { id: '2', title: 'Broken Access Control', asset: 'app.example.com', severity: 'Critical', confidence: 92 }
    ],
    'authz-evidence': [
      { id: '1', check_name: 'Authz Check', asset: 'api.example.com', description: 'User can access other user data', created_at: '2024-12-04' }
    ],
    'misconfig-findings': [
      { id: '1', title: 'Debug Endpoint Enabled', asset: 'dev.example.com', severity: 'High', confidence: 95 },
      { id: '2', title: 'Default Credentials', asset: 'staging.example.com', severity: 'Critical', confidence: 98 }
    ],
    'misconfig-evidence': [
      { id: '1', check_name: 'Misconfig Lifecycle', asset: 'dev.example.com', description: 'Debug endpoint /actuator/env exposed', created_at: '2024-12-04' }
    ],
    'disclosure-findings': [
      { id: '1', title: 'Server Version Disclosure', asset: 'api.example.com', severity: 'Low', confidence: 100 },
      { id: '2', title: 'Directory Listing', asset: 'storage.example.com', severity: 'Medium', confidence: 90 }
    ],
    'disclosure-evidence': [
      { id: '1', check_name: 'Disclosure Check', asset: 'api.example.com', description: 'Server header: nginx/1.24.0', created_at: '2024-12-04' }
    ],
    'headers-findings': [
      { id: '1', title: 'Missing HSTS', asset: 'app.example.com', severity: 'Medium', confidence: 100 },
      { id: '2', title: 'Missing X-Frame-Options', asset: 'app.example.com', severity: 'Low', confidence: 100 }
    ],
    'headers-evidence': [
      { id: '1', check_name: 'Headers Check', asset: 'app.example.com', description: 'HSTS header not present', created_at: '2024-12-04' }
    ],
    'tls-findings': [
      { id: '1', title: 'TLS 1.0 Enabled', asset: 'api.example.com', severity: 'High', confidence: 100 },
      { id: '2', title: 'Weak Cipher Suite', asset: 'api.example.com', severity: 'Medium', confidence: 90 }
    ],
    'tls-evidence': [
      { id: '1', check_name: 'TLS Check', asset: 'api.example.com', description: 'TLS 1.0 and 1.1 supported', created_at: '2024-12-04' }
    ],
    'csp-findings': [
      { id: '1', title: 'No CSP Header', asset: 'app.example.com', severity: 'Medium', confidence: 100 },
      { id: '2', title: 'Unsafe Inline Scripts', asset: 'app.example.com', severity: 'High', confidence: 85 }
    ],
    'csp-evidence': [
      { id: '1', check_name: 'CSP Check', asset: 'app.example.com', description: 'No Content-Security-Policy header', created_at: '2024-12-04' }
    ],
    'cors-findings': [
      { id: '1', title: 'Wildcard Origin with Credentials', asset: 'api.example.com', severity: 'Critical', confidence: 95 },
      { id: '2', title: 'Overly Permissive CORS', asset: 'app.example.com', severity: 'Medium', confidence: 80 }
    ],
    'cors-evidence': [
      { id: '1', check_name: 'CORS Check', asset: 'api.example.com', description: 'Access-Control-Allow-Origin: * with credentials', created_at: '2024-12-04' }
    ],
    'takeover-findings': [
      { id: '1', title: 'Subdomain Takeover', asset: 'cdn.example.com', severity: 'Critical', confidence: 98 },
      { id: '2', title: 'Dangling CNAME', asset: 'old.example.com', severity: 'High', confidence: 90 }
    ],
    'takeover-evidence': [
      { id: '1', check_name: 'Takeover Check', asset: 'cdn.example.com', description: 'CNAME points to unclaimed S3 bucket', created_at: '2024-12-04' }
    ],
    'findings-all': [
      { id: '1', title: 'Subdomain Takeover', asset: 'cdn.example.com', severity: 'Critical', status: 'Open', check: 'Takeover' },
      { id: '2', title: 'Default Credentials', asset: 'staging.example.com', severity: 'Critical', status: 'Open', check: 'Misconfig' },
      { id: '3', title: 'Broken Access Control', asset: 'app.example.com', severity: 'Critical', status: 'Triaged', check: 'Authz' },
      { id: '4', title: 'Weak TLS Cipher', asset: 'api.example.com', severity: 'High', status: 'Open', check: 'TLS' },
      { id: '5', title: 'IDOR Vulnerability', asset: 'api.example.com', severity: 'High', status: 'Open', check: 'Authz' },
      { id: '6', title: 'Wildcard CORS', asset: 'api.example.com', severity: 'High', status: 'Open', check: 'CORS' }
    ],
    'evidence-all': [
      { id: '1', finding_id: '1', check_name: 'Takeover Check', asset: 'cdn.example.com', description: 'CNAME points to unclaimed S3 bucket', created_at: '2024-12-04' },
      { id: '2', finding_id: '2', check_name: 'Misconfig Lifecycle', asset: 'staging.example.com', description: 'Default admin:admin credentials', created_at: '2024-12-04' }
    ],
    'timeline-events': [
      { timestamp: '2024-12-04 10:30', type: 'Finding', description: 'Subdomain takeover detected on cdn.example.com', asset: 'cdn.example.com' },
      { timestamp: '2024-12-04 09:15', type: 'Scan', description: 'Full security scan completed', asset: 'example.com' },
      { timestamp: '2024-12-03 16:45', type: 'Report', description: 'Executive summary generated', asset: 'example.com' }
    ],
    'reports-list': [
      { id: '1', name: 'Executive Summary', type: 'PDF', created_at: '2024-12-03', status: 'Ready' },
      { id: '2', name: 'Technical Details', type: 'HTML', created_at: '2024-12-04', status: 'Generating' },
      { id: '3', name: 'Compliance Report', type: 'PDF', created_at: '2024-12-01', status: 'Ready' }
    ],
    'workflows-list': [
      { id: '1', name: 'Daily Recon', status: 'Active', last_run: '2024-12-04 06:00' },
      { id: '2', name: 'Weekly Deep Scan', status: 'Active', last_run: '2024-12-02 02:00' },
      { id: '3', name: 'On-Demand Scan', status: 'Draft', last_run: 'Never' }
    ],
    'workers-pool': [
      { id: '1', name: 'Worker-1', status: 'Busy', jobs: 3, capacity: 4 },
      { id: '2', name: 'Worker-2', status: 'Busy', jobs: 2, capacity: 4 },
      { id: '3', name: 'Worker-3', status: 'Idle', jobs: 0, capacity: 4 },
      { id: '4', name: 'Worker-4', status: 'Idle', jobs: 0, capacity: 4 }
    ],
    'integrations-list': [
      { id: '1', name: 'Slack', type: 'Notification', status: 'Connected' },
      { id: '2', name: 'Jira', type: 'Ticketing', status: 'Connected' },
      { id: '3', name: 'GitHub', type: 'Source Control', status: 'Disconnected' }
    ]
  }

  const key = `${moduleId}-${subtabId}`
  return mockData[key] || []
}