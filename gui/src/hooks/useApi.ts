import { useCallback } from 'react'

const API_BASE = '/api'

function errorMessage(error: unknown, fallback = 'backend unreachable'): string {
  return error instanceof Error && error.message ? error.message : fallback
}

export function useApi() {
  const fetchModuleData = useCallback(async (moduleId: string, subtabId: string, programId?: number | null) => {
    const qs = programId != null ? `?program_id=${programId}` : ''
    try {
      const response = await fetch(`${API_BASE}/modules/${moduleId}/subtabs/${subtabId}${qs}`)
      if (!response.ok) throw new Error(`HTTP ${response.status}`)
      const payload = await response.json()
      const rows = Array.isArray(payload) ? payload : payload?.data
      return {
        rows: Array.isArray(rows) ? rows : [],
        columns: Array.isArray(payload?.columns) ? payload.columns : [],
        empty: typeof payload?.empty === 'string' ? payload.empty : '',
        live: true as const,
        error: payload?.meta?.error as string | undefined,
        graph: payload?.graph as { nodes?: unknown[]; edges?: unknown[] } | undefined
      }
    } catch (error) {
      // Never invent rows: an unreachable backend must look empty and say why.
      return {
        rows: [],
        columns: [],
        empty: '',
        live: false as const,
        error: errorMessage(error)
      }
    }
  }, [])

  // Live module metadata: start spec, config, status, cards, sub-tabs, history.
  const fetchModuleMeta = useCallback(async (moduleId: string, programId?: number | null) => {
    const qs = programId != null ? `?program_id=${programId}` : ''
    try {
      const response = await fetch(`${API_BASE}/modules/${moduleId}/config${qs}`)
      if (!response.ok) throw new Error(`HTTP ${response.status}`)
      return await response.json()
    } catch (error) {
      return { error: errorMessage(error) }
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

  const fetchHealth = useCallback(async () => {
    try {
      const response = await fetch(`${API_BASE}/gui/health`)
      if (!response.ok) throw new Error(`HTTP ${response.status}`)
      return await response.json()
    } catch {
      return {}
    }
  }, [])

  const runModuleAction = useCallback(async (moduleId: string, action: string, programId?: number | null, extra?: Record<string, unknown>) => {
    try {
      const body: Record<string, unknown> = { action, ...(extra || {}) }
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

  const deleteProgram = useCallback(async (programId: number) => {
    const response = await fetch(`${API_BASE}/gui/programs/${programId}`, { method: 'DELETE' })
    if (!response.ok) throw new Error(`HTTP ${response.status}`)
    return await response.json()
  }, [])

  const listScopeRules = useCallback(async (programId: number) => {
    const response = await fetch(`${API_BASE}/gui/programs/${programId}/scope`)
    if (!response.ok) throw new Error(`HTTP ${response.status}`)
    const payload = await response.json()
    const rows = payload?.rules ?? payload?.result?.rules ?? []
    return Array.isArray(rows) ? rows : []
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

  const saveIntegration = useCallback(async (body: { name: string; type?: string; [k: string]: unknown }) => {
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

  const createSchedule = useCallback(async (body: { name: string; cron?: string; task_name?: string; payload?: Record<string, unknown>; next_run?: string | null }) => {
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

  // --- Automation workflows (AutoWorkflow) --------------------------------
  const listWorkflows = useCallback(async (programId?: number | null) => {
    const q = programId != null ? `?program_id=${programId}` : ''
    const response = await fetch(`${API_BASE}/gui/automation/workflows${q}`)
    if (!response.ok) throw new Error(`HTTP ${response.status}`)
    const payload = await response.json()
    const rows = payload?.workflows ?? []
    return Array.isArray(rows) ? rows : []
  }, [])

  const createWorkflow = useCallback(async (body: { name: string; program_id: number; definition: Record<string, unknown>; steps?: string[] }) => {
    const response = await fetch(`${API_BASE}/gui/automation/workflows`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body)
    })
    if (!response.ok) throw new Error(`HTTP ${response.status}`)
    return await response.json()
  }, [])

  const getWorkflow = useCallback(async (workflowId: number) => {
    const response = await fetch(`${API_BASE}/gui/automation/workflows/${workflowId}`)
    if (!response.ok) throw new Error(`HTTP ${response.status}`)
    return await response.json()
  }, [])

  const deleteWorkflow = useCallback(async (workflowId: number) => {
    const response = await fetch(`${API_BASE}/gui/automation/workflows/${workflowId}`, { method: 'DELETE' })
    if (!response.ok) throw new Error(`HTTP ${response.status}`)
    return await response.json()
  }, [])

  const runAutomationWorkflow = useCallback(async (workflowId: number, resume?: boolean) => {
    const response = await fetch(`${API_BASE}/gui/automation/workflows/${workflowId}/run`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ resume: resume !== false })
    })
    if (!response.ok) throw new Error(`HTTP ${response.status}`)
    return await response.json()
  }, [])

  const suggestWorkflow = useCallback(async (programId: number, name?: string, preset?: string) => {
    const q = new URLSearchParams({ program_id: String(programId) })
    if (name) q.set('name', name)
    if (preset) q.set('preset', preset)
    const response = await fetch(`${API_BASE}/gui/automation/workflows/suggest?${q}`)
    if (!response.ok) throw new Error(`HTTP ${response.status}`)
    return await response.json()
  }, [])

  // --- Automation schedules (AutoSchedule) --------------------------------
  const createAutomationSchedule = useCallback(async (body: { workflow_id: number; cron: string; enabled?: boolean }) => {
    const response = await fetch(`${API_BASE}/gui/automation/schedules`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body)
    })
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

  const saveConfig = useCallback(async (settings: Record<string, unknown>) => {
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
  const getAnalytics = useCallback(async (programId?: number | null, metric?: string, start?: string, end?: string) => {
    const q = new URLSearchParams()
    if (programId) q.set('program_id', String(programId))
    if (metric) q.set('metric', metric)
    if (start) q.set('start', start)
    if (end) q.set('end', end)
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
  const runDetection = useCallback(async (body: { engine: string; program_id?: number | null; kind?: string; authorized?: boolean; limit?: number; classes?: string[]; location?: string; param?: string; token?: string; discover?: boolean; profile_names?: string[]; identities?: string[]; scenario?: unknown }) => {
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

  // --- Real session auth (cookie gui_token + RBAC) ---
  const me = useCallback(async (): Promise<{ name: string; role: string } | null> => {
    try {
      const r = await fetch(`${API_BASE}/gui/me`)
      if (!r.ok) return null
      const p = await r.json()
      const u = p?.user
      if (!u) return null
      return { name: String(u.username ?? u.sub ?? u.name ?? ''), role: String(u.role ?? 'viewer') }
    } catch {
      return null
    }
  }, [])

  const login = useCallback(async (username: string, password: string, totp?: string): Promise<{ ok: boolean; user?: { name: string; role: string }; error?: string }> => {
    try {
      const r = await fetch(`${API_BASE}/gui/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, password, totp })
      })
      const p = await r.json().catch(() => ({}))
      if (!r.ok || p?.status === 'error') return { ok: false, error: p?.error || `HTTP ${r.status}` }
      const u = p?.user
      return { ok: true, user: { name: String(u?.username ?? u?.sub ?? username), role: String(u?.role ?? 'viewer') } }
    } catch (error) {
      return { ok: false, error: errorMessage(error) }
    }
  }, [])

  const setup = useCallback(async (username: string, email: string, password: string): Promise<{ ok: boolean; user?: { name: string; role: string }; error?: string }> => {
    try {
      const r = await fetch(`${API_BASE}/gui/setup`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, email, password })
      })
      const p = await r.json().catch(() => ({}))
      if (!r.ok || p?.status === 'error') return { ok: false, error: p?.error || `HTTP ${r.status}` }
      const u = p?.user
      return { ok: true, user: { name: String(u?.username ?? u?.sub ?? username), role: String(u?.role ?? 'admin') } }
    } catch (error) {
      return { ok: false, error: errorMessage(error) }
    }
  }, [])

  const logout = useCallback(async () => {
    try {
      await fetch(`${API_BASE}/gui/logout`, { method: 'POST' })
    } catch {
      /* ignore */
    }
  }, [])

  // --- User management (System -> Users, config:write) ---
  const listUsers = useCallback(async () => {
    const r = await fetch(`${API_BASE}/gui/users`)
    return await r.json()
  }, [])
  const createUser = useCallback(async (body: { username: string; email?: string; password: string; role?: string }) => {
    const r = await fetch(`${API_BASE}/gui/users`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body)
    })
    return await r.json()
  }, [])
  const updateUser = useCallback(async (id: number, body: { role?: string; email?: string; password?: string; active?: boolean }) => {
    const r = await fetch(`${API_BASE}/gui/users/${id}`, {
      method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body)
    })
    return await r.json()
  }, [])
  const deleteUser = useCallback(async (id: number) => {
    const r = await fetch(`${API_BASE}/gui/users/${id}`, { method: 'DELETE' })
    return await r.json()
  }, [])

  // --- Generic GUI ops helpers (updater/backup/tools/etc. screens) ---
  const guiGet = useCallback(async (path: string) => {
    const r = await fetch(`${API_BASE}${path}`)
    return await r.json().catch(() => ({ status: 'error', error: `HTTP ${r.status}` }))
  }, [])
  const guiPost = useCallback(async (path: string, body?: Record<string, unknown>) => {
    const r = await fetch(`${API_BASE}${path}`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body ?? {})
    })
    return await r.json().catch(() => ({ status: 'error', error: `HTTP ${r.status}` }))
  }, [])
  const guiDelete = useCallback(async (path: string) => {
    const r = await fetch(`${API_BASE}${path}`, { method: 'DELETE' })
    return await r.json().catch(() => ({ status: 'error', error: `HTTP ${r.status}` }))
  }, [])

  // --- Tier A platform bridge (cookie-authenticated, server-side proxy) ---
  // Calls the platform API through /gui/platform/call; the server checks the
  // caller's RBAC permission and forwards with the provisioned system key.
  // Response envelope: { status, http_status, result }.
  const platformCall = useCallback(async (method: string, path: string,
    opts?: { body?: Record<string, unknown>; query?: Record<string, unknown> }) => {
    return guiPost('/gui/platform/call', { method, path, body: opts?.body, query: opts?.query })
  }, [guiPost])

  const getExecutionStats = useCallback(async () => {
    try {
      const response = await fetch(`${API_BASE}/gui/execution/stats`)
      if (!response.ok) throw new Error(`HTTP ${response.status}`)
      return await response.json()
    } catch (error) {
      return { status: 'error', error: errorMessage(error) }
    }
  }, [])

  return { fetchModuleData, fetchModuleMeta, fetchModuleConfig, fetchHealth, runModuleAction, listPrograms, createProgram, deleteProgram, listScopeRules, addScopeRule, removeScopeRule, exportProgram, getProgramHistory, getQueue, queueControl, getExecutionStats, listIntegrations, saveIntegration, listSchedule, createSchedule, runSchedule, getJob, getConfig, saveConfig, listReports, generateReport, getActivity, listApiKeys, generateApiKey, revokeApiKey, getClaims, initClaim, verifyClaim, getValidate, runValidate, getKb, addKb, getAnalytics, getQuality, getFingerprints, getFindings, getVulnCandidates, runDetection, getEvidence, getEvidenceItem, getAttackPath, getAccuracy, runWorkflow, me, login, logout, setup, listUsers, createUser, updateUser, deleteUser, guiGet, guiPost, guiDelete, platformCall, listWorkflows, createWorkflow, getWorkflow, deleteWorkflow, runAutomationWorkflow, suggestWorkflow, createAutomationSchedule }
}
