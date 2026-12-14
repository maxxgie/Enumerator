import { useState, useEffect, useCallback } from 'react'
import { useApi } from '../hooks/useApi'
import { useAppStore } from '../store/appStore'
import { useNotifyStore } from '../store/notifyStore'
import { PageHeader } from './PageHeader'
import { Panel } from './Panel'

interface UserRow {
  id: number
  username: string
  email: string | null
  role: string
  totp_enabled: boolean
  active: boolean
  locked: boolean
  created_at: string
}

const ROLES = ['admin', 'operator', 'viewer']

export function UsersScreen() {
  const { listUsers, createUser, updateUser, deleteUser } = useApi()
  const { notify } = useNotifyStore()
  const currentUser = useAppStore((s) => s.user)
  const [users, setUsers] = useState<UserRow[]>([])
  const [loading, setLoading] = useState(false)
  const [busyId, setBusyId] = useState<number | null>(null)
  const [showCreate, setShowCreate] = useState(false)
  const [form, setForm] = useState({ username: '', email: '', password: '', role: 'viewer' })
  const [creating, setCreating] = useState(false)
  const [resetFor, setResetFor] = useState<UserRow | null>(null)
  const [resetPw, setResetPw] = useState('')

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const r = await listUsers()
      if (r?.status === 'error') throw new Error(r.error || 'failed')
      setUsers(Array.isArray(r?.users) ? r.users : [])
    } catch (e) {
      notify('error', 'Users', (e as Error)?.message || 'Failed to load users')
    } finally {
      setLoading(false)
    }
  }, [listUsers, notify])

  useEffect(() => { load() }, [load])

  const handleCreate = async () => {
    if (!form.username.trim() || !form.password) {
      notify('error', 'New User', 'Username and password required')
      return
    }
    setCreating(true)
    try {
      const r = await createUser({
        username: form.username.trim(),
        email: form.email.trim(),
        password: form.password,
        role: form.role
      })
      if (r?.status === 'error') throw new Error(r.error || 'failed')
      notify('success', 'New User', `Created ${form.username.trim()}`)
      setForm({ username: '', email: '', password: '', role: 'viewer' })
      setShowCreate(false)
      await load()
    } catch (e) {
      notify('error', 'New User', (e as Error)?.message || 'Failed to create user')
    } finally {
      setCreating(false)
    }
  }

  const changeRole = async (u: UserRow, role: string) => {
    setBusyId(u.id)
    try {
      const r = await updateUser(u.id, { role })
      if (r?.status === 'error') throw new Error(r.error || 'failed')
      notify('success', 'Users', `${u.username} is now ${role}`)
      await load()
    } catch (e) {
      notify('error', 'Users', (e as Error)?.message || 'Failed to update role')
    } finally {
      setBusyId(null)
    }
  }

  const toggleActive = async (u: UserRow) => {
    setBusyId(u.id)
    try {
      const r = await updateUser(u.id, { active: !u.active })
      if (r?.status === 'error') throw new Error(r.error || 'failed')
      notify('success', 'Users', `${u.username} ${u.active ? 'disabled' : 'enabled'}`)
      await load()
    } catch (e) {
      notify('error', 'Users', (e as Error)?.message || 'Failed to change status')
    } finally {
      setBusyId(null)
    }
  }

  const submitReset = async () => {
    if (!resetFor) return
    if (!resetPw) { notify('error', 'Reset Password', 'Password required'); return }
    setBusyId(resetFor.id)
    try {
      const r = await updateUser(resetFor.id, { password: resetPw })
      if (r?.status === 'error') throw new Error(r.error || 'failed')
      notify('success', 'Reset Password', `Password updated for ${resetFor.username}`)
      setResetFor(null)
      setResetPw('')
      await load()
    } catch (e) {
      notify('error', 'Reset Password', (e as Error)?.message || 'Failed to reset password')
    } finally {
      setBusyId(null)
    }
  }

  const handleDelete = async (u: UserRow) => {
    if (!window.confirm(`Delete user ${u.username}? This cannot be undone.`)) return
    setBusyId(u.id)
    try {
      const r = await deleteUser(u.id)
      if (r?.status === 'error') throw new Error(r.error || 'failed')
      notify('success', 'Users', `Deleted ${u.username}`)
      await load()
    } catch (e) {
      notify('error', 'Users', (e as Error)?.message || 'Failed to delete user')
    } finally {
      setBusyId(null)
    }
  }

  const isSelf = (u: UserRow) => u.username === currentUser?.name

  return (
    <div>
      <PageHeader
        title="Users"
        description="Manage local accounts, roles, passwords and access."
        meta={<><div>Signed in as: {currentUser?.name || '—'}</div><div>Role: {currentUser?.role || '—'}</div></>}
      />
      <Panel
        title="Accounts"
        subtitle={`${users.length} user${users.length === 1 ? '' : 's'}`}
      >
        <div style={{ marginBottom: 12 }}>
          <button className="primary" onClick={() => setShowCreate((v) => !v)}>
            {showCreate ? 'Cancel' : 'New User'}
          </button>
          <button className="ghost" style={{ marginLeft: 8 }} disabled={loading} onClick={load}>
            Refresh
          </button>
        </div>
        {showCreate && (
          <div className="panel-b" style={{ background: 'var(--panel-2, #0f1420)', borderRadius: 6, padding: 12, marginBottom: 12 }}>
            <div className="kv" style={{ gridTemplateColumns: '120px 1fr' }}>
              <div>Username</div>
              <input value={form.username} onChange={(e) => setForm({ ...form, username: e.target.value })} placeholder="jdoe" />
              <div>Email</div>
              <input value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} placeholder="jdoe@example.com" />
              <div>Password</div>
              <input type="password" value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} placeholder="initial password" />
              <div>Role</div>
              <select value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value })}>
                {ROLES.map((r) => <option key={r} value={r}>{r}</option>)}
              </select>
              <div></div>
              <button className="primary" disabled={creating} onClick={handleCreate}>
                {creating ? 'Creating…' : 'Create User'}
              </button>
            </div>
          </div>
        )}
        <table className="datatable">
          <thead>
            <tr>
              <th>Username</th>
              <th>Email</th>
              <th>Role</th>
              <th>Status</th>
              <th>2FA</th>
              <th>Created</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            {users.map((u) => (
              <tr key={u.id}>
                <td>{u.username}{isSelf(u) ? ' (you)' : ''}</td>
                <td>{u.email || '—'}</td>
                <td>
                  <select
                    value={u.role}
                    disabled={busyId === u.id || isSelf(u)}
                    onChange={(e) => changeRole(u, e.target.value)}
                  >
                    {ROLES.map((r) => <option key={r} value={r}>{r}</option>)}
                  </select>
                </td>
                <td>
                  <span className="tag">{u.active ? 'active' : 'disabled'}</span>
                </td>
                <td>{u.totp_enabled ? 'on' : 'off'}</td>
                <td>{u.created_at ? String(u.created_at).slice(0, 10) : '—'}</td>
                <td>
                  <button className="ghost" disabled={busyId === u.id} onClick={() => { setResetFor(u); setResetPw('') }}>
                    Reset PW
                  </button>{' '}
                  <button className="ghost" disabled={busyId === u.id || isSelf(u)} onClick={() => toggleActive(u)}>
                    {u.active ? 'Disable' : 'Enable'}
                  </button>{' '}
                  <button className="ghost" disabled={busyId === u.id || isSelf(u) || u.username === 'gui-system'} onClick={() => handleDelete(u)}>
                    Delete
                  </button>
                </td>
              </tr>
            ))}
            {!users.length && (
              <tr><td colSpan={7}>{loading ? 'Loading…' : 'No users'}</td></tr>
            )}
          </tbody>
        </table>
      </Panel>

      {resetFor && (
        <Panel title={`Reset password — ${resetFor.username}`} subtitle="Set a new password">
          <div className="kv" style={{ gridTemplateColumns: '120px 1fr' }}>
            <div>New Password</div>
            <input type="password" value={resetPw} onChange={(e) => setResetPw(e.target.value)} placeholder="new password" />
            <div></div>
            <div>
              <button className="primary" disabled={busyId === resetFor.id} onClick={submitReset}>
                {busyId === resetFor.id ? 'Saving…' : 'Update Password'}
              </button>{' '}
              <button className="ghost" onClick={() => { setResetFor(null); setResetPw('') }}>Cancel</button>
            </div>
          </div>
        </Panel>
      )}
      <div className="panel" style={{ marginTop: 12 }}>
        <div className="panel-h"><span>Role reference</span></div>
        <div className="panel-b kv" style={{ fontSize: '11px' }}>
          <div>admin</div><div>Full access, including user &amp; configuration management.</div>
          <div>operator</div><div>Run scans and read results/reports.</div>
          <div>viewer</div><div>Read-only access to scans and reports.</div>
        </div>
      </div>
    </div>
  )
}