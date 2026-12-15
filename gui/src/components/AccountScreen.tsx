import { useState, useEffect, useCallback } from 'react'
import { useApi } from '../hooks/useApi'
import { useNotifyStore } from '../store/notifyStore'
import { PageHeader } from './PageHeader'
import { Panel } from './Panel'
import { DataTable } from './DataTable'

type RowData = Record<string, unknown>

export function AccountScreen({ refreshKey = 0 }: { refreshKey?: number }) {
  const { guiGet, guiPost, logout } = useApi()
  const { notify } = useNotifyStore()
  const [account, setAccount] = useState<RowData | null>(null)
  const [sessions, setSessions] = useState<RowData[]>([])
  const [history, setHistory] = useState<RowData[]>([])
  const [loading, setLoading] = useState(false)
  const [busy, setBusy] = useState(false)

  const [currentPw, setCurrentPw] = useState('')
  const [newPw, setNewPw] = useState('')
  const [confirmPw, setConfirmPw] = useState('')

  const [totpSecret, setTotpSecret] = useState('')
  const [totpUri, setTotpUri] = useState('')
  const [totpCode, setTotpCode] = useState('')
  const [disablePw, setDisablePw] = useState('')

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const r = await guiGet('/gui/account')
      setAccount(r?.account ?? null)
      setSessions(Array.isArray(r?.sessions) ? r.sessions : [])
      setHistory(Array.isArray(r?.login_history) ? r.login_history : [])
    } catch {
      setAccount(null)
    } finally {
      setLoading(false)
    }
  }, [guiGet])

  useEffect(() => { load() }, [load, refreshKey])

  const afterRelogin = async (message: string) => {
    notify('info', 'Account', message)
    await logout()
    window.location.reload()
  }

  const changePassword = async () => {
    if (newPw !== confirmPw) {
      notify('error', 'Account', 'New passwords do not match')
      return
    }
    setBusy(true)
    try {
      const r = await guiPost('/gui/account/password', {
        current_password: currentPw, new_password: newPw
      })
      if (r?.status === 'ok') {
        setCurrentPw(''); setNewPw(''); setConfirmPw('')
        await afterRelogin('Password changed. All sessions revoked — sign in again.')
      } else {
        notify('error', 'Account', r?.error || 'Password change failed')
      }
    } catch (e) {
      notify('error', 'Account', (e as Error)?.message || 'Password change failed')
    } finally {
      setBusy(false)
    }
  }

  const setupTotp = async () => {
    setBusy(true)
    try {
      const r = await guiPost('/gui/account/totp/setup', {})
      if (r?.status === 'ok') {
        setTotpSecret(r.secret)
        setTotpUri(r.uri)
        notify('info', 'Account', 'Add the secret to your authenticator app, then confirm with a 6-digit code.')
        await load()
      } else {
        notify('error', 'Account', r?.error || 'TOTP setup failed')
      }
    } catch (e) {
      notify('error', 'Account', (e as Error)?.message || 'TOTP setup failed')
    } finally {
      setBusy(false)
    }
  }

  const confirmTotp = async () => {
    setBusy(true)
    try {
      const r = await guiPost('/gui/account/totp/confirm', { code: totpCode.trim() })
      if (r?.status === 'ok') {
        setTotpCode(''); setTotpSecret(''); setTotpUri('')
        notify('success', 'Account', 'Two-factor authentication enabled')
        await load()
      } else {
        notify('error', 'Account', r?.error || 'Confirmation failed')
      }
    } catch (e) {
      notify('error', 'Account', (e as Error)?.message || 'Confirmation failed')
    } finally {
      setBusy(false)
    }
  }

  const disableTotp = async () => {
    setBusy(true)
    try {
      const r = await guiPost('/gui/account/totp/disable', { password: disablePw })
      if (r?.status === 'ok') {
        setDisablePw('')
        notify('info', 'Account', 'Two-factor authentication disabled')
        await load()
      } else {
        notify('error', 'Account', r?.error || 'Disable failed')
      }
    } catch (e) {
      notify('error', 'Account', (e as Error)?.message || 'Disable failed')
    } finally {
      setBusy(false)
    }
  }

  const revokeAll = async () => {
    if (!window.confirm('Revoke all sessions for your account? You will be signed out everywhere.')) return
    setBusy(true)
    try {
      const r = await guiPost('/gui/account/sessions/revoke-all', {})
      if (r?.status === 'ok') {
        await afterRelogin('All sessions revoked — sign in again.')
      } else {
        notify('error', 'Account', r?.error || 'Revoke failed')
      }
    } catch (e) {
      notify('error', 'Account', (e as Error)?.message || 'Revoke failed')
    } finally {
      setBusy(false)
    }
  }

  const totpEnabled = Boolean(account?.totp_enabled)

  return (
    <div>
      <PageHeader
        title="Account & Security"
        description="Your profile, password, two-factor authentication, active sessions and login history."
        meta={<div>{String(account?.username ?? '')} · {String(account?.role ?? '')}</div>}
      />
      <Panel title="Profile">
        <DataTable
          columns={[{ key: 'key', label: 'Field' }, { key: 'value', label: 'Value' }]}
          data={account ? [
            { key: 'Username', value: account.username ?? '' },
            { key: 'Email', value: account.email ?? '' },
            { key: 'Role', value: account.role ?? '' },
            { key: '2FA enabled', value: totpEnabled ? 'yes' : 'no' },
            { key: 'Active', value: account.active == null ? '' : String(account.active) },
            { key: 'Created', value: account.created_at ?? '' }
          ] : []}
          loading={loading}
        />
      </Panel>

      <Panel title="Change Password">
        <div className="formgrid">
          <label>Current password
            <input type="password" value={currentPw} onChange={(e) => setCurrentPw(e.target.value)} />
          </label>
          <label>New password
            <input type="password" value={newPw} onChange={(e) => setNewPw(e.target.value)} />
          </label>
          <label>Confirm new password
            <input type="password" value={confirmPw} onChange={(e) => setConfirmPw(e.target.value)} />
          </label>
        </div>
        <div className="rowfoot" style={{ marginTop: 10 }}>
          <button className="primary" onClick={changePassword} disabled={busy || !currentPw || !newPw}>Change Password</button>
        </div>
        <div>Changing your password revokes all sessions; you will need to sign in again.</div>
      </Panel>

      <Panel title="Two-Factor Authentication (TOTP)">
        {totpEnabled ? (
          <>
            <div>Authenticator verification is enabled for this account.</div>
            <div className="formgrid" style={{ marginTop: 10 }}>
              <label>Password (to disable)
                <input type="password" value={disablePw} onChange={(e) => setDisablePw(e.target.value)} />
              </label>
            </div>
            <div className="rowfoot" style={{ marginTop: 10 }}>
              <button className="ghost" onClick={disableTotp} disabled={busy || !disablePw}>Disable 2FA</button>
            </div>
          </>
        ) : (
          <>
            <div>Protect sign-ins with an authenticator app code.</div>
            <div className="rowfoot" style={{ marginTop: 10 }}>
              <button className="primary" onClick={setupTotp} disabled={busy}>Begin Enrolment</button>
            </div>
            {totpSecret && (
              <>
                <div className="keyreveal" style={{ marginTop: 10 }}>
                  <div className="keyreveal-label">Secret (store in your authenticator now):</div>
                  <code>{totpSecret}</code>
                  <div className="keyreveal-label" style={{ marginTop: 6 }}>otpauth URI:</div>
                  <code>{totpUri}</code>
                </div>
                <div className="formgrid" style={{ marginTop: 10 }}>
                  <label>6-digit code
                    <input value={totpCode} onChange={(e) => setTotpCode(e.target.value)} placeholder="123456" />
                  </label>
                </div>
                <div className="rowfoot" style={{ marginTop: 10 }}>
                  <button className="primary" onClick={confirmTotp} disabled={busy || totpCode.trim().length !== 6}>Confirm &amp; Enable</button>
                </div>
              </>
            )}
          </>
        )}
      </Panel>

      <Panel title="Sessions">
        <div className="rowfoot" style={{ marginBottom: 10 }}>
          <button className="ghost" onClick={revokeAll} disabled={busy}>Revoke All Sessions</button>
        </div>
        <DataTable
          columns={[
            { key: 'token', label: 'Session' },
            { key: 'created_at', label: 'Created' },
            { key: 'expires_at', label: 'Expires' }
          ]}
          data={sessions}
          loading={loading}
        />
      </Panel>

      <div className="section-title">Login History</div>
      <DataTable
        columns={[
          { key: 'username', label: 'User' },
          { key: 'ip', label: 'IP' },
          { key: 'success', label: 'Success' },
          { key: 'created_at', label: 'Time' }
        ]}
        data={history.map((h) => ({
          username: h.username ?? '',
          ip: h.ip ?? h.ip_address ?? '',
          success: h.success == null ? (h.status ?? '') : String(h.success),
          created_at: h.created_at ?? h.at ?? ''
        }))}
        loading={loading}
      />
    </div>
  )
}
