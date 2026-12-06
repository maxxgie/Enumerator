import { permissionLabel } from '../auth/permissions'

interface AccessDeniedProps {
  location: string
  required: string
  role: string
  onSwitch: () => void
}

// Shown when an authenticated user reaches a tab/subtab their role cannot view.
export function AccessDenied({ location, required, role, onSwitch }: AccessDeniedProps) {
  return (
    <div className="loginwrap">
      <div className="login" role="alert">
        <div className="brandline">
          <div style={{ width: 28, height: 28, background: 'var(--burp)', color: '#fff', display: 'grid', placeItems: 'center', fontWeight: 800, fontSize: 11, borderRadius: 2 }}>TS</div>
          <h1>Access Restricted</h1>
        </div>
        <p>Security Workstation — Local Web UI</p>
        <div style={{ border: '1px solid var(--line)', background: 'var(--bar)', borderRadius: 3, padding: '8px 10px', marginBottom: 10 }}>
          <div style={{ fontSize: 11, color: 'var(--muted)', textTransform: 'uppercase', letterSpacing: 0.5 }}>Forbidden</div>
          <div style={{ fontSize: 13, fontWeight: 600 }}>{location}</div>
          <div style={{ fontSize: 11, color: 'var(--muted)' }}>
            Your role <b>{role}</b> lacks {permissionLabel(required)}.
          </div>
        </div>
        <button type="button" className="primary" onClick={onSwitch}>
          Sign in as a different user
        </button>
        <div className="foot">
          <span>v0.5.0</span>
          <span>Contact an administrator to request access.</span>
        </div>
      </div>
    </div>
  )
}