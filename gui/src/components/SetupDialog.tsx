import { useState } from 'react'

interface SetupDialogProps {
  onComplete: () => void
}

const STEPS = [
  { id: 'welcome', title: 'Welcome', desc: 'Configure your Takeover Scanner workstation.' },
  { id: 'database', title: 'Database', desc: 'Select or create the SQLite database.' },
  { id: 'scope', title: 'Scope', desc: 'Define your initial target scope.' },
  { id: 'complete', title: 'Complete', desc: 'Setup finished. Ready to scan.' }
]

export function SetupDialog({ onComplete }: SetupDialogProps) {
  const [step, setStep] = useState(0)
  const [dbPath, setDbPath] = useState('./scanner.db')
  const [scope, setScope] = useState('example.com')

  const next = () => {
    if (step < STEPS.length - 1) setStep(step + 1)
  }

  const prev = () => {
    if (step > 0) setStep(step - 1)
  }

  const finish = () => {
    localStorage.setItem('setupComplete', 'true')
    localStorage.setItem('dbPath', dbPath)
    localStorage.setItem('initialScope', scope)
    onComplete()
  }

  const current = STEPS[step]

  return (
    <div className="backdrop">
      <div className="dialog" style={{ maxWidth: '640px' }}>
        <div className="dialog-h">
          <span>{current.title}</span>
          <span className="x" onClick={() => {}}>×</span>
        </div>
        <div className="dialog-b" style={{ padding: '24px' }}>
          <div style={{ marginBottom: '24px' }}>
            <h2 style={{ margin: '0 0 8px', fontSize: '18px' }}>{current.title}</h2>
            <p style={{ margin: 0, color: 'var(--muted)', fontSize: '13px' }}>{current.desc}</p>
          </div>

          {step === 1 && (
            <div>
              <label>Database Path</label>
              <input
                type="text"
                value={dbPath}
                onChange={(e) => setDbPath(e.target.value)}
                placeholder="./scanner.db"
                style={{ marginBottom: '12px' }}
              />
              <p style={{ fontSize: '11px', color: 'var(--muted)' }}>
                The database stores all scan results, findings, and configuration.
              </p>
            </div>
          )}

          {step === 2 && (
            <div>
              <label>Initial Scope (root domain)</label>
              <input
                type="text"
                value={scope}
                onChange={(e) => setScope(e.target.value)}
                placeholder="example.com"
                style={{ marginBottom: '12px' }}
              />
              <p style={{ fontSize: '11px', color: 'var(--muted)' }}>
                Enter the root domain to scan. Subdomains will be discovered automatically.
              </p>
            </div>
          )}

          {step === 3 && (
            <div style={{ textAlign: 'center', padding: '20px' }}>
              <div style={{ fontSize: '48px', marginBottom: '16px' }}>✓</div>
              <h3 style={{ margin: '0 0 8px' }}>Setup Complete</h3>
              <p style={{ color: 'var(--muted)', margin: 0 }}>
                Your workstation is ready. The first scan will begin automatically.
              </p>
            </div>
          )}

          <div style={{ display: 'flex', justifyContent: 'space-between', marginTop: '24px', paddingTop: '16px', borderTop: '1px solid var(--line)' }}>
            <button
              className="ghost"
              onClick={prev}
              disabled={step === 0}
              style={{ visibility: step === 0 ? 'hidden' : 'visible' }}
            >
              Back
            </button>
            <div style={{ display: 'flex', gap: '8px' }}>
              {step < STEPS.length - 1 ? (
                <button className="primary" onClick={next}>Next</button>
              ) : (
                <button className="primary" onClick={finish}>Finish</button>
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  )
}