import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { api } from '../api'
import { describeError, registerPasskey, signInWithPasskey } from '../webauthn'

type Passkey = {
  id: string
  nickname: string
  createdAt: string
  lastUsedOn: string | null
  synced: boolean
}

type AccountView = {
  createdAt: string
  email: string | null
  passkeys: Passkey[]
}

const dateFormat = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium' })
const formatDate = (iso: string) => dateFormat.format(new Date(iso))

export function Account({ onSignedOut }: { onSignedOut: () => void }) {
  const [account, setAccount] = useState<AccountView>()
  const [message, setMessage] = useState<string>()
  const [error, setError] = useState<string>()
  const [busy, setBusy] = useState(false)

  const load = useCallback(async () => {
    setAccount(await api<AccountView>('GET', '/api/account'))
  }, [])

  useEffect(() => {
    load().catch(() => onSignedOut())
  }, [load, onSignedOut])

  async function run(action: () => Promise<unknown>, done?: string) {
    setBusy(true)
    setError(undefined)
    setMessage(undefined)
    try {
      await action()
      if (done) setMessage(done)
    } catch (e) {
      setError(describeError(e))
    } finally {
      setBusy(false)
    }
  }

  if (!account) return <p className="muted">Loading…</p>

  return (
    <>
      <section className="card">
        <h2>Your account</h2>
        <p className="muted">Created {formatDate(account.createdAt)}. There is no password to steal or forget.</p>
        <div className="row">
          <button
            disabled={busy}
            onClick={() => void run(async () => {
              await api<void>('POST', '/api/auth/logout')
              onSignedOut()
            })}
          >
            Sign out
          </button>
          <button
            disabled={busy}
            onClick={() => void run(async () => {
              await api<void>('POST', '/api/account/signout-all')
              onSignedOut()
            })}
          >
            Sign out everywhere
          </button>
        </div>
      </section>

      <Passkeys
        passkeys={account.passkeys}
        busy={busy}
        run={(action, done) => run(async () => {
          await action()
          await load()
        }, done)}
      />

      <EmailCard
        email={account.email}
        busy={busy}
        onSave={(email) => run(async () => {
          await api<void>('PUT', '/api/account/email', { email })
          await load()
        }, email ? 'Email saved (encrypted at rest).' : 'Email removed.')}
      />

      <section className="card">
        <h2>Your data</h2>
        <p className="muted">
          We store only what sign-in needs: your passkeys' public keys, an optional email, and sign-in events
          for 30 days. Never passwords, names, IP addresses or device fingerprints.
        </p>
        <button disabled={busy} onClick={() => void run(downloadExport)}>
          Download my data
        </button>
      </section>

      <DeleteAccount busy={busy} run={run} onDeleted={onSignedOut} />

      {message && <p className="muted" role="status">{message}</p>}
      {error && <p className="error" role="alert">{error}</p>}
    </>
  )
}

function Passkeys({
  passkeys,
  busy,
  run,
}: {
  passkeys: Passkey[]
  busy: boolean
  run: (action: () => Promise<unknown>, done?: string) => Promise<void>
}) {
  const [editing, setEditing] = useState<string>()
  const [name, setName] = useState('')
  const [label, setLabel] = useState('')

  function rename(e: FormEvent, id: string) {
    e.preventDefault()
    void run(async () => {
      await api<void>('PATCH', `/api/account/passkeys/${id}`, { nickname: name.trim() })
      setEditing(undefined)
    })
  }

  function add(e: FormEvent) {
    e.preventDefault()
    void run(async () => {
      await registerPasskey(label.trim())
      setLabel('')
    }, 'Passkey added.')
  }

  return (
    <section className="card">
      <h2>Passkeys</h2>
      <ul className="passkeys">
        {passkeys.map((p) => (
          <li key={p.id}>
            {editing === p.id ? (
              <form className="row" onSubmit={(e) => rename(e, p.id)}>
                <input value={name} maxLength={64} required onChange={(e) => setName(e.target.value)} />
                <button type="submit" disabled={busy || name.trim() === ''}>Save</button>
                <button type="button" onClick={() => setEditing(undefined)}>Cancel</button>
              </form>
            ) : (
              <>
                <div>
                  <strong>{p.nickname}</strong>
                  <span className="tag">{p.synced ? 'Synced' : 'This device only'}</span>
                  <div className="hint">
                    Added {formatDate(p.createdAt)}
                    {p.lastUsedOn ? ` · last used ${formatDate(p.lastUsedOn)}` : ''}
                  </div>
                </div>
                <div className="row">
                  <button
                    disabled={busy}
                    onClick={() => {
                      setEditing(p.id)
                      setName(p.nickname)
                    }}
                  >
                    Rename
                  </button>
                  <button
                    className="danger"
                    disabled={busy || passkeys.length === 1}
                    title={passkeys.length === 1 ? 'You need at least one passkey' : undefined}
                    onClick={() => void run(() => api<void>('DELETE', `/api/account/passkeys/${p.id}`), 'Passkey removed.')}
                  >
                    Remove
                  </button>
                </div>
              </>
            )}
          </li>
        ))}
      </ul>
      <form onSubmit={add}>
        <label htmlFor="new-label">Add a passkey on another device or password manager</label>
        <div className="row">
          <input
            id="new-label"
            value={label}
            maxLength={64}
            required
            placeholder="Name shown in your password manager"
            onChange={(e) => setLabel(e.target.value)}
          />
          <button type="submit" disabled={busy || label.trim() === ''}>Add passkey</button>
        </div>
      </form>
    </section>
  )
}

function EmailCard({
  email,
  busy,
  onSave,
}: {
  email: string | null
  busy: boolean
  onSave: (email: string | null) => Promise<void>
}) {
  const [value, setValue] = useState(email ?? '')

  return (
    <section className="card">
      <h2>Contact email (optional)</h2>
      <form
        onSubmit={(e) => {
          e.preventDefault()
          void onSave(value.trim() || null)
        }}
      >
        <div className="row">
          <input type="email" value={value} maxLength={254} placeholder="you@example.com" onChange={(e) => setValue(e.target.value)} />
          <button type="submit" disabled={busy}>Save</button>
          {email && (
            <button type="button" disabled={busy} onClick={() => {
              setValue('')
              void onSave(null)
            }}>
              Remove
            </button>
          )}
        </div>
      </form>
    </section>
  )
}

function DeleteAccount({
  busy,
  run,
  onDeleted,
}: {
  busy: boolean
  run: (action: () => Promise<unknown>) => Promise<void>
  onDeleted: () => void
}) {
  const [confirming, setConfirming] = useState(false)

  return (
    <section className="card">
      <h2>Delete account</h2>
      <p className="muted">
        Permanently deletes your account, passkeys, email and sign-in history. This cannot be undone. Remember to
        also remove the passkey from your password manager.
      </p>
      {confirming ? (
        <div className="row">
          <button
            className="danger"
            disabled={busy}
            onClick={() => void run(async () => {
              // Step-up: deleting needs a fresh passkey check, not just an open session.
              await signInWithPasskey()
              await api<void>('DELETE', '/api/account')
              onDeleted()
            })}
          >
            Confirm with passkey and delete
          </button>
          <button disabled={busy} onClick={() => setConfirming(false)}>Cancel</button>
        </div>
      ) : (
        <button className="danger" disabled={busy} onClick={() => setConfirming(true)}>
          Delete my account
        </button>
      )}
    </section>
  )
}

async function downloadExport() {
  const data = await api<unknown>('GET', '/api/account/export')
  const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' }))
  const link = document.createElement('a')
  link.href = url
  link.download = 'my-passkey-login-data.json'
  link.click()
  URL.revokeObjectURL(url)
}
