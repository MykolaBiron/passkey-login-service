import { useState, type FormEvent } from 'react'
import { describeError, passkeysSupported, registerPasskey, signInWithPasskey } from '../webauthn'

export function Welcome({ onSignedIn }: { onSignedIn: () => void }) {
  const [label, setLabel] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string>()

  async function run(action: () => Promise<unknown>) {
    setBusy(true)
    setError(undefined)
    try {
      await action()
      onSignedIn()
    } catch (e) {
      setError(describeError(e))
    } finally {
      setBusy(false)
    }
  }

  function createAccount(e: FormEvent) {
    e.preventDefault()
    void run(() => registerPasskey(label.trim()))
  }

  if (!passkeysSupported()) {
    return (
      <section className="card">
        <h2>Passkeys are not available</h2>
        <p>This browser does not support passkeys. Try a current version of Chrome, Edge, Safari or Firefox.</p>
      </section>
    )
  }

  return (
    <>
      <section className="card">
        <h2>Sign in</h2>
        <p className="muted">No username, no password. Your device asks for your fingerprint, face or PIN.</p>
        <button className="primary" disabled={busy} onClick={() => void run(signInWithPasskey)}>
          Sign in with a passkey
        </button>
      </section>

      <section className="card">
        <h2>Create an account</h2>
        <form onSubmit={createAccount}>
          <label htmlFor="label">Name for this account in your password manager</label>
          <input
            id="label"
            value={label}
            maxLength={64}
            required
            placeholder="e.g. Passkey demo"
            onChange={(e) => setLabel(e.target.value)}
          />
          <p className="hint">Stays on your device. We never store it.</p>
          <button type="submit" disabled={busy || label.trim() === ''}>
            Create account with a passkey
          </button>
        </form>
      </section>

      {error && (
        <p className="error" role="alert">
          {error}
        </p>
      )}
    </>
  )
}
