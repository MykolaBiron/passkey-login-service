import { api } from '../api'

export function Home({ onSignedOut }: { onSignedOut: () => void }) {
  async function signOut() {
    await api<void>('POST', '/api/auth/logout')
    onSignedOut()
  }

  return (
    <section className="card">
      <h2>You're signed in</h2>
      <p className="muted">Signed in with a passkey. No password exists for this account.</p>
      <button onClick={() => void signOut()}>Sign out</button>
    </section>
  )
}
