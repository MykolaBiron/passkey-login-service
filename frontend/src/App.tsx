import { useCallback, useEffect, useState } from 'react'
import { api } from './api'
import { Account } from './pages/Account'
import { Welcome } from './pages/Welcome'

type SessionState = 'loading' | 'signedOut' | 'signedIn'

export default function App() {
  const [state, setState] = useState<SessionState>('loading')

  const refresh = useCallback(async () => {
    const session = await api<{ signedIn: boolean }>('GET', '/api/session')
    setState(session.signedIn ? 'signedIn' : 'signedOut')
  }, [])

  useEffect(() => {
    void refresh()
  }, [refresh])

  const signedOut = useCallback(() => void refresh(), [refresh])

  return (
    <main>
      <header>
        <h1>Passkey Login</h1>
        <p className="muted">A privacy-first, passwordless sign-in demo.</p>
      </header>
      {state === 'loading' && <p className="muted">Loading…</p>}
      {state === 'signedOut' && <Welcome onSignedIn={() => void refresh()} />}
      {state === 'signedIn' && <Account onSignedOut={signedOut} />}
    </main>
  )
}
