import { api } from './api'

// Uses the browser's native JSON helpers (PublicKeyCredential.parse*OptionsFromJSON / toJSON),
// so no base64url plumbing or third-party WebAuthn library is needed.

type Json = Record<string, unknown>

export function passkeysSupported(): boolean {
  return (
    typeof PublicKeyCredential !== 'undefined' &&
    typeof PublicKeyCredential.parseCreationOptionsFromJSON === 'function'
  )
}

export async function registerPasskey(accountLabel: string, nickname?: string) {
  const options = await api<{ publicKey: Json }>('POST', '/api/webauthn/register/options', { accountLabel })
  const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(
    options.publicKey as unknown as PublicKeyCredentialCreationOptionsJSON,
  )
  const credential = (await navigator.credentials.create({ publicKey })) as PublicKeyCredential | null
  if (!credential) throw new Error('No passkey was created')
  return api<{ passkeyId: string; newAccount: boolean }>('POST', '/api/webauthn/register/verify', {
    credential: credential.toJSON(),
    nickname,
  })
}

export async function signInWithPasskey() {
  const options = await api<{ publicKey: Json }>('POST', '/api/webauthn/login/options')
  const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(
    options.publicKey as unknown as PublicKeyCredentialRequestOptionsJSON,
  )
  const credential = (await navigator.credentials.get({ publicKey })) as PublicKeyCredential | null
  if (!credential) throw new Error('No passkey was selected')
  await api<void>('POST', '/api/webauthn/login/verify', {
    credential: credential.toJSON(),
    // Only the area ("Europe") is kept server-side, for coarse, differentially private statistics.
    timeZone: Intl.DateTimeFormat().resolvedOptions().timeZone,
  })
}

export function describeError(e: unknown): string {
  if (e instanceof DOMException && e.name === 'NotAllowedError') return 'The passkey prompt was cancelled or timed out.'
  if (e instanceof DOMException && e.name === 'InvalidStateError') return 'This device already has a passkey for this account.'
  if (e && typeof e === 'object' && 'code' in e && typeof e.code === 'string') {
    switch (e.code) {
      case 'ceremony_expired':
        return 'That took too long. Please try again.'
      case 'signature_counter_invalid':
        return 'This passkey was rejected because it may have been cloned.'
      case 'step_up_required':
        return 'Please confirm with your passkey first.'
      default:
        return 'Passkey verification failed.'
    }
  }
  return 'Something went wrong. Please try again.'
}
