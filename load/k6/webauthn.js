// A software passkey for k6: ES256 keys via WebCrypto, CBOR attestation, and assertions in the
// same JSON shape a browser's PublicKeyCredential.toJSON() produces.
import { b64decode, b64encode } from 'k6/encoding';

const subtle = crypto.subtle;
const FLAGS_UP_UV_BE_BS = 0x01 | 0x04 | 0x08 | 0x10; // a synced passkey: counter stays 0
const FLAG_AT = 0x40;

export const b64url = (bytes) => b64encode(toBuffer(bytes), 'rawurl');
export const fromB64url = (s) => new Uint8Array(b64decode(s, 'rawurl'));

function toBuffer(bytes) {
  return bytes instanceof ArrayBuffer ? bytes : bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
}

function ascii(str) {
  const out = new Uint8Array(str.length);
  for (let i = 0; i < str.length; i++) out[i] = str.charCodeAt(i);
  return out;
}

function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

async function sha256(bytes) {
  return new Uint8Array(await subtle.digest('SHA-256', bytes));
}

// Minimal CBOR: unsigned/negative ints, byte strings, text strings and maps (as [key, value] arrays).
function head(major, n) {
  if (n < 24) return [(major << 5) | n];
  if (n < 256) return [(major << 5) | 24, n];
  return [(major << 5) | 25, (n >> 8) & 255, n & 255];
}

export function cbor(value) {
  if (typeof value === 'number') return new Uint8Array(value >= 0 ? head(0, value) : head(1, -1 - value));
  if (value instanceof Uint8Array) return concat(new Uint8Array(head(2, value.length)), value);
  if (typeof value === 'string') return concat(new Uint8Array(head(3, value.length)), ascii(value));
  if (Array.isArray(value)) {
    return concat(new Uint8Array(head(5, value.length)), ...value.flatMap(([k, v]) => [cbor(k), cbor(v)]));
  }
  throw new Error('unsupported CBOR value');
}

// WebCrypto ECDSA returns r||s; WebAuthn wants an ASN.1 DER SEQUENCE of two INTEGERs.
function derSignature(raw) {
  const integer = (bytes) => {
    let i = 0;
    while (i < bytes.length - 1 && bytes[i] === 0) i++;
    let v = bytes.slice(i);
    if (v[0] & 0x80) v = concat(new Uint8Array([0]), v);
    return concat(new Uint8Array([0x02, v.length]), v);
  };
  const body = concat(integer(raw.slice(0, 32)), integer(raw.slice(32, 64)));
  return concat(new Uint8Array([0x30, body.length]), body);
}

function clientData(type, challenge, origin) {
  return ascii(JSON.stringify({ type, challenge, origin, crossOrigin: false }));
}

/** navigator.credentials.create(): returns the credential JSON and a serialisable key record. */
export async function createPasskey(publicKey, origin) {
  const keys = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const raw = new Uint8Array(await subtle.exportKey('raw', keys.publicKey));
  const credentialId = crypto.getRandomValues(new Uint8Array(32));
  const coseKey = cbor([[1, 2], [3, -7], [-1, 1], [-2, raw.slice(1, 33)], [-3, raw.slice(33, 65)]]);

  const authData = concat(
    await sha256(ascii(publicKey.rp.id)),
    new Uint8Array([FLAGS_UP_UV_BE_BS | FLAG_AT, 0, 0, 0, 0]),
    new Uint8Array(16),
    new Uint8Array([0, credentialId.length]),
    credentialId,
    coseKey,
  );
  const attestationObject = cbor([['fmt', 'none'], ['attStmt', []], ['authData', authData]]);
  const pkcs8 = await subtle.exportKey('pkcs8', keys.privateKey);

  return {
    credential: {
      id: b64url(credentialId),
      rawId: b64url(credentialId),
      type: 'public-key',
      response: {
        clientDataJSON: b64url(clientData('webauthn.create', publicKey.challenge, origin)),
        attestationObject: b64url(attestationObject),
        transports: ['internal'],
      },
      clientExtensionResults: {},
    },
    key: { credentialId: b64url(credentialId), userHandle: publicKey.user.id, pkcs8: b64url(pkcs8), rpId: publicKey.rp.id },
  };
}

const importedKeys = {};

/** navigator.credentials.get() with a previously created key record. */
export async function getAssertion(publicKey, origin, key) {
  if (!importedKeys[key.credentialId]) {
    importedKeys[key.credentialId] = await subtle.importKey(
      'pkcs8', toBuffer(fromB64url(key.pkcs8)), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  }
  const rpId = publicKey.rpId || key.rpId;
  const authData = concat(await sha256(ascii(rpId)), new Uint8Array([FLAGS_UP_UV_BE_BS, 0, 0, 0, 0]));
  const data = clientData('webauthn.get', publicKey.challenge, origin);
  const signed = concat(authData, await sha256(data));
  const raw = new Uint8Array(await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, importedKeys[key.credentialId], signed));

  return {
    id: key.credentialId,
    rawId: key.credentialId,
    type: 'public-key',
    response: {
      clientDataJSON: b64url(data),
      authenticatorData: b64url(authData),
      signature: b64url(derSignature(raw)),
      userHandle: key.userHandle,
    },
    clientExtensionResults: {},
  };
}
