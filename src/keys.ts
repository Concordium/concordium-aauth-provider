// Provider signing keys. Ed25519 only (AAuth Protocol §11.3.1). The JWS `alg`
// is the fully-specified "Ed25519" (RFC 9864) — never the polymorphic "EdDSA",
// which AAuth forbids.

import { calculateJwkThumbprint, importJWK, type JWK, type CryptoKey } from 'jose'

export const SIGNING_ALG = 'Ed25519' as const

export interface ProviderKey {
  kid: string
  publicJwk: JWK
  privateKey: CryptoKey
}

export interface KeySet {
  /** The key new tokens are signed with. */
  current: ProviderKey
  /** Every published key (current first, then next). */
  all: ProviderKey[]
}

function parsePrivateJwk(raw: string, label: string): JWK {
  let jwk: JWK
  try {
    jwk = JSON.parse(raw) as JWK
  } catch {
    throw new Error(`${label}: not valid JSON`)
  }
  if (jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519' || typeof jwk.x !== 'string' || typeof jwk.d !== 'string') {
    throw new Error(`${label}: must be an Ed25519 private JWK (kty OKP, crv Ed25519, x, d)`)
  }
  return jwk
}

async function loadOne(raw: string, label: string): Promise<ProviderKey> {
  const jwk = parsePrivateJwk(raw, label)
  const publicBase: JWK = { kty: 'OKP', crv: 'Ed25519', x: jwk.x }
  // kid = RFC 7638 JWK thumbprint of the public key.
  const kid = await calculateJwkThumbprint(publicBase, 'sha256')
  const privateKey = (await importJWK({ kty: 'OKP', crv: 'Ed25519', x: jwk.x, d: jwk.d }, SIGNING_ALG)) as CryptoKey
  return {
    kid,
    publicJwk: { ...publicBase, kid, alg: SIGNING_ALG, use: 'sig' },
    privateKey,
  }
}

export async function loadKeySet(rawKeys: string[]): Promise<KeySet> {
  if (rawKeys.length === 0) throw new Error('no signing keys configured')
  const all = await Promise.all(rawKeys.map((k, i) => loadOne(k, i === 0 ? 'current signing key' : 'next signing key')))
  if (new Set(all.map((k) => k.kid)).size !== all.length) throw new Error('current and next signing keys are identical')
  return { current: all[0], all }
}

export function publicJwks(keys: KeySet): { keys: JWK[] } {
  return { keys: keys.all.map((k) => k.publicJwk) }
}
