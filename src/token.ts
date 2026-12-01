// Agent token minting (AAuth Protocol §5.3.1).

import { randomUUID } from 'node:crypto'
import { SignJWT, type JWK } from 'jose'
import type { ProviderConfig } from './config.js'
import { SIGNING_ALG, type KeySet } from './keys.js'

export const AGENT_TOKEN_TYP = 'aa-agent+jwt'
export const AGENT_DWK = 'aauth-agent.json'
/** Provisional name of the extension claim carrying the on-chain badge. Single source of truth. */
export const CONCORDIUM_CLAIM = 'concordium'

/** AAuth §5.2 local part; lowercase only (whoami is stricter than the draft). No '+' at top level. */
const LOCAL_PART = /^[a-z0-9\-_.]{1,255}$/

export interface ConcordiumClaim {
  network: string
  owner: string
  badge: string
  /** The CIS-8 key the agent signed with: namespace and key type (the public key is cnf.jwk). */
  cis8?: { namespace: string; key_type: string }
  verify?: string
}

export interface MintInput {
  /** Local part of the agent identifier, e.g. "badge-1060". */
  local: string
  /** The agent's Ed25519 public key; becomes cnf.jwk. */
  agentJwk: JWK
  concordium?: ConcordiumClaim
  /** Override "now" (seconds). Tests only. */
  now?: number
}

export function agentIdentifier(local: string, domain: string): string {
  if (!LOCAL_PART.test(local)) throw new Error(`invalid agent local part: ${JSON.stringify(local)}`)
  return `aauth:${local}@${domain}`
}

/** cnf.jwk: public members only, with the fully-specified alg AAuth requires. */
export function confirmationJwk(jwk: JWK): JWK {
  if (jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519' || typeof jwk.x !== 'string') {
    throw new Error('agent key must be an Ed25519 public JWK')
  }
  return { kty: 'OKP', crv: 'Ed25519', x: jwk.x, alg: SIGNING_ALG }
}

export async function mintAgentToken(cfg: ProviderConfig, keys: KeySet, input: MintInput): Promise<string> {
  const iat = input.now ?? Math.floor(Date.now() / 1000)
  const claims: Record<string, unknown> = {
    dwk: AGENT_DWK,
    cnf: { jwk: confirmationJwk(input.agentJwk) },
  }
  if (input.concordium) claims[CONCORDIUM_CLAIM] = input.concordium
  return new SignJWT(claims)
    .setProtectedHeader({ alg: SIGNING_ALG, typ: AGENT_TOKEN_TYP, kid: keys.current.kid })
    .setIssuer(cfg.issuer)
    .setSubject(agentIdentifier(input.local, cfg.domain))
    .setJti(randomUUID())
    .setIssuedAt(iat)
    .setExpirationTime(iat + cfg.tokenTtlSeconds)
    .sign(keys.current.privateKey)
}
