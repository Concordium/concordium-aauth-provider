// @concordium-aauth/verify-concordium — OPTIONAL extra assurance for a verifier
// that has ALREADY accepted an AAuth agent token the standard way.
//
// It reads the token's `concordium` claim and confirms on chain that:
//   1. the claim names the network and badge contract this verifier trusts
//      (its own configuration — never the token's word for it);
//   2. the CIS-8004 badge is live and owned by the account the claim names;
//   3. the agent's key (cnf.jwk) is still bound in CIS-8 to that same owner,
//      and that binding points at this badge (binding and badge can be revoked
//      independently).
//
// Read-only: it never sends a transaction. It never throws on bad input, and any
// chain-read failure is "not_confirmed", never "confirmed".

import {
  ChainError,
  GrpcRegistryBackend,
  parseBadgeShortAddress,
  type AgentRecord,
  type Cis8Binding,
  type ExternalKey,
} from '../../chain-read/src/index.js'

export const CONCORDIUM_CLAIM = 'concordium'

/** The reads this helper needs. GrpcRegistryBackend implements it; tests can pass their own. */
export interface ChainReader {
  agentOf(tokenId: bigint): Promise<AgentRecord | null>
  ownerOfKey(key: ExternalKey): Promise<Cis8Binding | null>
  agentByExternalReference(key: ExternalKey): Promise<AgentRecord | null>
  /** Optional: CAIP-2 id of the chain the reader is connected to. When present, it must equal `network`. */
  networkId?(): Promise<string>
}

export interface VerifyConcordiumConfig {
  /** CAIP-2 id this verifier trusts, e.g. ccd:4221332d34e1694168c2a0c0b3fd0f27 (testnet). */
  network: string
  /** CIS-8004 Agent Registry instance this verifier trusts. */
  cis8004: { index: bigint; subindex: bigint }
  /** CIS-8 External Key Registry instance this verifier trusts. */
  cis8: { index: bigint; subindex: bigint }
  /** CIS-8 namespace / key type agent keys are bound under. Defaults: aauth:agent / ed25519. */
  /** Defaults for tokens whose claim does not name the key's CIS-8 namespace / key type. */
  namespace?: string
  keyType?: string
  /** Optional allow-list of CIS-8 namespaces this verifier accepts. Default: any. */
  allowedNamespaces?: '*' | string[]
  /** Either a reader, or a node gRPC endpoint (host:port) to build one. */
  reader?: ChainReader
  grpcEndpoint?: string
  grpcTls?: boolean
}

export type RefusedReason =
  | 'malformed_token' // not a JWT / claims not an object
  | 'malformed_claim' // concordium claim present but not the expected shape
  | 'network_mismatch' // claim names a network this verifier does not trust
  | 'contract_mismatch' // badge is on a different CIS-8004 instance than configured
  | 'missing_cnf' // no usable Ed25519 cnf.jwk to check the key binding
  | 'badge_not_found'
  | 'badge_not_active' // revoked
  | 'owner_mismatch' // badge owner on chain ≠ claim owner
  | 'key_not_bound' // cnf.jwk has no CIS-8 binding
  | 'key_binding_revoked'
  | 'key_owner_mismatch' // CIS-8 binding owner ≠ claim owner
  | 'badge_key_mismatch' // the binding does not point at this badge
  | 'namespace_not_allowed' // the key's CIS-8 namespace is outside this verifier's allow-list
  | 'unsupported_key_type' // the claim names a key type other than ed25519

export type VerifyResult =
  | { status: 'confirmed'; network: string; badge: string; tokenId: string; owner: string }
  | { status: 'no_claim' }
  | { status: 'refused'; reason: RefusedReason; detail?: string }
  | { status: 'not_confirmed'; reason: 'chain_unavailable' | 'chain_error' | 'node_network_mismatch'; detail: string }

type Claims = Record<string, unknown>

function decodeClaims(input: string | Claims): Claims | null {
  if (input && typeof input === 'object') return input
  if (typeof input !== 'string') return null
  const parts = input.split('.')
  if (parts.length !== 3) return null
  try {
    const c = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'))
    return c && typeof c === 'object' ? c : null
  } catch {
    return null
  }
}

const refused = (reason: RefusedReason, detail?: string): VerifyResult => ({ status: 'refused', reason, ...(detail ? { detail } : {}) })

/**
 * Optional on-chain confirmation of an ALREADY-VERIFIED AAuth agent token.
 * `token` may be the compact JWT or its decoded claims. This function does not
 * verify the JWT signature — do that first with any AAuth verifier.
 */
export async function verifyConcordium(token: string | Claims, cfg: VerifyConcordiumConfig): Promise<VerifyResult> {
  try {
    return await run(token, cfg)
  } catch (e) {
    // Never throw; never confirm on an unexpected failure.
    return { status: 'not_confirmed', reason: 'chain_error', detail: e instanceof Error ? e.message : String(e) }
  }
}

async function run(token: string | Claims, cfg: VerifyConcordiumConfig): Promise<VerifyResult> {
  const claims = decodeClaims(token)
  if (!claims) return refused('malformed_token')
  const claim = claims[CONCORDIUM_CLAIM]
  if (claim === undefined) return { status: 'no_claim' }
  if (!claim || typeof claim !== 'object') return refused('malformed_claim', 'concordium claim is not an object')
  const { network, owner, badge } = claim as Record<string, unknown>
  if (typeof network !== 'string' || typeof owner !== 'string' || typeof badge !== 'string') {
    return refused('malformed_claim', 'concordium claim needs string network, owner and badge')
  }

  // 1. Trust our configuration, not the token.
  if (network !== cfg.network) return refused('network_mismatch', `claim network ${network} ≠ configured ${cfg.network}`)
  const prefix = `${cfg.network}/cis-2:`
  if (!badge.startsWith(prefix)) return refused('malformed_claim', 'badge is not a CAIP-19 cis-2 address on the configured network')
  let addr
  try {
    addr = parseBadgeShortAddress(badge.slice(prefix.length))
  } catch (e) {
    return refused('malformed_claim', e instanceof Error ? e.message : 'bad badge address')
  }
  if (addr.index !== cfg.cis8004.index || addr.subindex !== cfg.cis8004.subindex) {
    return refused('contract_mismatch', `badge contract <${addr.index},${addr.subindex}> ≠ configured <${cfg.cis8004.index},${cfg.cis8004.subindex}>`)
  }

  // The key we will check in CIS-8.
  const cnf = (claims.cnf as { jwk?: Record<string, unknown> } | undefined)?.jwk
  if (!cnf || cnf.kty !== 'OKP' || cnf.crv !== 'Ed25519' || typeof cnf.x !== 'string') return refused('missing_cnf')
  const pk = Buffer.from(cnf.x, 'base64url')
  if (pk.length !== 32) return refused('missing_cnf', 'cnf.jwk.x is not a 32-byte Ed25519 key')
  // The namespace / key type the key is registered under come from the claim (newer tokens) and are
  // verified on chain below; tokens without them fall back to the configured defaults.
  const c8 = (claim as Record<string, unknown>).cis8 as { namespace?: unknown; key_type?: unknown } | undefined
  if (c8 !== undefined && (typeof c8 !== 'object' || c8 === null || typeof c8.namespace !== 'string' || typeof c8.key_type !== 'string')) {
    return refused('malformed_claim', 'concordium.cis8 must be { namespace, key_type } strings')
  }
  const namespace = (c8?.namespace as string | undefined) ?? cfg.namespace ?? 'aauth:agent'
  const keyType = (c8?.key_type as string | undefined) ?? cfg.keyType ?? 'ed25519'
  if (keyType !== 'ed25519') return refused('unsupported_key_type', `key type ${keyType}; AAuth agent keys are Ed25519`)
  if (cfg.allowedNamespaces && cfg.allowedNamespaces !== '*' && !cfg.allowedNamespaces.includes(namespace)) {
    return refused('namespace_not_allowed', `namespace ${namespace} is not accepted by this verifier`)
  }
  const key: ExternalKey = { namespace, key_type: keyType, public_key: new Uint8Array(pk) }

  const reader = cfg.reader ?? defaultReader(cfg)
  // Network guard: the reader must be connected to the network this verifier trusts.
  if (reader.networkId && confirmedReaders.get(reader) !== cfg.network) {
    let found: string
    try {
      found = await reader.networkId()
    } catch (e) {
      return { status: 'not_confirmed', reason: 'chain_unavailable', detail: e instanceof Error ? e.message : String(e) }
    }
    if (found !== cfg.network) return { status: 'not_confirmed', reason: 'node_network_mismatch', detail: `node is on ${found}, configured ${cfg.network}` }
    confirmedReaders.set(reader, found)
  }
  let agent: AgentRecord | null, binding: Cis8Binding | null, byKey: AgentRecord | null
  try {
    ;[agent, binding, byKey] = await Promise.all([reader.agentOf(addr.tokenId), reader.ownerOfKey(key), reader.agentByExternalReference(key)])
  } catch (e) {
    const unavailable = e instanceof ChainError ? e.code === 'chain_unavailable' : true
    return { status: 'not_confirmed', reason: unavailable ? 'chain_unavailable' : 'chain_error', detail: e instanceof Error ? e.message : String(e) }
  }

  // 2. Badge live and owned by the claimed owner.
  if (!agent) return refused('badge_not_found')
  if (agent.status !== 'Active') return refused('badge_not_active')
  if (agent.ownerAccount !== owner) return refused('owner_mismatch', `chain owner ${agent.ownerAccount} ≠ claim owner ${owner}`)
  // 3. Key still bound, to the same owner, pointing at this badge.
  if (!binding) return refused('key_not_bound')
  if (binding.status !== 'Active') return refused('key_binding_revoked')
  if (binding.owner !== owner) return refused('key_owner_mismatch')
  if (!byKey || byKey.tokenId !== addr.tokenId) return refused('badge_key_mismatch', 'the key’s CIS-8 binding does not reference this badge')

  return { status: 'confirmed', network, badge, tokenId: addr.tokenId.toString(), owner }
}

const readers = new Map<string, ChainReader>()
/** Readers already confirmed, with the network they were confirmed on. */
const confirmedReaders = new WeakMap<ChainReader, string>()
function defaultReader(cfg: VerifyConcordiumConfig): ChainReader {
  if (!cfg.grpcEndpoint) throw new ChainError('chain_unavailable', 'no reader or grpcEndpoint configured')
  const k = `${cfg.grpcEndpoint}|${cfg.cis8.index},${cfg.cis8.subindex}|${cfg.cis8004.index},${cfg.cis8004.subindex}`
  let r = readers.get(k)
  if (!r) {
    r = new GrpcRegistryBackend({ endpoint: cfg.grpcEndpoint, tls: cfg.grpcTls ?? true, cis8: cfg.cis8, cis8004: cfg.cis8004 })
    readers.set(k, r)
  }
  return r
}
