// Agent key → on-chain status. Checks BOTH registries every time (they can be
// revoked independently), caches results for 60 s, and turns any chain failure
// into a deny with a typed error — never an allow.

import type { JWK } from 'jose'
import { badgeCaip19, badgeShortAddress } from './token-address.js'
import { ChainError, type AgentRecord, type Cis8Binding, type ExternalKey, type LookupOk, type LookupResult, type RegistryBackend } from './types.js'

/** Where the agent says to look. Only ever a hint: every part is verified on chain. */
export interface LookupHint {
  /** CIS-8004 badge token id the agent claims to be. */
  badge?: bigint
  /** CIS-8 namespace the agent's key is registered under. */
  namespace?: string
}

export interface LookupOptions {
  backend: RegistryBackend
  /** CAIP-2 network id, e.g. ccd:4221332d34e1694168c2a0c0b3fd0f27. */
  network: string
  cis8004: { index: bigint; subindex: bigint }
  /** CIS-8 contract the badge's external reference must point at (checked when a badge hint is used). */
  cis8?: { index: bigint; subindex: bigint }
  /**
   * Namespace tried first when the agent sends no hint (kept for compatibility: "aauth:agent").
   * Further no-hint namespaces come from `probeNamespaces`.
   */
  namespace: string
  /** Extra namespaces tried, in order, when the agent sends no hint. Default: the network's own CAIP-2 id. */
  probeNamespaces?: string[]
  /** Operator allow-list of CIS-8 namespaces. Default: any. */
  allowedNamespaces?: '*' | string[]
  /** CIS-8 key type of the agent key. Only Ed25519 can sign AAuth requests. */
  keyType: string
  cacheTtlMs?: number
  /** Injectable clock (ms). Tests only. */
  now?: () => number
}

export const DEFAULT_CACHE_TTL_MS = 60_000

/** Result of comparing the chain the backend is connected to with the configured network. */
export type NetworkCheck =
  | { status: 'ok'; network: string }
  | { status: 'mismatch'; configured: string; found: string }
  | { status: 'unavailable'; detail: string }
  | { status: 'unsupported' } // backend can't report its network (some fixtures)

/** Accepts raw 32 bytes or an Ed25519 public JWK. */
export function ed25519PublicKeyBytes(input: Uint8Array | JWK): Uint8Array {
  if (input instanceof Uint8Array) {
    if (input.length !== 32) throw new ChainError('invalid_key', `Ed25519 public key must be 32 bytes, got ${input.length}`)
    return input
  }
  if (input.kty !== 'OKP' || input.crv !== 'Ed25519' || typeof input.x !== 'string') {
    throw new ChainError('invalid_key', 'expected an Ed25519 public JWK (kty OKP, crv Ed25519)')
  }
  if ((input as { d?: unknown }).d !== undefined) throw new ChainError('invalid_key', 'refusing a JWK that carries private key material')
  const bytes = Buffer.from(input.x, 'base64url')
  if (bytes.length !== 32) throw new ChainError('invalid_key', 'JWK x is not 32 bytes')
  return new Uint8Array(bytes)
}

export class AgentKeyLookup {
  private cache = new Map<string, { at: number; value: LookupOk }>()
  /** Set once the connected chain has been confirmed to be the configured network. */
  private networkConfirmed = false
  private readonly ttl: number
  private readonly now: () => number

  constructor(private opts: LookupOptions) {
    this.ttl = opts.cacheTtlMs ?? DEFAULT_CACHE_TTL_MS
    this.now = opts.now ?? Date.now
  }

  /**
   * Network guard: read the chain the backend is connected to and compare it with the
   * configured network. Never throws. A confirmed match is remembered; failures are not.
   */
  async checkNetwork(): Promise<NetworkCheck> {
    const backend = this.opts.backend
    if (!backend.networkId) return { status: 'unsupported' }
    let found: string
    try {
      found = await backend.networkId()
    } catch (e) {
      return { status: 'unavailable', detail: e instanceof Error ? e.message : String(e) }
    }
    if (found !== this.opts.network) return { status: 'mismatch', configured: this.opts.network, found }
    this.networkConfirmed = true
    return { status: 'ok', network: found }
  }

  /**
   * Is this Ed25519 key allowed a token? The key must be bound in CIS-8 (Active) under some
   * namespace to an account, and a live CIS-8004 badge owned by that account must link exactly
   * that key. The chain is the only authority; `hint` only says where to look.
   */
  async lookup(input: Uint8Array | JWK, hint: LookupHint = {}): Promise<LookupResult> {
    let pk: Uint8Array
    try {
      pk = ed25519PublicKeyBytes(input)
    } catch (e) {
      return deny(e)
    }
    const cacheKey = `${Buffer.from(pk).toString('hex')}|${hint.badge ?? ''}|${hint.namespace ?? ''}`
    const hit = this.cache.get(cacheKey)
    if (hit && this.now() - hit.at < this.ttl) return { ...hit.value, source: 'cache' }

    // Never read registry data from a chain we haven't confirmed is the configured network.
    if (!this.networkConfirmed) {
      const nc = await this.checkNetwork()
      if (nc.status === 'mismatch') return deny(new ChainError('network_mismatch', `connected to ${nc.found}, configured ${nc.configured}`))
      if (nc.status === 'unavailable') return deny(new ChainError('chain_unavailable', nc.detail))
    }

    let value: LookupOk
    try {
      value = await this.resolve(pk, hint)
    } catch (e) {
      // Failures are never cached and never allow.
      return deny(e)
    }
    this.cache.set(cacheKey, { at: this.now(), value })
    return value
  }

  private allowedNs(ns: string): boolean {
    const a = this.opts.allowedNamespaces ?? '*'
    return a === '*' || a.includes(ns)
  }

  private empty(reason: LookupOk['reason'], detail?: string, ns: string | null = null): LookupOk {
    return {
      ok: true,
      registered: false,
      badgeActive: false,
      allowed: false,
      reason,
      ownerAccount: null,
      badgeTokenId: null,
      badgeTokenAddress: null,
      agentUri: null,
      metadataHash: null,
      cis8Namespace: ns,
      cis8KeyType: ns === null ? null : this.opts.keyType,
      ...(detail ? { detail } : {}),
      source: 'chain',
    }
  }

  private async resolve(pk: Uint8Array, hint: LookupHint): Promise<LookupOk> {
    const kt = this.opts.keyType
    // 1. Badge hint: the badge itself names its linked key; it must be exactly this key.
    if (hint.badge !== undefined) {
      if (!this.opts.backend.agentOf) throw new ChainError('chain_unavailable', 'backend cannot read badges (agentOf)')
      const agent = await this.opts.backend.agentOf(hint.badge)
      if (!agent) return this.empty('hint_mismatch', `badge ${hint.badge} does not exist on this network`)
      const ref = agent.externalReference
      if (!ref || ref.kind !== 'Cis8') return this.empty('hint_mismatch', `badge ${hint.badge} links no CIS-8 key`)
      const c8 = this.opts.cis8
      if (c8 && (ref.contract.index !== c8.index || ref.contract.subindex !== c8.subindex)) {
        return this.empty('hint_mismatch', `badge ${hint.badge} links a key in a different CIS-8 contract`)
      }
      if (ref.key.key_type !== kt) {
        return this.empty('unsupported_key_type', `badge ${hint.badge} links a ${ref.key.key_type} key; only ${kt} keys can sign AAuth requests`, ref.key.namespace)
      }
      if (!Buffer.from(ref.key.public_key).equals(Buffer.from(pk))) return this.empty('hint_mismatch', `badge ${hint.badge} links a different key`)
      if (hint.namespace !== undefined && hint.namespace !== ref.key.namespace) {
        return this.empty('hint_mismatch', `badge ${hint.badge} links this key under namespace ${ref.key.namespace}, not ${hint.namespace}`)
      }
      if (!this.allowedNs(ref.key.namespace)) return this.empty('namespace_not_allowed', `namespace ${ref.key.namespace} is not accepted here`, ref.key.namespace)
      const r = await this.readChain({ namespace: ref.key.namespace, key_type: kt, public_key: pk })
      // The reverse index must point back at the hinted badge. It can't differ if the forward link matched, but never assume.
      if (r.allowed && r.badgeTokenId !== hint.badge.toString()) {
        return this.empty('hint_mismatch', `the chain links this key to badge ${r.badgeTokenId}, not ${hint.badge}`, ref.key.namespace)
      }
      return r
    }
    // 2. Namespace hint: look only there.
    if (hint.namespace !== undefined) {
      if (!this.allowedNs(hint.namespace)) return this.empty('namespace_not_allowed', `namespace ${hint.namespace} is not accepted here`, hint.namespace)
      return this.readChain({ namespace: hint.namespace, key_type: kt, public_key: pk })
    }
    // 3. No hint: try the configured probe namespaces. More than one live match means refuse (never guess).
    const probes = [...new Set([this.opts.namespace, ...(this.opts.probeNamespaces ?? [this.opts.network])])].filter((ns) => this.allowedNs(ns))
    const results: LookupOk[] = []
    for (const ns of probes) results.push(await this.readChain({ namespace: ns, key_type: kt, public_key: pk }))
    const ok = results.filter((r) => r.allowed)
    if (ok.length === 1) return ok[0]
    if (ok.length > 1) {
      return this.empty('ambiguous', `this key is linked from more than one badge (${ok.map((r) => `${r.badgeTokenId} under ${r.cis8Namespace}`).join(', ')}); send a badge hint`)
    }
    // Nothing allowed: report the most informative refusal (a binding found beats not_bound).
    const informative = results.find((r) => r.reason !== 'not_bound')
    if (informative) return informative
    return this.empty('not_bound', `no CIS-8 binding for this key under ${probes.join(', ')}; if it is registered under another namespace, send a badge hint`)
  }

  private async readChain(key: ExternalKey): Promise<LookupOk> {
    const [binding, agent]: [Cis8Binding | null, AgentRecord | null] = await Promise.all([
      this.opts.backend.ownerOfKey(key),
      this.opts.backend.agentByExternalReference(key),
    ])
    const base: LookupOk = { ...this.empty('not_bound', undefined, key.namespace), ownerAccount: binding?.owner ?? null }
    if (agent) {
      const short = badgeShortAddress(this.opts.cis8004.index, this.opts.cis8004.subindex, agent.tokenId)
      Object.assign(base, {
        badgeTokenId: agent.tokenId.toString(),
        badgeTokenAddress: badgeCaip19(this.opts.network, short),
        agentUri: agent.agentUri,
        metadataHash: agent.metadataHashHex,
        badgeActive: agent.status === 'Active',
        ownerAccount: binding?.owner ?? agent.ownerAccount,
      })
    }
    if (!binding) return { ...base, reason: 'not_bound' }
    if (binding.status !== 'Active') return { ...base, reason: 'cis8_revoked', detail: `the CIS-8 binding under ${key.namespace} is revoked` }
    if (!agent) return { ...base, reason: 'no_badge', detail: `the key is bound under ${key.namespace}, but no live badge links it (set the badge external reference to this key)` }
    if (agent.ownerAccount !== binding.owner) return { ...base, reason: 'owner_mismatch', detail: 'the badge owner differs from the key binding owner' }
    const registered = true
    const badgeActive = agent.status === 'Active'
    return { ...base, registered, badgeActive, allowed: registered && badgeActive, reason: badgeActive ? 'ok' : 'badge_revoked' }
  }

  /** For tests / ops. */
  clearCache(): void {
    this.cache.clear()
  }
}

function deny(e: unknown): LookupResult {
  if (e instanceof ChainError) return { ok: false, allowed: false, error: { code: e.code, message: e.message } }
  return { ok: false, allowed: false, error: { code: 'chain_unavailable', message: e instanceof Error ? e.message : String(e) } }
}
