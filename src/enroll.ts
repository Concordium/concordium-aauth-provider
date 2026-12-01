// POST enrolment: the agent proves control of its Ed25519 key with an RFC 9421
// HTTP Message Signature (Signature-Key scheme hwk — it has no token yet), the
// provider reads both Concordium registries, and issues an AAuth agent token
// only when the lookup says `allowed`.
//
// Order: signature → replay → rate limit → chain lookup → mint. Chain failures
// are refusals (503), never tokens.

import { verify as verifyHttpSig } from '@hellocoop/httpsig'
import type { Context } from 'hono'
import type { JWK } from 'jose'
import type { ProviderConfig } from './config.js'
import type { KeySet } from './keys.js'
import type { AgentKeyLookup, LookupHint, LookupOk } from './chain/index.js'
import { badgeShortAddress } from './chain/token-address.js'
import { mintAgentToken, type ConcordiumClaim } from './token.js'

/** AAuth Protocol §11.3.3.1 — always covered. */
const REQUIRED_COMPONENTS = ['@method', '@authority', '@path', 'signature-key']
/** …plus these when the request carries a body. */
const BODY_COMPONENTS = ['content-type', 'content-digest']
/** AAuth §11.3.4 step 3 default window for `created`, seconds. */
export const SIGNATURE_WINDOW_SECONDS = 60

export interface EnrollOptions {
  lookup?: AgentKeyLookup
  /** Requests per key per window. Default 10. */
  rateLimit?: number
  rateWindowMs?: number
  now?: () => number
  log?: (entry: Record<string, unknown>) => void
  /** When set, every request is logged (method, path, status, user agent — no headers or tokens). */
  accessLog?: (entry: Record<string, unknown>) => void
}

class SlidingWindow {
  private hits = new Map<string, number[]>()
  constructor(
    private limit: number,
    private windowMs: number,
  ) {}
  /** Returns seconds until a slot frees up, or 0 if allowed (and records the hit). */
  take(key: string, now: number): number {
    const arr = (this.hits.get(key) ?? []).filter((t) => now - t < this.windowMs)
    if (arr.length >= this.limit) {
      this.hits.set(key, arr)
      return Math.max(1, Math.ceil((arr[0] + this.windowMs - now) / 1000))
    }
    arr.push(now)
    this.hits.set(key, arr)
    if (this.hits.size > 10_000) for (const [k, v] of this.hits) if (!v.some((t) => now - t < this.windowMs)) this.hits.delete(k)
    return 0
  }
}

class ReplayCache {
  private seen = new Map<string, number>()
  constructor(private ttlMs: number) {}
  /** true if this signature was already used inside the window. */
  seenBefore(sig: string, now: number): boolean {
    for (const [k, t] of this.seen) if (now - t > this.ttlMs) this.seen.delete(k)
    if (this.seen.has(sig)) return true
    this.seen.set(sig, now)
    return false
  }
}

/** Parse the covered component list for `label` from a Signature-Input header. */
export function coveredComponents(signatureInput: string | null, label: string): string[] | null {
  if (!signatureInput) return null
  const m = new RegExp(`(?:^|,)\\s*${label.replace(/[^A-Za-z0-9_-]/g, '')}=\\(([^)]*)\\)`).exec(signatureInput)
  if (!m) return null
  return [...m[1].matchAll(/"([^"]+)"/g)].map((x) => x[1])
}

function sigError(c: Context, status: 401, error: string, detail: string) {
  c.header('Signature-Error', `error=${error}`)
  return c.json({ error, detail }, status)
}

export function enrollHandler(cfg: ProviderConfig, keys: KeySet, opts: EnrollOptions) {
  const now = opts.now ?? Date.now
  const limiter = new SlidingWindow(opts.rateLimit ?? 10, opts.rateWindowMs ?? 60_000)
  const replays = new ReplayCache((SIGNATURE_WINDOW_SECONDS + 5) * 1000)
  const log = opts.log ?? ((e) => console.log(JSON.stringify({ msg: 'enroll', ...e })))

  return async (c: Context) => {
    const url = new URL(c.req.url)
    // The signed @authority must be our public issuer host — never trust an arbitrary Host.
    if (url.host !== cfg.domain) {
      return sigError(c, 401, 'invalid_signature', `request authority ${url.host} is not this provider (${cfg.domain})`)
    }
    const sigKey = c.req.header('signature-key') ?? ''
    if (!c.req.header('signature') || !c.req.header('signature-input') || !sigKey) {
      return sigError(c, 401, 'invalid_signature', 'missing Signature, Signature-Input or Signature-Key')
    }
    const label = /^\s*([A-Za-z0-9_-]+)\s*=/.exec(sigKey)?.[1] ?? 'sig'
    if (!new RegExp(`^\\s*${label}\\s*=\\s*hwk\\b`).test(sigKey)) {
      return sigError(c, 401, 'unsupported_scheme', 'enrolment requires the hwk Signature-Key scheme')
    }
    const raw = new Uint8Array(await c.req.arrayBuffer())
    const covered = coveredComponents(c.req.header('signature-input') ?? null, label) ?? []
    const required = raw.length > 0 ? [...REQUIRED_COMPONENTS, ...BODY_COMPONENTS] : REQUIRED_COMPONENTS
    const missing = required.filter((x) => !covered.includes(x))
    if (missing.length) return sigError(c, 401, 'invalid_signature', `signature must cover: ${missing.join(', ')}`)

    const headers: Record<string, string> = {}
    c.req.raw.headers.forEach((v, k) => (headers[k] = v))
    let result
    try {
      result = await verifyHttpSig(
        { method: c.req.method, authority: url.host, path: url.pathname, query: url.search ? url.search.slice(1) : undefined, headers, body: raw.length ? raw : undefined },
        { maxClockSkew: SIGNATURE_WINDOW_SECONDS, supportedAlgorithms: ['Ed25519'] as any, requireContentDigest: true },
      )
    } catch (e) {
      return sigError(c, 401, 'invalid_signature', e instanceof Error ? e.message : 'signature verification failed')
    }
    if (!result.verified) return sigError(c, 401, 'invalid_signature', result.error ?? 'signature did not verify')
    const nowS = Math.floor(now() / 1000)
    if (typeof result.created !== 'number' || Math.abs(nowS - result.created) > SIGNATURE_WINDOW_SECONDS) {
      return sigError(c, 401, 'invalid_signature', `created outside the ${SIGNATURE_WINDOW_SECONDS}s window`)
    }
    const jwk = result.publicKey as JWK
    if (jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519') {
      return sigError(c, 401, 'invalid_signature', 'agent key must be Ed25519')
    }
    const thumb = result.thumbprint
    if (replays.seenBefore(`${thumb}:${c.req.header('signature')}`, now())) {
      return sigError(c, 401, 'invalid_signature', 'signature already used (replay)')
    }
    const wait = limiter.take(thumb, now())
    if (wait) {
      c.header('Retry-After', String(wait))
      log({ key: thumb, outcome: 'rate_limited' })
      return c.json({ error: 'rate_limited', detail: `max ${opts.rateLimit ?? 10} enrolments per minute per key` }, 429)
    }
    if (!opts.lookup) {
      log({ key: thumb, outcome: 'no_chain_backend' })
      return c.json({ error: 'chain_unavailable', detail: 'chain lookup not configured' }, 503)
    }
    const hint = parseHint(raw)
    if ('error' in hint) return c.json({ error: 'invalid_request', detail: hint.error }, 400)
    const r = await opts.lookup.lookup(jwk, hint)
    if (!r.ok) {
      log({ key: thumb, outcome: 'chain_error', code: r.error.code })
      return c.json({ error: 'chain_unavailable', detail: r.error.code }, r.error.code === 'invalid_key' ? 400 : 503)
    }
    if (!r.allowed) {
      log({ key: thumb, outcome: 'denied', reason: r.reason })
      return c.json({ error: 'not_eligible', reason: r.reason, registered: r.registered, badgeActive: r.badgeActive, ...(r.detail ? { detail: r.detail } : {}) }, 403)
    }
    const token = await mintAgentToken(cfg, keys, {
      local: `badge-${r.badgeTokenId}`,
      agentJwk: jwk,
      concordium: concordiumClaim(cfg, r),
      now: nowS,
    })
    log({ key: thumb, outcome: 'issued', agent: `badge-${r.badgeTokenId}` })
    return c.json({ agent_token: token, token_type: 'aa-agent+jwt', expires_in: cfg.tokenTtlSeconds, agent: `aauth:badge-${r.badgeTokenId}@${cfg.domain}` }, 200, {
      'cache-control': 'no-store',
    })
  }
}

/**
 * Optional hint in the JSON body: {"hint": {"badge": 338, "namespace": "ccd:..."}}. Only says where
 * to look; the lookup verifies every part on chain. Anything malformed is a 400, never a guess.
 */
function parseHint(raw: Uint8Array): LookupHint | { error: string } {
  if (!raw.length) return {}
  let body: any
  try {
    body = JSON.parse(Buffer.from(raw).toString('utf8'))
  } catch {
    return {} // a non-JSON body is allowed (it is still signed); it just carries no hint
  }
  const h = body && typeof body === 'object' ? body.hint : undefined
  if (h === undefined) return {}
  if (!h || typeof h !== 'object' || Array.isArray(h)) return { error: 'hint must be an object' }
  const out: LookupHint = {}
  if (h.badge !== undefined) {
    const b = typeof h.badge === 'number' || typeof h.badge === 'string' ? String(h.badge) : ''
    if (!/^\d{1,20}$/.test(b) || BigInt(b) > 18446744073709551615n) return { error: 'hint.badge must be a badge token id (unsigned 64-bit integer)' }
    out.badge = BigInt(b)
  }
  if (h.namespace !== undefined) {
    if (typeof h.namespace !== 'string' || !h.namespace || h.namespace.length > 128) return { error: 'hint.namespace must be a non-empty string (max 128)' }
    out.namespace = h.namespace
  }
  return out
}

function concordiumClaim(cfg: ProviderConfig, r: LookupOk): ConcordiumClaim {
  const claim: ConcordiumClaim = { network: cfg.concordium.network, owner: r.ownerAccount ?? '', badge: r.badgeTokenAddress ?? '' }
  if (r.cis8Namespace && r.cis8KeyType) claim.cis8 = { namespace: r.cis8Namespace, key_type: r.cis8KeyType }
  const c8004 = cfg.concordium.cis8004Contract
  if (cfg.concordium.verifyUrlBase && c8004 && r.badgeTokenId) {
    claim.verify = `${cfg.concordium.verifyUrlBase}${badgeShortAddress(c8004.index, c8004.subindex, BigInt(r.badgeTokenId))}`
  }
  return claim
}
