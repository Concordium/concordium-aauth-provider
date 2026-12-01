import { describe, it, expect, beforeAll } from 'vitest'
import { readFileSync } from 'node:fs'
import { generateKeyPair, exportJWK, calculateJwkThumbprint, createLocalJWKSet, jwtVerify, decodeJwt, type JWK } from 'jose'
import { fetch as sigFetch } from '@hellocoop/httpsig'
import { verifyToken } from '@aauth/resource'
import { loadConfig, type ProviderConfig } from '../src/config.js'
import { loadKeySet, type KeySet } from '../src/keys.js'
import { createApp } from '../src/app.js'
import { AgentKeyLookup, FixtureRegistryBackend } from '../src/chain/index.js'
import type { FixtureFile } from '../src/chain/fixture-backend.js'

const TESTNET = 'ccd:4221332d34e1694168c2a0c0b3fd0f27'
const ISSUER = 'https://provider-a.example'
const ENROLL = `${ISSUER}/.well-known/aauth/enroll`
const recorded = JSON.parse(readFileSync(new URL('./fixtures/testnet-recorded.json', import.meta.url), 'utf8'))
const liveEntry = Object.values<any>(recorded.keys).find((v) => v.label === 'live')
const clone = <T>(x: T): T => JSON.parse(JSON.stringify(x))

interface Agent {
  priv: JWK
  pub: JWK
  hex: string
  thumb: string
}
async function newAgent(): Promise<Agent> {
  const { privateKey, publicKey } = await generateKeyPair('Ed25519', { extractable: true })
  const priv = { ...(await exportJWK(privateKey)), alg: 'Ed25519' }
  const pub = await exportJWK(publicKey)
  return { priv, pub, hex: Buffer.from(pub.x!, 'base64url').toString('hex'), thumb: await calculateJwkThumbprint({ kty: 'OKP', crv: 'Ed25519', x: pub.x! }) }
}

/** Fixture entry for `agent`, shaped like the real recorded testnet response, with its own token id. */
function entryFor(agent: Agent, tokenId: number, opts: { badge?: 'live' | 'none' | 'revoked'; binding?: 'Active' | 'Revoked' } = {}) {
  const owner = clone(liveEntry.ownerOfKey)
  owner.Some[0].external_key.public_key = [...Buffer.from(agent.hex, 'hex')].map(String)
  owner.Some[0].external_key.namespace = 'aauth:agent'
  owner.Some[0].status = { [opts.binding ?? 'Active']: [] }
  let agentView: any = clone(liveEntry.agentByExternalReference)
  agentView.Some[0].token_id = Buffer.from(new BigUint64Array([BigInt(tokenId)]).buffer).toString('hex')
  if (opts.badge === 'none') agentView = { None: [] }
  if (opts.badge === 'revoked') agentView.Some[0].status = { Revoked: [] }
  return { ownerOfKey: owner, agentByExternalReference: agentView }
}

/** Produce the signed headers an AAuth agent would send (hwk, created=now). */
let seq = 0
async function signedHeaders(agent: Agent, url = ENROLL, body = `{"n":${++seq}}`): Promise<Headers> {
  const { headers } = (await sigFetch(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body,
    signingKey: agent.priv as JsonWebKey,
    signatureKey: { type: 'hwk' },
    dryRun: true,
  } as any)) as unknown as { headers: Headers }
  return headers
}

let cfg: ProviderConfig
let keys: KeySet
let A1: Agent, A2: Agent, A3: Agent, Stranger: Agent
let file: FixtureFile

function build(extra: { unreachable?: boolean; now?: () => number } = {}) {
  const backend = new FixtureRegistryBackend(file)
  backend.unreachable = !!extra.unreachable
  const lookup = new AgentKeyLookup({ backend, network: TESTNET, cis8004: { index: 12802n, subindex: 0n }, namespace: 'aauth:agent', keyType: 'ed25519' })
  const logs: any[] = []
  const app = createApp(cfg, keys, { lookup, now: extra.now, log: (e) => logs.push(e) })
  return { app, logs, backend }
}

async function enroll(app: ReturnType<typeof createApp>, headers: Headers, body?: string, url = ENROLL) {
  body ??= `{"n":${seq}}`
  const res = await app.request(url, { method: 'POST', headers, body })
  return { res, json: (await res.json()) as any }
}

beforeAll(async () => {
  const { privateKey } = await generateKeyPair('Ed25519', { extractable: true })
  cfg = loadConfig({
    AAUTH_ISSUER: ISSUER,
    AAUTH_SIGNING_KEY: JSON.stringify(await exportJWK(privateKey)),
    CCD_NETWORK: TESTNET,
    CCD_CIS8004_CONTRACT: '12802,0',
    CCD_CIS8_CONTRACT: '12801,0',
    CCD_VERIFY_URL_BASE: 'https://agent-registry-mcp.concordium.com/v1/check-badge/',
  })
  keys = await loadKeySet(cfg.signingKeys)
  ;[A1, A2, A3, Stranger] = await Promise.all([newAgent(), newAgent(), newAgent(), newAgent()])
  file = {
    namespace: 'aauth:agent',
    key_type: 'ed25519',
    keys: {
      [A1.hex]: entryFor(A1, 7001),
      [A2.hex]: entryFor(A2, 7002, { badge: 'none' }), // revoked badge: the contract's view returns None
      [A3.hex]: entryFor(A3, 7003, { binding: 'Revoked' }), // CIS-8 binding revoked, badge live
    },
  }
})

describe('Phase 3 — enrolment (fixture chain)', () => {
  it('1. signed request from a registered key → token; verifies with jose and the reference SDK', async () => {
    const { app, logs } = build()
    const { res, json } = await enroll(app, await signedHeaders(A1))
    expect(res.status).toBe(200)
    expect(res.headers.get('cache-control')).toBe('no-store')
    expect(json).toMatchObject({ token_type: 'aa-agent+jwt', expires_in: 3600, agent: 'aauth:badge-7001@provider-a.example' })

    const jwks = createLocalJWKSet((await (await app.request('/.well-known/aauth/jwks.json')).json()) as any)
    const { payload, protectedHeader } = await jwtVerify(json.agent_token, jwks, { issuer: ISSUER, typ: 'aa-agent+jwt', algorithms: ['Ed25519'] })
    expect(protectedHeader.alg).toBe('Ed25519')
    expect(payload.sub).toBe('aauth:badge-7001@provider-a.example')
    expect(payload.exp! - payload.iat!).toBe(3600)
    expect(payload.cnf).toEqual({ jwk: { kty: 'OKP', crv: 'Ed25519', x: A1.pub.x, alg: 'Ed25519' } })
    expect(payload.concordium).toMatchObject({ network: TESTNET, owner: liveEntry.ownerOfKey.Some[0].owner })
    expect((payload.concordium as any).badge).toMatch(/^ccd:4221332d34e1694168c2a0c0b3fd0f27\/cis-2:/)
    expect((payload.concordium as any).verify).toMatch(/^https:\/\/agent-registry-mcp\.concordium\.com\/v1\/check-badge\//)

    const sdk: any = await verifyToken({
      jwt: json.agent_token,
      httpSignatureThumbprint: A1.thumb,
      resource: 'https://resource.example',
      accept: ['agent'],
      fetch: async (u: any) => app.request(new URL(String(u)).pathname),
    })
    expect(sdk.sub).toBe('aauth:badge-7001@provider-a.example')
    // Logs carry the key thumbprint and outcome — never the token or key.
    expect(JSON.stringify(logs)).not.toContain(json.agent_token)
    expect(JSON.stringify(logs)).not.toContain(A1.pub.x!)
  })

  it('2. unsigned request → 401 with Signature-Error', async () => {
    const { app } = build()
    const res = await app.request(ENROLL, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' })
    expect(res.status).toBe(401)
    expect(res.headers.get('signature-error')).toBe('error=invalid_signature')
  })

  it('3. signed by a different key than the one in Signature-Key → 401', async () => {
    const { app } = build()
    const real = await signedHeaders(Stranger)
    const claimed = await signedHeaders(A1)
    real.set('signature-key', claimed.get('signature-key')!) // claim A1's key, signature is Stranger's
    const { res } = await enroll(app, real)
    expect(res.status).toBe(401)
  })

  it('4. signed request from an unregistered key → 403 naming the reason', async () => {
    const { app } = build()
    const { res, json } = await enroll(app, await signedHeaders(Stranger))
    expect(res.status).toBe(403)
    expect(json).toMatchObject({ error: 'not_eligible', reason: 'not_bound', registered: false, badgeActive: false })
    expect(json.detail).toMatch(/no CIS-8 binding for this key under aauth:agent, ccd:4221332d34e1694168c2a0c0b3fd0f27/)
  })

  it('5a. revoked badge → 403 no_badge (fixture)', async () => {
    const { app } = build()
    const { res, json } = await enroll(app, await signedHeaders(A2))
    expect(res.status).toBe(403)
    expect(json.reason).toBe('no_badge')
  })

  it('5b. CIS-8 binding revoked, badge live → 403 cis8_revoked (fixture)', async () => {
    const { app } = build()
    const { res, json } = await enroll(app, await signedHeaders(A3))
    expect(res.status).toBe(403)
    expect(json).toMatchObject({ reason: 'cis8_revoked', registered: false, badgeActive: true })
  })

  it('6. chain backend unreachable → 503 refusal, never a token', async () => {
    const { app } = build({ unreachable: true })
    const { res, json } = await enroll(app, await signedHeaders(A1))
    expect(res.status).toBe(503)
    expect(json).toEqual({ error: 'chain_unavailable', detail: 'chain_unavailable' })
    expect(json.agent_token).toBeUndefined()
  })

  it('6b. no chain backend configured → 503', async () => {
    const app = createApp(cfg, keys, { log: () => {} })
    const { res } = await enroll(app, await signedHeaders(A1))
    expect(res.status).toBe(503)
  })

  it('7. the 11th request inside a minute from one key → 429 with Retry-After', async () => {
    const { app } = build()
    const statuses: number[] = []
    for (let i = 0; i < 11; i++) statuses.push((await enroll(app, await signedHeaders(A1))).res.status)
    expect(statuses.slice(0, 10).every((s) => s === 200)).toBe(true)
    const { res } = await enroll(app, await signedHeaders(A1))
    expect(statuses[10]).toBe(429)
    expect(res.status).toBe(429)
    expect(Number(res.headers.get('retry-after'))).toBeGreaterThan(0)
    // Another key is unaffected.
    expect((await enroll(app, await signedHeaders(Stranger))).res.status).toBe(403)
  })

  it('8. re-enrolling gives the same agent name and a new jti', async () => {
    const { app } = build()
    const t1 = decodeJwt((await enroll(app, await signedHeaders(A1))).json.agent_token)
    const t2 = decodeJwt((await enroll(app, await signedHeaders(A1))).json.agent_token)
    expect(t2.sub).toBe(t1.sub)
    expect(t2.jti).not.toBe(t1.jti)
  })

  it('9a. replayed signed request (identical headers) → 401', async () => {
    const { app } = build()
    const h = await signedHeaders(A1)
    expect((await enroll(app, new Headers(h))).res.status).toBe(200)
    const replay = await enroll(app, new Headers(h))
    expect(replay.res.status).toBe(401)
    expect(replay.json.detail).toMatch(/replay/)
  })

  it('9b. stale signature (created > 60 s ago, from the provider clock) → 401', async () => {
    const { app } = build({ now: () => Date.now() + 70_000 })
    const { res, json } = await enroll(app, await signedHeaders(A1))
    expect(res.status).toBe(401)
    expect(json.detail).toMatch(/60s window/)
  })

  it('9c. created in the future (> 60 s) → 401', async () => {
    const { app } = build({ now: () => Date.now() - 70_000 })
    expect((await enroll(app, await signedHeaders(A1))).res.status).toBe(401)
  })

  it('wrong @authority (request not addressed to this issuer) → 401', async () => {
    const { app } = build()
    const url = 'https://evil.example/.well-known/aauth/enroll'
    const { res, json } = await enroll(app, await signedHeaders(A1, url, '{}'), '{}', url)
    expect(json.detail).toMatch(/is not this provider/)
    expect(res.status).toBe(401)
  })

  it('body tampered after signing (content-digest mismatch) → 401', async () => {
    const { app } = build()
    const { res } = await enroll(app, await signedHeaders(A1, ENROLL, '{}'), '{"x":1}')
    expect(res.status).toBe(401)
  })

  it('non-hwk Signature-Key scheme → 401 unsupported_scheme', async () => {
    const { app } = build()
    const h = await signedHeaders(A1)
    h.set('signature-key', 'sig=jwt;jwt="eyJ.e30.x"')
    const { res } = await enroll(app, h)
    expect(res.status).toBe(401)
    expect(res.headers.get('signature-error')).toBe('error=unsupported_scheme')
  })

  it('a fresh chain read happens on re-enrolment after the 60 s cache expires (revocation stops issuance)', async () => {
    let t = Date.now()
    const backend = new FixtureRegistryBackend(file)
    const lookup = new AgentKeyLookup({ backend, network: TESTNET, cis8004: { index: 12802n, subindex: 0n }, namespace: 'aauth:agent', keyType: 'ed25519', now: () => t })
    const app = createApp(cfg, keys, { lookup, log: () => {} })
    expect((await enroll(app, await signedHeaders(A1))).res.status).toBe(200)
    const saved = file.keys[A1.hex]
    file.keys[A1.hex] = { ...saved, agentByExternalReference: { None: [] } }
    expect((await enroll(app, await signedHeaders(A1))).res.status).toBe(200) // cached
    t += 60_001
    expect((await enroll(app, await signedHeaders(A1))).res.status).toBe(403)
    file.keys[A1.hex] = saved
  })
})
