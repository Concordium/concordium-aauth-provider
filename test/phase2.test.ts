import { describe, it, expect } from 'vitest'
import { readFileSync } from 'node:fs'
import { randomBytes } from 'node:crypto'
import { AgentKeyLookup, FixtureRegistryBackend, GrpcRegistryBackend, badgeShortAddress, type LookupOk } from '../src/chain/index.js'
import type { FixtureFile } from '../src/chain/fixture-backend.js'
import { loadConfig, ConfigError } from '../src/config.js'

const TESTNET = 'ccd:4221332d34e1694168c2a0c0b3fd0f27'
const CIS8004 = { index: 12802n, subindex: 0n }
const recorded = JSON.parse(readFileSync(new URL('./fixtures/testnet-recorded.json', import.meta.url), 'utf8'))
const liveHex = Object.keys(recorded.keys).find((k) => recorded.keys[k].label === 'live')!
const randomHex = Object.keys(recorded.keys).find((k) => recorded.keys[k].label === 'random')!
const revokedBadgeHex = Object.keys(recorded.keys).find((k) => recorded.keys[k].label === 'revoked-badge')!
const revokedBindingHex = Object.keys(recorded.keys).find((k) => recorded.keys[k].label === 'revoked-binding')!
const live = recorded.keys[liveHex]
const liveAgent = live.agentByExternalReference.Some[0]
const liveOwner: string = live.ownerOfKey.Some[0].owner
const liveTokenId = Buffer.from(liveAgent.token_id, 'hex').readBigUInt64LE(0)

const clone = <T>(x: T): T => JSON.parse(JSON.stringify(x))
const hexBytes = (h: string) => new Uint8Array(Buffer.from(h, 'hex'))

// Synthetic variants derived from the real recording (marked synthetic in each test name).
function fixtureFile(): FixtureFile {
  const keys: FixtureFile['keys'] = {}
  for (const [k, v] of Object.entries<any>(recorded.keys)) keys[k] = { ownerOfKey: v.ownerOfKey, agentByExternalReference: v.agentByExternalReference }

  // Badge revoked: the deployed CIS-8004 releases the key index on revoke and
  // agentByExternalReference returns None for non-Active agents.
  keys['aa'.repeat(32)] = { ownerOfKey: live.ownerOfKey, agentByExternalReference: { None: [] } }
  // Defensive: an Active binding + a view that still returns a Revoked agent.
  const revokedAgent = clone(live.agentByExternalReference)
  revokedAgent.Some[0].status = { Revoked: [] }
  keys['bb'.repeat(32)] = { ownerOfKey: live.ownerOfKey, agentByExternalReference: revokedAgent }
  // Split case: CIS-8 binding revoked while the badge is still live.
  const revokedBinding = clone(live.ownerOfKey)
  revokedBinding.Some[0].status = { Revoked: [] }
  keys['cc'.repeat(32)] = { ownerOfKey: revokedBinding, agentByExternalReference: live.agentByExternalReference }
  // Owner mismatch (e.g. badge moved to another account).
  const otherOwner = clone(live.agentByExternalReference)
  otherOwner.Some[0].owner_account = '3whdieGHx43KKRwQYbC5pAUdmWZ61B7yreNRU9i36MtdCvajR8'
  keys['dd'.repeat(32)] = { ownerOfKey: live.ownerOfKey, agentByExternalReference: otherOwner }
  return { namespace: recorded.namespace, key_type: 'ed25519', keys }
}

function setup(nowRef = { t: 1_000_000 }) {
  const backend = new FixtureRegistryBackend(fixtureFile())
  const lookup = new AgentKeyLookup({ backend, network: TESTNET, cis8004: CIS8004, namespace: recorded.namespace, keyType: 'ed25519', now: () => nowRef.t })
  return { backend, lookup, nowRef }
}

describe('chain lookup (recorded testnet fixtures)', () => {
  it('1. registered key with a live badge → registered, badgeActive, right owner + badge address', async () => {
    const { lookup } = setup()
    const r = (await lookup.lookup(hexBytes(liveHex))) as LookupOk
    expect(r).toMatchObject({ ok: true, registered: true, badgeActive: true, allowed: true, reason: 'ok', ownerAccount: liveOwner })
    const short = badgeShortAddress(CIS8004.index, CIS8004.subindex, liveTokenId)
    expect(r.badgeTokenId).toBe(liveTokenId.toString())
    expect(r.badgeTokenAddress).toBe(`${TESTNET}/cis-2:${short}`)
    expect(r.agentUri).toBe(liveAgent.agent_uri.None ? null : liveAgent.agent_uri.Some[0])
    expect(r.metadataHash === null || /^[0-9a-f]{64}$/.test(r.metadataHash)).toBe(true)
  })

  it('accepts the key as a JWK too', async () => {
    const { lookup } = setup()
    const x = Buffer.from(liveHex, 'hex').toString('base64url')
    expect((await lookup.lookup({ kty: 'OKP', crv: 'Ed25519', x })).allowed).toBe(true)
  })

  it('2. random key → registered false', async () => {
    const { lookup } = setup()
    for (const k of [hexBytes(randomHex), new Uint8Array(randomBytes(32))]) {
      expect(await lookup.lookup(k)).toMatchObject({ ok: true, registered: false, badgeActive: false, allowed: false, reason: 'not_bound' })
    }
  })

  it('3. revoked badge → badgeActive false, denied (recorded live from our agent-2: view returns None)', async () => {
    const { lookup } = setup()
    expect(await lookup.lookup(hexBytes(revokedBadgeHex))).toMatchObject({ ok: true, badgeActive: false, allowed: false, reason: 'no_badge' })
  })

  it('3b. revoked badge still returned by the view → badge_revoked, denied (synthetic, defensive)', async () => {
    const { lookup } = setup()
    expect(await lookup.lookup(hexBytes('bb'.repeat(32)))).toMatchObject({ ok: true, registered: true, badgeActive: false, allowed: false, reason: 'badge_revoked' })
  })

  it('4. CIS-8 binding revoked while the badge is live → denied (recorded live from our agent-3)', async () => {
    const { lookup } = setup()
    const r = await lookup.lookup(hexBytes(revokedBindingHex))
    expect(r).toMatchObject({ ok: true, registered: false, badgeActive: true, allowed: false, reason: 'cis8_revoked' })
  })

  it('binding owner ≠ agent owner → denied (synthetic)', async () => {
    const { lookup } = setup()
    expect(await lookup.lookup(hexBytes('dd'.repeat(32)))).toMatchObject({ allowed: false, reason: 'owner_mismatch' })
  })

  it('5. backend unreachable → deny with a typed error, not cached', async () => {
    const { backend, lookup } = setup()
    backend.unreachable = true
    const r = await lookup.lookup(hexBytes(liveHex))
    expect(r).toEqual({ ok: false, allowed: false, error: { code: 'chain_unavailable', message: expect.any(String) } })
    backend.unreachable = false
    expect((await lookup.lookup(hexBytes(liveHex))).allowed).toBe(true)
  })

  it('invalid key input → deny invalid_key', async () => {
    const { lookup } = setup()
    expect(await lookup.lookup(new Uint8Array(31))).toMatchObject({ ok: false, error: { code: 'invalid_key' } })
    expect(await lookup.lookup({ kty: 'EC', crv: 'P-256', x: 'a', y: 'b' })).toMatchObject({ ok: false, error: { code: 'invalid_key' } })
    expect(await lookup.lookup({ kty: 'OKP', crv: 'Ed25519', x: Buffer.from(liveHex, 'hex').toString('base64url'), d: 'secret' } as any)).toMatchObject({ ok: false, error: { code: 'invalid_key' } })
  })

  it('6. second lookup inside 60 s is served from cache; after 60 s the chain is read again', async () => {
    const { backend, lookup, nowRef } = setup()
    const k = hexBytes(liveHex)
    expect((await lookup.lookup(k)).ok && (await lookup.lookup(k))).toMatchObject({ source: 'cache' })
    const callsAfterFirst = backend.calls
    nowRef.t += 59_999
    expect(await lookup.lookup(k)).toMatchObject({ source: 'cache' })
    expect(backend.calls).toBe(callsAfterFirst)
    nowRef.t += 2
    expect(await lookup.lookup(k)).toMatchObject({ source: 'chain' })
    // ownerOfKey + agentByExternalReference, for each no-hint namespace (aauth:agent, then the network's own id)
    expect(backend.calls).toBe(callsAfterFirst + 4)
  })

  it('a revocation is picked up once the cache entry expires', async () => {
    const nowRef = { t: 0 }
    const file = fixtureFile()
    const backend = new FixtureRegistryBackend(file)
    const lookup = new AgentKeyLookup({ backend, network: TESTNET, cis8004: CIS8004, namespace: recorded.namespace, keyType: 'ed25519', now: () => nowRef.t })
    expect((await lookup.lookup(hexBytes(liveHex))).allowed).toBe(true)
    file.keys[liveHex] = { ...file.keys[liveHex], agentByExternalReference: { None: [] } }
    expect((await lookup.lookup(hexBytes(liveHex))).allowed).toBe(true) // still cached
    nowRef.t += 60_000
    expect((await lookup.lookup(hexBytes(liveHex))).allowed).toBe(false)
  })

  it('uses the configured namespace: same key under another namespace is not bound', async () => {
    const backend = new FixtureRegistryBackend(fixtureFile())
    const lookup = new AgentKeyLookup({ backend, network: TESTNET, cis8004: CIS8004, namespace: 'other:namespace', keyType: 'ed25519' })
    expect(await lookup.lookup(hexBytes(liveHex))).toMatchObject({ reason: 'not_bound', allowed: false })
  })
})

describe('badge address encoding', () => {
  it('matches a known testnet badge (12802,0 / 1060 → JyP9UZpX6xg9W7Gmpi1ie)', () => {
    expect(badgeShortAddress(12802n, 0n, 1060n)).toBe('JyP9UZpX6xg9W7Gmpi1ie')
  })
})

describe('chain config', () => {
  const base = { AAUTH_ISSUER: 'https://provider-a.example', AAUTH_SIGNING_KEY: '{}' }
  it('parses contracts and defaults', () => {
    const c = loadConfig({ ...base, CCD_NETWORK: TESTNET, CCD_CIS8_CONTRACT: '12801,0', CCD_CIS8004_CONTRACT: '<12802,0>', CCD_GRPC_ENDPOINT: 'grpc.testnet.concordium.com:20000' }).concordium
    expect(c).toMatchObject({ network: TESTNET, cis8Contract: { index: 12801n, subindex: 0n }, cis8004Contract: { index: 12802n, subindex: 0n }, cis8Namespace: 'aauth:agent', cis8KeyType: 'ed25519', grpcTls: true, cacheTtlSeconds: 60 })
  })
  it('refuses mainnet unless explicitly allowed', () => {
    expect(() => loadConfig({ ...base, CCD_NETWORK: 'ccd:9dd9ca4d19e9393877d2c44b70f89acb' })).toThrow(ConfigError)
  })
  it('refuses a malformed network id or contract', () => {
    expect(() => loadConfig({ ...base, CCD_NETWORK: 'testnet' })).toThrow(ConfigError)
    expect(() => loadConfig({ ...base, CCD_CIS8_CONTRACT: '12801' })).toThrow(ConfigError)
  })
})

// ---- live testnet integration (opt-in): LIVE_TESTNET=1 npm test ----
const liveIt = process.env.LIVE_TESTNET === '1' ? it : it.skip
describe('LIVE testnet integration (read-only)', () => {
  const mk = (endpoint = 'grpc.testnet.concordium.com:20000', namespace = recorded.namespace) =>
    new AgentKeyLookup({
      backend: new GrpcRegistryBackend({ endpoint, tls: true, cis8: { index: 12801n, subindex: 0n }, cis8004: CIS8004, timeoutMs: 8000 }),
      network: TESTNET,
      cis8004: CIS8004,
      namespace,
      keyType: 'ed25519',
    })

  liveIt('live key → allowed; random key → not bound; second call cached', async () => {
    const lookup = mk()
    const r = (await lookup.lookup(hexBytes(liveHex))) as LookupOk
    console.log('LIVE live-key:', JSON.stringify(r))
    expect(r).toMatchObject({ ok: true, registered: true, badgeActive: true, allowed: true, ownerAccount: liveOwner, source: 'chain' })
    expect((await lookup.lookup(hexBytes(liveHex))).ok && (await lookup.lookup(hexBytes(liveHex)))).toMatchObject({ source: 'cache' })
    const rnd = await lookup.lookup(new Uint8Array(randomBytes(32)))
    console.log('LIVE random-key:', JSON.stringify(rnd))
    expect(rnd).toMatchObject({ ok: true, registered: false, allowed: false, reason: 'not_bound' })
    const aauth = await mk(undefined, 'other:namespace').lookup(hexBytes(liveHex))
    console.log('LIVE same key under other:namespace:', JSON.stringify(aauth))
    expect(aauth).toMatchObject({ allowed: false, reason: 'not_bound' })
  }, 60_000)

  liveIt('unreachable node → deny chain_unavailable', async () => {
    const r = await mk('127.0.0.1:1').lookup(hexBytes(liveHex))
    console.log('LIVE unreachable:', JSON.stringify(r))
    expect(r).toMatchObject({ ok: false, allowed: false, error: { code: 'chain_unavailable' } })
  }, 60_000)
})
