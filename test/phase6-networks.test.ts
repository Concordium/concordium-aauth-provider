// Two networks, one codebase: the network guard, and that agents from one network
// can never get a token from a provider configured for the other.
import { describe, it, expect, beforeAll } from 'vitest'
import { readFileSync } from 'node:fs'
import { generateKeyPair, exportJWK, decodeJwt, type JWK } from 'jose'
import { fetch as sigFetch } from '@hellocoop/httpsig'
import { loadConfig, CCD_MAINNET_CAIP2 } from '../src/config.js'
import { loadKeySet } from '../src/keys.js'
import { createApp } from '../src/app.js'
import { AgentKeyLookup, FixtureRegistryBackend } from '../src/chain/index.js'
import type { FixtureFile } from '../src/chain/fixture-backend.js'
import { verifyConcordium } from '../packages/verify-concordium/src/index.js'
import { badgeShortAddress } from '../packages/chain-read/src/index.js'

const TESTNET = 'ccd:4221332d34e1694168c2a0c0b3fd0f27'
const MAINNET = CCD_MAINNET_CAIP2 // ccd:9dd9ca4d19e9393877d2c44b70f89acb
const NET = {
  testnet: { caip2: TESTNET, cis8: { index: 12801n, subindex: 0n }, cis8004: { index: 12802n, subindex: 0n }, issuer: 'https://aauth-testnet.provider.example' },
  mainnet: { caip2: MAINNET, cis8: { index: 10081n, subindex: 0n }, cis8004: { index: 10082n, subindex: 0n }, issuer: 'https://aauth.provider.example' },
}
const recorded = JSON.parse(readFileSync(new URL('./fixtures/testnet-recorded.json', import.meta.url), 'utf8'))
const liveEntry = Object.values<any>(recorded.keys).find((v) => v.label === 'live')
const clone = <T>(x: T): T => JSON.parse(JSON.stringify(x))

interface Agent {
  priv: JWK
  hex: string
}
async function newAgent(): Promise<Agent> {
  const { privateKey, publicKey } = await generateKeyPair('Ed25519', { extractable: true })
  const pub = await exportJWK(publicKey)
  return { priv: { ...(await exportJWK(privateKey)), alg: 'Ed25519' }, hex: Buffer.from(pub.x!, 'base64url').toString('hex') }
}
function entryFor(agent: Agent, tokenId: number) {
  const owner = clone(liveEntry.ownerOfKey)
  owner.Some[0].external_key.public_key = [...Buffer.from(agent.hex, 'hex')].map(String)
  const view: any = clone(liveEntry.agentByExternalReference)
  view.Some[0].token_id = Buffer.from(new BigUint64Array([BigInt(tokenId)]).buffer).toString('hex')
  return { ownerOfKey: owner, agentByExternalReference: view }
}
let seq = 0
async function enrol(app: ReturnType<typeof createApp>, issuer: string, agent: Agent) {
  const url = `${issuer}/.well-known/aauth/enroll`
  const body = `{"n":${++seq}}`
  const { headers } = (await sigFetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body, signingKey: agent.priv as JsonWebKey, signatureKey: { type: 'hwk' }, dryRun: true } as any)) as any
  const res = await app.request(url, { method: 'POST', headers, body })
  return { status: res.status, json: (await res.json()) as any }
}

let TestnetAgent: Agent, MainnetAgent: Agent
const fixture = (net: 'testnet' | 'mainnet', keys: Record<string, unknown>, network?: string): FixtureFile => ({ namespace: 'aauth:agent', key_type: 'ed25519', keys: keys as any, network: network ?? NET[net].caip2 })

async function provider(net: 'testnet' | 'mainnet', backend: FixtureRegistryBackend) {
  const n = NET[net]
  const { privateKey } = await generateKeyPair('Ed25519', { extractable: true })
  const cfg = loadConfig({
    AAUTH_ISSUER: n.issuer,
    AAUTH_SIGNING_KEY: JSON.stringify(await exportJWK(privateKey)),
    CCD_NETWORK: n.caip2,
    CCD_CIS8_CONTRACT: `${n.cis8.index},0`,
    CCD_CIS8004_CONTRACT: `${n.cis8004.index},0`,
    ...(net === 'mainnet' ? { CCD_ALLOW_MAINNET: 'yes' } : {}),
  })
  const keys = await loadKeySet(cfg.signingKeys)
  const lookup = new AgentKeyLookup({ backend, network: n.caip2, cis8004: n.cis8004, namespace: 'aauth:agent', keyType: 'ed25519' })
  return { app: createApp(cfg, keys, { lookup, log: () => {} }), lookup, issuer: n.issuer }
}

beforeAll(async () => {
  ;[TestnetAgent, MainnetAgent] = await Promise.all([newAgent(), newAgent()])
})

describe('network guard', () => {
  it('a lookup configured for mainnet but connected to a testnet chain refuses every key (network_mismatch), and never reads the registries', async () => {
    const be = new FixtureRegistryBackend(fixture('testnet', { [TestnetAgent.hex]: entryFor(TestnetAgent, 1533) }, TESTNET))
    const { lookup } = await provider('mainnet', be)
    expect(await lookup.checkNetwork()).toEqual({ status: 'mismatch', configured: MAINNET, found: TESTNET })
    const r = await lookup.lookup(Buffer.from(TestnetAgent.hex, 'hex'))
    expect(r).toMatchObject({ ok: false, allowed: false, error: { code: 'network_mismatch' } })
    expect(be.calls).toBe(0) // no ownerOfKey / agentByExternalReference read on the wrong chain
  })

  it('…and the reverse: testnet-configured, connected to mainnet', async () => {
    const be = new FixtureRegistryBackend(fixture('mainnet', {}, MAINNET))
    const { lookup } = await provider('testnet', be)
    expect(await lookup.checkNetwork()).toEqual({ status: 'mismatch', configured: TESTNET, found: MAINNET })
  })

  it('enrolment through a mismatched backend answers 503 and never a token', async () => {
    const be = new FixtureRegistryBackend(fixture('testnet', { [TestnetAgent.hex]: entryFor(TestnetAgent, 1533) }, TESTNET))
    const { app, issuer } = await provider('mainnet', be)
    const r = await enrol(app, issuer, TestnetAgent)
    expect(r.status).toBe(503)
    expect(r.json).toEqual({ error: 'chain_unavailable', detail: 'network_mismatch' })
    expect(r.json.agent_token).toBeUndefined()
  })

  it('matching network: checked once, then lookups proceed', async () => {
    const be = new FixtureRegistryBackend(fixture('mainnet', { [MainnetAgent.hex]: entryFor(MainnetAgent, 42) }))
    const { lookup } = await provider('mainnet', be)
    expect(await lookup.checkNetwork()).toEqual({ status: 'ok', network: MAINNET })
    expect((await lookup.lookup(Buffer.from(MainnetAgent.hex, 'hex'))) as any).toMatchObject({ allowed: true, reason: 'ok' })
  })

  it('chain unreachable during the check → refuse (chain_unavailable), not remembered; works once reachable', async () => {
    const be = new FixtureRegistryBackend(fixture('mainnet', { [MainnetAgent.hex]: entryFor(MainnetAgent, 42) }))
    const { lookup } = await provider('mainnet', be)
    be.unreachable = true
    expect((await lookup.checkNetwork()).status).toBe('unavailable')
    expect(await lookup.lookup(Buffer.from(MainnetAgent.hex, 'hex'))).toMatchObject({ ok: false, error: { code: 'chain_unavailable' } })
    be.unreachable = false
    expect((await lookup.lookup(Buffer.from(MainnetAgent.hex, 'hex'))) as any).toMatchObject({ allowed: true })
  })

  it('a backend that cannot report its network skips the guard (backwards compatible)', async () => {
    const f = fixture('testnet', { [TestnetAgent.hex]: entryFor(TestnetAgent, 1533) })
    delete f.network
    const { lookup } = await provider('testnet', new FixtureRegistryBackend(f))
    expect(await lookup.checkNetwork()).toEqual({ status: 'unsupported' })
    expect((await lookup.lookup(Buffer.from(TestnetAgent.hex, 'hex'))) as any).toMatchObject({ allowed: true })
  })
})

describe('cross-network enrolment (A3)', () => {
  // Each network's registry knows only its own agent.
  const testnetChain = () => new FixtureRegistryBackend(fixture('testnet', { [TestnetAgent.hex]: entryFor(TestnetAgent, 1533) }))
  const mainnetChain = () => new FixtureRegistryBackend(fixture('mainnet', { [MainnetAgent.hex]: entryFor(MainnetAgent, 42) }))

  it('a testnet agent cannot get a token from the mainnet-configured provider', async () => {
    const { app, issuer } = await provider('mainnet', mainnetChain())
    const r = await enrol(app, issuer, TestnetAgent)
    expect(r.status).toBe(403)
    expect(r.json).toMatchObject({ error: 'not_eligible', reason: 'not_bound' })
  })

  it('a mainnet agent cannot get a token from the testnet-configured provider', async () => {
    const { app, issuer } = await provider('testnet', testnetChain())
    const r = await enrol(app, issuer, MainnetAgent)
    expect(r.status).toBe(403)
    expect(r.json).toMatchObject({ error: 'not_eligible', reason: 'not_bound' })
  })

  it('each agent does get a token from its own network, named under that provider and carrying that network', async () => {
    for (const [net, chain, agent, id] of [
      ['mainnet', mainnetChain(), MainnetAgent, 42],
      ['testnet', testnetChain(), TestnetAgent, 1533],
    ] as const) {
      const { app, issuer } = await provider(net, chain)
      const r = await enrol(app, issuer, agent)
      expect(r.status).toBe(200)
      const claims: any = decodeJwt(r.json.agent_token)
      expect(claims.iss).toBe(issuer)
      expect(claims.sub).toBe(`aauth:badge-${id}@${new URL(issuer).host}`)
      expect(claims.concordium.network).toBe(NET[net].caip2)
      const c = NET[net].cis8004
      expect(claims.concordium.badge).toBe(`${NET[net].caip2}/cis-2:${badgeShortAddress(c.index, c.subindex, BigInt(id))}`)
    }
  })

  it('the same badge number on both networks gives two different names (that is why there are two addresses)', async () => {
    const t = await provider('testnet', new FixtureRegistryBackend(fixture('testnet', { [TestnetAgent.hex]: entryFor(TestnetAgent, 77) })))
    const m = await provider('mainnet', new FixtureRegistryBackend(fixture('mainnet', { [MainnetAgent.hex]: entryFor(MainnetAgent, 77) })))
    const st = decodeJwt((await enrol(t.app, t.issuer, TestnetAgent)).json.agent_token).sub
    const sm = decodeJwt((await enrol(m.app, m.issuer, MainnetAgent)).json.agent_token).sub
    expect(st).toBe('aauth:badge-77@aauth-testnet.provider.example')
    expect(sm).toBe('aauth:badge-77@aauth.provider.example')
    expect(st).not.toBe(sm)
  })
})

describe('verify-concordium network guard', () => {
  const claims = (net: 'testnet' | 'mainnet', agent: Agent, id: number) => ({
    cnf: { jwk: { kty: 'OKP', crv: 'Ed25519', x: Buffer.from(agent.hex, 'hex').toString('base64url'), alg: 'Ed25519' } },
    concordium: { network: NET[net].caip2, owner: liveEntry.ownerOfKey.Some[0].owner, badge: `${NET[net].caip2}/cis-2:${badgeShortAddress(NET[net].cis8004.index, 0n, BigInt(id))}` },
  })

  it('a mainnet-configured verifier pointed at a testnet node: not_confirmed node_network_mismatch', async () => {
    const reader = new FixtureRegistryBackend(fixture('testnet', {}, TESTNET))
    const r = await verifyConcordium(claims('mainnet', MainnetAgent, 42), { network: MAINNET, cis8: NET.mainnet.cis8, cis8004: NET.mainnet.cis8004, reader })
    expect(r).toMatchObject({ status: 'not_confirmed', reason: 'node_network_mismatch' })
    expect(reader.calls).toBe(0)
  })

  it('a testnet token checked by a mainnet-configured verifier: refused network_mismatch (the claim names the other network)', async () => {
    const reader = new FixtureRegistryBackend(fixture('mainnet', {}))
    const r = await verifyConcordium(claims('testnet', TestnetAgent, 1533), { network: MAINNET, cis8: NET.mainnet.cis8, cis8004: NET.mainnet.cis8004, reader })
    expect(r).toMatchObject({ status: 'refused', reason: 'network_mismatch' })
  })

  it('unreachable node during the guard: not_confirmed chain_unavailable', async () => {
    const reader = new FixtureRegistryBackend(fixture('mainnet', {}))
    reader.unreachable = true
    const r = await verifyConcordium(claims('mainnet', MainnetAgent, 42), { network: MAINNET, cis8: NET.mainnet.cis8, cis8004: NET.mainnet.cis8004, reader })
    expect(r).toMatchObject({ status: 'not_confirmed', reason: 'chain_unavailable' })
  })
})

describe('mainnet configuration', () => {
  it('mainnet is refused unless CCD_ALLOW_MAINNET=yes', async () => {
    const { privateKey } = await generateKeyPair('Ed25519', { extractable: true })
    const base = { AAUTH_ISSUER: 'https://aauth.provider.example', AAUTH_SIGNING_KEY: JSON.stringify(await exportJWK(privateKey)), CCD_NETWORK: MAINNET }
    expect(() => loadConfig(base)).toThrow(/mainnet/)
    expect(loadConfig({ ...base, CCD_ALLOW_MAINNET: 'yes' }).concordium.network).toBe(MAINNET)
  })
})
