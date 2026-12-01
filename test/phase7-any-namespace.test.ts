// Request 10: accept any valid CIS-8 key (no special label). The chain is the only
// authority; an agent's hint only says where to look and is verified on chain.
import { describe, it, expect, beforeAll } from 'vitest'
import { readFileSync } from 'node:fs'
import { generateKeyPair, exportJWK, decodeJwt, type JWK } from 'jose'
import { fetch as sigFetch } from '@hellocoop/httpsig'
import { loadConfig, ConfigError } from '../src/config.js'
import { loadKeySet } from '../src/keys.js'
import { createApp } from '../src/app.js'
import { AgentKeyLookup, FixtureRegistryBackend } from '../src/chain/index.js'
import type { FixtureFile } from '../src/chain/fixture-backend.js'
import { verifyConcordium } from '../packages/verify-concordium/src/index.js'
import { badgeShortAddress } from '../packages/chain-read/src/index.js'

const TESTNET = 'ccd:4221332d34e1694168c2a0c0b3fd0f27'
const ISSUER = 'https://aauth-testnet.provider.example'
const ENROLL = `${ISSUER}/.well-known/aauth/enroll`
const CIS8 = { index: 12801n, subindex: 0n }
const CIS8004 = { index: 12802n, subindex: 0n }
const recorded = JSON.parse(readFileSync(new URL('./fixtures/testnet-recorded.json', import.meta.url), 'utf8'))
const live = Object.values<any>(recorded.keys).find((v) => v.label === 'live')
const OWNER: string = live.ownerOfKey.Some[0].owner
const OTHER_OWNER = '3whdieGHx43KKRwQYbC5pAUdmWZ61B7yreNRU9i36MtdCvajR8'
const clone = <T>(x: T): T => JSON.parse(JSON.stringify(x))
const tokenHex = (id: number | bigint) => Buffer.from(new BigUint64Array([BigInt(id)]).buffer).toString('hex')

interface Agent {
  priv: JWK
  hex: string
}
async function newAgent(): Promise<Agent> {
  const { privateKey, publicKey } = await generateKeyPair('Ed25519', { extractable: true })
  const pub = await exportJWK(publicKey)
  return { priv: { ...(await exportJWK(privateKey)), alg: 'Ed25519' }, hex: Buffer.from(pub.x!, 'base64url').toString('hex') }
}

/** Decoded ownerOfKey value: binding of (ns, kt, key) to `owner`. */
function binding(ns: string, kt: string, hex: string, owner = OWNER, status: 'Active' | 'Revoked' = 'Active') {
  const b = clone(live.ownerOfKey)
  b.Some[0].external_key = { namespace: ns, key_type: kt, public_key: [...Buffer.from(hex, 'hex')].map(String) }
  b.Some[0].owner = owner
  b.Some[0].status = { [status]: [] }
  return b
}
/** Decoded agent view (agentOf / agentByExternalReference) for badge `id`, linking (ns, kt, key). */
function agentView(id: number, ns: string, kt: string, hex: string, owner = OWNER, status: 'Active' | 'Revoked' = 'Active', contract = CIS8) {
  const a = clone(live.agentByExternalReference)
  a.Some[0].token_id = tokenHex(id)
  a.Some[0].owner_account = owner
  a.Some[0].status = { [status]: [] }
  a.Some[0].external_reference = { Some: [{ contract_address: { index: Number(contract.index), subindex: Number(contract.subindex) }, kind: { Cis8: [{ namespace: ns, key_type: kt, public_key: [...Buffer.from(hex, 'hex')].map(String) }] } }] }
  return a
}
const NONE = { None: [] }

let Sol: Agent, Ccd: Agent, Twice: Agent, Stranger: Agent, Unlinked: Agent, Other: Agent
let file: FixtureFile

beforeAll(async () => {
  ;[Sol, Ccd, Twice, Stranger, Unlinked, Other] = await Promise.all(Array.from({ length: 6 }, newAgent))
  const secpHex = '04' + 'ab'.repeat(64) // 65-byte uncompressed secp256k1 key
  file = {
    namespace: 'aauth:agent',
    key_type: 'ed25519',
    network: TESTNET,
    keys: {
      // A Solana-wallet-style key (namespace solana:mainnet), linked from badge 501.
      [`solana:mainnet|ed25519|${Sol.hex}`]: { ownerOfKey: binding('solana:mainnet', 'ed25519', Sol.hex), agentByExternalReference: agentView(501, 'solana:mainnet', 'ed25519', Sol.hex) },
      // A key under the network's own namespace, linked from badge 502 (found without a hint).
      [`${TESTNET}|ed25519|${Ccd.hex}`]: { ownerOfKey: binding(TESTNET, 'ed25519', Ccd.hex), agentByExternalReference: agentView(502, TESTNET, 'ed25519', Ccd.hex) },
      // The same key bound under two namespaces, linked from two badges (503, 504).
      [`aauth:agent|ed25519|${Twice.hex}`]: { ownerOfKey: binding('aauth:agent', 'ed25519', Twice.hex), agentByExternalReference: agentView(503, 'aauth:agent', 'ed25519', Twice.hex) },
      [`${TESTNET}|ed25519|${Twice.hex}`]: { ownerOfKey: binding(TESTNET, 'ed25519', Twice.hex), agentByExternalReference: agentView(504, TESTNET, 'ed25519', Twice.hex) },
      // Bound and Active, but no badge links it.
      [`near:testnet|ed25519|${Unlinked.hex}`]: { ownerOfKey: binding('near:testnet', 'ed25519', Unlinked.hex), agentByExternalReference: NONE },
      // Another owner's agent (badge 506), used for "someone else's badge number".
      [`solana:mainnet|ed25519|${Other.hex}`]: { ownerOfKey: binding('solana:mainnet', 'ed25519', Other.hex, OTHER_OWNER), agentByExternalReference: agentView(506, 'solana:mainnet', 'ed25519', Other.hex, OTHER_OWNER) },
    },
    agents: {
      '501': agentView(501, 'solana:mainnet', 'ed25519', Sol.hex),
      '502': agentView(502, TESTNET, 'ed25519', Ccd.hex),
      '503': agentView(503, 'aauth:agent', 'ed25519', Twice.hex),
      '504': agentView(504, TESTNET, 'ed25519', Twice.hex),
      '505': agentView(505, 'eip155:1', 'secp256k1-uncompressed', secpHex), // links a key AAuth cannot use
      '506': agentView(506, 'solana:mainnet', 'ed25519', Other.hex, OTHER_OWNER),
      '507': (() => { const a = agentView(507, 'x', 'ed25519', Sol.hex); a.Some[0].external_reference = NONE; return a })(), // links nothing (a badge registered with no external reference)
    },
  }
})

async function provider(env: Record<string, string> = {}) {
  const { privateKey } = await generateKeyPair('Ed25519', { extractable: true })
  const cfg = loadConfig({ AAUTH_ISSUER: ISSUER, AAUTH_SIGNING_KEY: JSON.stringify(await exportJWK(privateKey)), CCD_NETWORK: TESTNET, CCD_CIS8_CONTRACT: '12801,0', CCD_CIS8004_CONTRACT: '12802,0', ...env })
  const keys = await loadKeySet(cfg.signingKeys)
  const c = cfg.concordium
  const lookup = new AgentKeyLookup({ backend: new FixtureRegistryBackend(file), network: TESTNET, cis8004: CIS8004, cis8: CIS8, namespace: c.cis8Namespace, probeNamespaces: c.cis8ProbeNamespaces, allowedNamespaces: c.cis8AllowedNamespaces, keyType: c.cis8KeyType })
  return createApp(cfg, keys, { lookup, log: () => {} })
}
let seq = 0
async function enrol(app: Awaited<ReturnType<typeof provider>>, agent: Agent, hint?: unknown, rawBody?: string) {
  const body = rawBody ?? JSON.stringify({ nonce: ++seq, ...(hint === undefined ? {} : { hint }) })
  const { headers } = (await sigFetch(ENROLL, { method: 'POST', headers: { 'content-type': 'application/json' }, body, signingKey: agent.priv as JsonWebKey, signatureKey: { type: 'hwk' }, dryRun: true } as any)) as any
  const res = await app.request(ENROLL, { method: 'POST', headers, body })
  return { status: res.status, json: (await res.json()) as any }
}

describe('any CIS-8 namespace (request 10)', () => {
  it('a key bound under solana:mainnet and linked from its badge gets a token with a badge hint — no aauth:agent registration', async () => {
    const r = await enrol(await provider(), Sol, { badge: 501 })
    expect(r.status).toBe(200)
    expect(r.json.agent).toBe('aauth:badge-501@aauth-testnet.provider.example')
    const c: any = decodeJwt(r.json.agent_token).concordium
    expect(c.cis8).toEqual({ namespace: 'solana:mainnet', key_type: 'ed25519' })
    expect(c.owner).toBe(OWNER)
  })

  it('…without a hint it is refused, with a reason that says what to send', async () => {
    const r = await enrol(await provider(), Sol)
    expect(r.status).toBe(403)
    expect(r.json).toMatchObject({ error: 'not_eligible', reason: 'not_bound' })
    expect(r.json.detail).toMatch(/send a badge hint/)
  })

  it("a key under the network's own namespace is found without any hint", async () => {
    const r = await enrol(await provider(), Ccd)
    expect(r.status).toBe(200)
    expect((decodeJwt(r.json.agent_token).concordium as any).cis8).toEqual({ namespace: TESTNET, key_type: 'ed25519' })
  })

  it('a namespace hint alone works too, and looks only there', async () => {
    expect((await enrol(await provider(), Sol, { namespace: 'solana:mainnet' })).status).toBe(200)
    const wrong = await enrol(await provider(), Sol, { namespace: 'near:mainnet' })
    expect(wrong.status).toBe(403)
    expect(wrong.json.reason).toBe('not_bound')
  })
})

describe('false hints never yield a token (c)', () => {
  it("someone else's badge number → hint_mismatch", async () => {
    const r = await enrol(await provider(), Sol, { badge: 506 })
    expect(r.status).toBe(403)
    expect(r.json).toMatchObject({ reason: 'hint_mismatch' })
    expect(r.json.detail).toMatch(/links a different key/)
  })
  it('a badge that does not exist → hint_mismatch', async () => {
    const r = await enrol(await provider(), Sol, { badge: 999999 })
    expect(r.json).toMatchObject({ reason: 'hint_mismatch' })
    expect(r.status).toBe(403)
  })
  it('the right badge with a wrong namespace → hint_mismatch', async () => {
    const r = await enrol(await provider(), Sol, { badge: 501, namespace: 'aauth:agent' })
    expect(r.status).toBe(403)
    expect(r.json.reason).toBe('hint_mismatch')
  })
  it('a badge that links no key (registered with no external reference) → hint_mismatch "links no CIS-8 key"', async () => {
    const r = await enrol(await provider(), Sol, { badge: 507 })
    expect(r.status).toBe(403)
    expect(r.json.detail).toMatch(/links no CIS-8 key/)
  })
  it('a stranger key with any hint → refused', async () => {
    for (const hint of [{ badge: 501 }, { namespace: 'solana:mainnet' }, { badge: 502 }]) {
      const r = await enrol(await provider(), Stranger, hint)
      expect(r.status).toBe(403)
      expect(r.json.agent_token).toBeUndefined()
    }
  })
  it('malformed hints are a 400, never a guess', async () => {
    for (const hint of [{ badge: -1 }, { badge: '1e3' }, { badge: 'abc' }, { namespace: '' }, { namespace: 5 }, 'x', [1]]) {
      const r = await enrol(await provider(), Sol, hint)
      expect(r.status).toBe(400)
      expect(r.json.error).toBe('invalid_request')
    }
  })
})

describe('never guess: ambiguity, unlinked keys, key types, operator allow-list', () => {
  it('the same key linked from two badges (two namespaces) and no hint → ambiguous; a badge hint picks', async () => {
    const r = await enrol(await provider(), Twice)
    expect(r.status).toBe(403)
    expect(r.json.reason).toBe('ambiguous')
    expect(r.json.detail).toMatch(/503 under aauth:agent/)
    expect(r.json.detail).toMatch(/504 under ccd:4221/)
    const pick = await enrol(await provider(), Twice, { badge: 504 })
    expect(pick.status).toBe(200)
    expect(pick.json.agent).toBe('aauth:badge-504@aauth-testnet.provider.example')
  })

  it('a key bound and Active but linked from no badge → no_badge, with a clear detail', async () => {
    const r = await enrol(await provider(), Unlinked, { namespace: 'near:testnet' })
    expect(r.status).toBe(403)
    expect(r.json).toMatchObject({ reason: 'no_badge' })
    expect(r.json.detail).toMatch(/no live badge links it/)
  })

  it('(d) a badge whose linked key is secp256k1 → unsupported_key_type, never a token', async () => {
    const r = await enrol(await provider(), Sol, { badge: 505 })
    expect(r.status).toBe(403)
    expect(r.json.reason).toBe('unsupported_key_type')
    expect(r.json.detail).toMatch(/secp256k1-uncompressed.*only ed25519/)
  })

  it('(d) the provider cannot be configured for a key type AAuth requests cannot use', async () => {
    const { privateKey } = await generateKeyPair('Ed25519', { extractable: true })
    expect(() => loadConfig({ AAUTH_ISSUER: ISSUER, AAUTH_SIGNING_KEY: '{}', CCD_CIS8_KEY_TYPE: 'secp256k1-compressed' })).toThrow(ConfigError)
    void privateKey
  })

  it('operators can restrict namespaces (default: any)', async () => {
    const restricted = await provider({ CCD_CIS8_NAMESPACES: 'aauth:agent' })
    const r = await enrol(restricted, Sol, { badge: 501 })
    expect(r.status).toBe(403)
    expect(r.json.reason).toBe('namespace_not_allowed')
    // the network namespace is not probed either when it is outside the allow-list
    expect((await enrol(restricted, Ccd)).status).toBe(403)
  })
})

describe('verify-concordium follows the namespace in the claim', () => {
  const reader = () => new FixtureRegistryBackend(file)
  const cfg = (r: FixtureRegistryBackend, extra: object = {}) => ({ network: TESTNET, cis8004: CIS8004, cis8: CIS8, reader: r, ...extra })
  const claimsFor = (a: Agent, id: number, cis8?: unknown) => ({
    cnf: { jwk: { kty: 'OKP', crv: 'Ed25519', x: Buffer.from(a.hex, 'hex').toString('base64url'), alg: 'Ed25519' } },
    concordium: { network: TESTNET, owner: OWNER, badge: `${TESTNET}/cis-2:${require_short(id)}`, ...(cis8 === undefined ? {} : { cis8 }) },
  })

  it('confirms a solana:mainnet-bound agent under the namespace the claim names', async () => {
    const r = await verifyConcordium(claimsFor(Sol, 501, { namespace: 'solana:mainnet', key_type: 'ed25519' }), cfg(reader()))
    expect(r).toMatchObject({ status: 'confirmed', tokenId: '501' })
  })
  it('a claim that names the wrong namespace is refused (the chain decides)', async () => {
    const r = await verifyConcordium(claimsFor(Sol, 501, { namespace: 'aauth:agent', key_type: 'ed25519' }), cfg(reader()))
    expect(r).toMatchObject({ status: 'refused', reason: 'key_not_bound' })
  })
  it('a non-Ed25519 key type in the claim is refused', async () => {
    const r = await verifyConcordium(claimsFor(Sol, 501, { namespace: 'solana:mainnet', key_type: 'secp256k1-compressed' }), cfg(reader()))
    expect(r).toMatchObject({ status: 'refused', reason: 'unsupported_key_type' })
  })
  it('a verifier allow-list applies', async () => {
    const r = await verifyConcordium(claimsFor(Sol, 501, { namespace: 'solana:mainnet', key_type: 'ed25519' }), cfg(reader(), { allowedNamespaces: ['aauth:agent'] }))
    expect(r).toMatchObject({ status: 'refused', reason: 'namespace_not_allowed' })
  })
})

function require_short(id: number) {
  return badgeShortAddress(CIS8004.index, CIS8004.subindex, BigInt(id))
}
