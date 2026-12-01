import { describe, it, expect } from 'vitest'
import { existsSync, readFileSync } from 'node:fs'
import { generateKeyPair, exportJWK, decodeJwt } from 'jose'
import { verifyConcordium, type ChainReader, type VerifyConcordiumConfig } from '../packages/verify-concordium/src/index.js'
import { FixtureRegistryBackend, badgeShortAddress, decodeAgent } from '../packages/chain-read/src/index.js'

const TESTNET = 'ccd:4221332d34e1694168c2a0c0b3fd0f27'
const CIS8004 = { index: 12802n, subindex: 0n }
const CIS8 = { index: 12801n, subindex: 0n }
const recorded = JSON.parse(readFileSync(new URL('./fixtures/testnet-recorded.json', import.meta.url), 'utf8'))
const byLabel = (l: string) => Object.entries<any>(recorded.keys).find(([, v]) => v.label === l)!
const [a1Hex, a1] = byLabel('live')
const [a2Hex, a2] = byLabel('revoked-badge')
const [a3Hex, a3] = byLabel('revoked-binding')
const owner: string = recorded.owner
const clone = <T>(x: T): T => JSON.parse(JSON.stringify(x))
const xOf = (hex: string) => Buffer.from(hex, 'hex').toString('base64url')
const badgeFor = (tokenId: string | number, c = CIS8004, net = TESTNET) => `${net}/cis-2:${badgeShortAddress(c.index, c.subindex, BigInt(tokenId))}`

/** Claims as an already-verified agent token would carry them. */
function claimsFor(hex: string, tokenId: string | number, over: Record<string, unknown> = {}) {
  return {
    iss: 'https://provider.example',
    sub: `aauth:badge-${tokenId}@provider.example`,
    cnf: { jwk: { kty: 'OKP', crv: 'Ed25519', x: xOf(hex), alg: 'Ed25519' } },
    concordium: { network: TESTNET, owner, badge: badgeFor(tokenId), ...over },
  }
}

/** Fixture reader: CIS-8 / key lookups from the real recordings; agentOf views derived from them. */
function fixtureReader() {
  const agents: Record<string, unknown> = {}
  const live1 = a1.agentByExternalReference // Some(Active) for 1533
  agents[a1.token_id] = live1
  const revoked2 = clone(live1)
  revoked2.Some[0].token_id = Buffer.from(new BigUint64Array([BigInt(a2.token_id)]).buffer).toString('hex')
  revoked2.Some[0].status = { Revoked: [] } // agentOf still returns revoked agents (seen live: agentOf(1534) = Revoked)
  agents[a2.token_id] = revoked2
  agents[a3.token_id] = a3.agentByExternalReference // badge still Active
  const be = new FixtureRegistryBackend({ namespace: recorded.namespace, key_type: 'ed25519', keys: recorded.keys, agents })
  return be
}

const cfg = (reader: ChainReader): VerifyConcordiumConfig => ({ network: TESTNET, cis8004: CIS8004, cis8: CIS8, reader })

describe('Phase 5 — verify-concordium (fixtures recorded from our own testnet agents)', () => {
  it('1. agent-1 claims → confirmed', async () => {
    const r = await verifyConcordium(claimsFor(a1Hex, a1.token_id), cfg(fixtureReader()))
    expect(r).toEqual({ status: 'confirmed', network: TESTNET, badge: badgeFor(a1.token_id), tokenId: a1.token_id, owner })
  })

  it('2a. agent-2 (badge revoked) → refused badge_not_active', async () => {
    expect(await verifyConcordium(claimsFor(a2Hex, a2.token_id), cfg(fixtureReader()))).toMatchObject({ status: 'refused', reason: 'badge_not_active' })
  })

  it('2b. agent-3 (CIS-8 binding revoked, badge live) → refused key_binding_revoked', async () => {
    expect(await verifyConcordium(claimsFor(a3Hex, a3.token_id), cfg(fixtureReader()))).toMatchObject({ status: 'refused', reason: 'key_binding_revoked' })
  })

  it('3. claim names a different owner than the chain → refused owner_mismatch', async () => {
    const r = await verifyConcordium(claimsFor(a1Hex, a1.token_id, { owner: '3whdieGHx43KKRwQYbC5pAUdmWZ61B7yreNRU9i36MtdCvajR8' }), cfg(fixtureReader()))
    expect(r).toMatchObject({ status: 'refused', reason: 'owner_mismatch' })
  })

  it('4a. claim names a different network → refused network_mismatch (no chain read)', async () => {
    const reader = fixtureReader()
    const c = claimsFor(a1Hex, a1.token_id, { network: 'ccd:9dd9ca4d19e9393877d2c44b70f89acb', badge: badgeFor(a1.token_id, CIS8004, 'ccd:9dd9ca4d19e9393877d2c44b70f89acb') })
    expect(await verifyConcordium(c, cfg(reader))).toMatchObject({ status: 'refused', reason: 'network_mismatch' })
    expect(reader.calls).toBe(0)
  })

  it('4b. badge on a different CIS-8004 contract → refused contract_mismatch (no chain read)', async () => {
    const reader = fixtureReader()
    const c = claimsFor(a1Hex, a1.token_id, { badge: badgeFor(a1.token_id, { index: 12795n, subindex: 0n }) })
    expect(await verifyConcordium(c, cfg(reader))).toMatchObject({ status: 'refused', reason: 'contract_mismatch' })
    expect(reader.calls).toBe(0)
  })

  it('5. no concordium claim → no_claim (not an error)', async () => {
    const { concordium, ...plain } = claimsFor(a1Hex, a1.token_id)
    expect(await verifyConcordium(plain, cfg(fixtureReader()))).toEqual({ status: 'no_claim' })
  })

  it('6. chain unreachable → not_confirmed chain_unavailable', async () => {
    const reader = fixtureReader()
    reader.unreachable = true
    expect(await verifyConcordium(claimsFor(a1Hex, a1.token_id), cfg(reader))).toMatchObject({ status: 'not_confirmed', reason: 'chain_unavailable' })
  })

  it('key bound to a different badge than the claim → refused badge_key_mismatch', async () => {
    // agent-1's key, but a claim pointing at agent-3's (live) badge
    expect(await verifyConcordium(claimsFor(a1Hex, a3.token_id), cfg(fixtureReader()))).toMatchObject({ status: 'refused', reason: 'badge_key_mismatch' })
  })

  it('never throws on bad input', async () => {
    const reader = fixtureReader()
    for (const bad of ['', 'not-a-jwt', 'a.b.c', null as any, 42 as any, { concordium: 'x' }, { concordium: { network: TESTNET } }, claimsFor(a1Hex, a1.token_id, { badge: `${TESTNET}/cis-2:!!!` })]) {
      const r = await verifyConcordium(bad, cfg(reader))
      expect(['refused', 'no_claim']).toContain(r.status)
    }
    const { cnf, ...noCnf } = claimsFor(a1Hex, a1.token_id)
    expect(await verifyConcordium(noCnf, cfg(reader))).toMatchObject({ status: 'refused', reason: 'missing_cnf' })
  })

  it('accepts the compact JWT as well as decoded claims', async () => {
    const b = (o: unknown) => Buffer.from(JSON.stringify(o)).toString('base64url')
    const jwt = `${b({ alg: 'Ed25519', typ: 'aa-agent+jwt' })}.${b(claimsFor(a1Hex, a1.token_id))}.sig`
    expect(await verifyConcordium(jwt, cfg(fixtureReader()))).toMatchObject({ status: 'confirmed' })
  })

  it('no reader and no endpoint → not_confirmed, never confirmed', async () => {
    expect(await verifyConcordium(claimsFor(a1Hex, a1.token_id), { network: TESTNET, cis8004: CIS8004, cis8: CIS8 })).toMatchObject({ status: 'not_confirmed' })
  })
})

// ---- live testnet (opt-in): LIVE_TESTNET=1 npm test ----
const AGENTS = 'keys/test-agents/agents.json'
const liveIt = process.env.LIVE_TESTNET === '1' && existsSync(AGENTS) ? it : it.skip

describe('LIVE testnet — verify-concordium', () => {
  liveIt('checks 1, 2, 3, 6 against testnet', async () => {
    const { agents, owner: liveOwner } = JSON.parse(readFileSync(AGENTS, 'utf8'))
    const liveCfg: VerifyConcordiumConfig = { network: TESTNET, cis8004: CIS8004, cis8: CIS8, grpcEndpoint: 'grpc.testnet.concordium.com:20000' }

    // 1. A real agent-1 token, issued by the provider through live enrolment.
    const { loadConfig } = await import('../src/config.js')
    const { loadKeySet } = await import('../src/keys.js')
    const { createApp } = await import('../src/app.js')
    const { lookupFromConfig } = await import('../src/chain/index.js')
    const { fetch: sigFetch } = await import('@hellocoop/httpsig')
    const { privateKey } = await generateKeyPair('Ed25519', { extractable: true })
    const pcfg = loadConfig({
      AAUTH_ISSUER: 'https://provider-a.example',
      AAUTH_SIGNING_KEY: JSON.stringify(await exportJWK(privateKey)),
      CCD_NETWORK: TESTNET,
      CCD_GRPC_ENDPOINT: 'grpc.testnet.concordium.com:20000',
      CCD_CIS8_CONTRACT: '12801,0',
      CCD_CIS8004_CONTRACT: '12802,0',
    })
    const app = createApp(pcfg, await loadKeySet(pcfg.signingKeys), { lookup: lookupFromConfig(pcfg), log: () => {} })
    const key1 = JSON.parse(readFileSync('keys/test-agents/agent-1.jwk', 'utf8'))
    const body = JSON.stringify({ nonce: String(Date.now()) })
    const { headers } = (await sigFetch('https://provider-a.example/.well-known/aauth/enroll', { method: 'POST', headers: { 'content-type': 'application/json' }, body, signingKey: key1, signatureKey: { type: 'hwk' }, dryRun: true } as any)) as any
    const token = ((await (await app.request('https://provider-a.example/.well-known/aauth/enroll', { method: 'POST', headers, body })).json()) as any).agent_token
    const r1 = await verifyConcordium(token, liveCfg)
    console.log('LIVE 1 agent-1 real token:', JSON.stringify(r1))
    expect(r1).toMatchObject({ status: 'confirmed', tokenId: agents[0].token_id, owner: liveOwner })
    expect(decodeJwt(token).concordium).toBeDefined()

    // 2. Claims minted in the test for agent-2 / agent-3 (the provider refuses to issue them).
    const live = (n: number, over = {}) => ({
      cnf: { jwk: { kty: 'OKP', crv: 'Ed25519', x: xOf(agents[n - 1].public_key_hex), alg: 'Ed25519' } },
      concordium: { network: TESTNET, owner: liveOwner, badge: badgeFor(agents[n - 1].token_id), ...over },
    })
    const r2 = await verifyConcordium(live(2), liveCfg)
    const r3 = await verifyConcordium(live(3), liveCfg)
    console.log('LIVE 2 agent-2 (badge revoked):', JSON.stringify(r2))
    console.log('LIVE 2 agent-3 (binding revoked):', JSON.stringify(r3))
    expect(r2).toMatchObject({ status: 'refused', reason: 'badge_not_active' })
    expect(r3).toMatchObject({ status: 'refused', reason: 'key_binding_revoked' })

    // 3. Owner in the claim differs from the chain.
    const r4 = await verifyConcordium(live(1, { owner: '3whdieGHx43KKRwQYbC5pAUdmWZ61B7yreNRU9i36MtdCvajR8' }), liveCfg)
    console.log('LIVE 3 wrong owner:', JSON.stringify(r4))
    expect(r4).toMatchObject({ status: 'refused', reason: 'owner_mismatch' })

    // 6. Unreachable node.
    const r6 = await verifyConcordium(live(1), { ...liveCfg, grpcEndpoint: '127.0.0.1:1' })
    console.log('LIVE 6 unreachable:', JSON.stringify(r6))
    expect(r6).toMatchObject({ status: 'not_confirmed', reason: 'chain_unavailable' })
  }, 90_000)
})
