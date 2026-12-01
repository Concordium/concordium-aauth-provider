// LIVE testnet (opt-in): LIVE_TESTNET=1 npx vitest run test/live-anyns.test.ts
// Request 10 checks a–d against the real testnet registries. Read-only.
// Agent 4 (badge 1546) has its Ed25519 key bound under the Solana-mainnet CAIP-2 namespace,
// NOT aauth:agent (scripts/testnet/setup-anyns-agent.ts). Keys stay in keys/test-agents/.
import { describe, it, expect } from 'vitest'
import { existsSync, readFileSync } from 'node:fs'
import { generateKeyPair, exportJWK, decodeJwt } from 'jose'
import { fetch as sigFetch } from '@hellocoop/httpsig'
import { loadConfig } from '../src/config.js'
import { loadKeySet } from '../src/keys.js'
import { createApp } from '../src/app.js'
import { lookupFromConfig } from '../src/chain/index.js'
import { verifyConcordium } from '../packages/verify-concordium/src/index.js'

const AGENT4 = 'keys/test-agents/agent-4.jwk'
const enabled = process.env.LIVE_TESTNET === '1' && existsSync(AGENT4)
const liveIt = enabled ? it : it.skip
const TESTNET = 'ccd:4221332d34e1694168c2a0c0b3fd0f27'
const SOL = 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp'
const ISSUER = 'https://aauth-testnet.provider.example'
const ENROLL = `${ISSUER}/.well-known/aauth/enroll`
const jwkOf = (n: number) => ({ ...JSON.parse(readFileSync(`keys/test-agents/agent-${n}.jwk`, 'utf8')), alg: 'Ed25519' })

let app: ReturnType<typeof createApp> | undefined
async function getApp() {
  if (app) return app
  const { privateKey } = await generateKeyPair('Ed25519', { extractable: true })
  const cfg = loadConfig({
    AAUTH_ISSUER: ISSUER,
    AAUTH_SIGNING_KEY: JSON.stringify(await exportJWK(privateKey)),
    CCD_NETWORK: TESTNET,
    CCD_GRPC_ENDPOINT: 'grpc.testnet.concordium.com:20000',
    CCD_CIS8_CONTRACT: '12801,0',
    CCD_CIS8004_CONTRACT: '12802,0',
  })
  app = createApp(cfg, await loadKeySet(cfg.signingKeys), { lookup: lookupFromConfig(cfg), log: () => {}, rateLimit: 100 })
  return app
}
let n = 0
async function enrol(agent: number, hint?: object) {
  const body = JSON.stringify({ nonce: `${Date.now()}-${++n}`, ...(hint ? { hint } : {}) })
  const { headers } = (await sigFetch(ENROLL, { method: 'POST', headers: { 'content-type': 'application/json' }, body, signingKey: jwkOf(agent), signatureKey: { type: 'hwk' }, dryRun: true } as any)) as any
  const res = await (await getApp()).request(ENROLL, { method: 'POST', headers, body })
  return { status: res.status, json: (await res.json()) as any }
}

describe('LIVE testnet — any CIS-8 namespace (request 10)', () => {
  liveIt('(a) agent 4 (key under the Solana namespace, NO aauth:agent registration) gets a token with its badge as a hint; the helper confirms it', async () => {
    const r = await enrol(4, { badge: 1546 })
    expect(r.status).toBe(200)
    expect(r.json.agent).toBe('aauth:badge-1546@aauth-testnet.provider.example')
    const c: any = decodeJwt(r.json.agent_token).concordium
    expect(c.cis8).toEqual({ namespace: SOL, key_type: 'ed25519' })
    const v = await verifyConcordium(r.json.agent_token, { network: TESTNET, cis8: { index: 12801n, subindex: 0n }, cis8004: { index: 12802n, subindex: 0n }, grpcEndpoint: 'grpc.testnet.concordium.com:20000' })
    expect(v).toMatchObject({ status: 'confirmed', tokenId: '1546' })
  }, 60_000)

  liveIt('(a) …a namespace hint alone also works; with no hint it is refused and told to send one', async () => {
    expect((await enrol(4, { namespace: SOL })).status).toBe(200)
    const none = await enrol(4)
    expect(none.status).toBe(403)
    expect(none.json.reason).toBe('not_bound')
    expect(none.json.detail).toMatch(/send a badge hint/)
  }, 60_000)

  liveIt('(b) agents 1, 2, 3 behave as before, with no hint', async () => {
    const [a1, a2, a3] = [await enrol(1), await enrol(2), await enrol(3)]
    expect(a1.status).toBe(200)
    expect(a1.json.agent).toBe('aauth:badge-1533@aauth-testnet.provider.example')
    expect((decodeJwt(a1.json.agent_token).concordium as any).cis8).toEqual({ namespace: 'aauth:agent', key_type: 'ed25519' })
    expect(a2).toMatchObject({ status: 403, json: { reason: 'no_badge' } })
    expect(a3).toMatchObject({ status: 403, json: { reason: 'cis8_revoked' } })
  }, 60_000)

  liveIt("(c) false hints never yield a token: someone else's badge, a wrong namespace, a mismatched pair", async () => {
    const cases = [
      [4, { badge: 1533 }, 'hint_mismatch'], // agent 1's badge
      [1, { badge: 1546 }, 'hint_mismatch'], // agent 4's badge
      [4, { namespace: 'aauth:agent' }, 'not_bound'],
      [4, { badge: 1546, namespace: 'aauth:agent' }, 'hint_mismatch'],
      [4, { badge: 999_999_999 }, 'hint_mismatch'], // no such badge
    ] as const
    for (const [agent, hint, reason] of cases) {
      const r = await enrol(agent, hint)
      expect(r.status, JSON.stringify(hint)).toBe(403)
      expect(r.json.reason, JSON.stringify(hint)).toBe(reason)
      expect(r.json.agent_token).toBeUndefined()
    }
  }, 120_000)

  liveIt('(d) a real badge whose linked key is secp256k1 (badge 1537, eip155:11155111) → unsupported_key_type', async () => {
    const r = await enrol(4, { badge: 1537 })
    expect(r.status).toBe(403)
    expect(r.json.reason).toBe('unsupported_key_type')
    expect(r.json.detail).toMatch(/secp256k1-uncompressed/)
  }, 60_000)
})
