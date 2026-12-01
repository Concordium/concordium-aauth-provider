// LIVE testnet enrolment (opt-in): LIVE_TESTNET=1 npx vitest run test/live-enroll.test.ts
// Uses this project's own test agents (scripts/testnet/setup-agents.ts). Agent
// private keys are read from the gitignored keys/test-agents/ folder and never printed.
import { describe, it, expect } from 'vitest'
import { existsSync, readFileSync } from 'node:fs'
import { generateKeyPair, exportJWK, calculateJwkThumbprint, createLocalJWKSet, jwtVerify, decodeJwt } from 'jose'
import { fetch as sigFetch } from '@hellocoop/httpsig'
import { verifyToken } from '@aauth/resource'
import { loadConfig } from '../src/config.js'
import { loadKeySet } from '../src/keys.js'
import { createApp } from '../src/app.js'
import { lookupFromConfig } from '../src/chain/index.js'

const AGENTS = 'keys/test-agents/agents.json'
const enabled = process.env.LIVE_TESTNET === '1' && existsSync(AGENTS)
const liveIt = enabled ? it : it.skip
const ISSUER = 'https://provider-a.example'
const ENROLL = `${ISSUER}/.well-known/aauth/enroll`

let n = 0
async function signed(jwk: any) {
  const body = JSON.stringify({ nonce: `${Date.now()}-${++n}` })
  const { headers } = (await sigFetch(ENROLL, { method: 'POST', headers: { 'content-type': 'application/json' }, body, signingKey: jwk, signatureKey: { type: 'hwk' }, dryRun: true } as any)) as any
  return { headers: headers as Headers, body }
}

describe('LIVE testnet enrolment (own test agents)', () => {
  liveIt('agent-1 gets a verifiable token; agent-2 (revoked badge) and agent-3 (revoked binding) get 403 with the right reason', async () => {
    const { agents, owner } = JSON.parse(readFileSync(AGENTS, 'utf8'))
    const jwkOf = (i: number) => JSON.parse(readFileSync(`keys/test-agents/agent-${i}.jwk`, 'utf8'))
    const { privateKey } = await generateKeyPair('Ed25519', { extractable: true })
    const cfg = loadConfig({
      AAUTH_ISSUER: ISSUER,
      AAUTH_SIGNING_KEY: JSON.stringify(await exportJWK(privateKey)),
      CCD_NETWORK: 'ccd:4221332d34e1694168c2a0c0b3fd0f27',
      CCD_GRPC_ENDPOINT: 'grpc.testnet.concordium.com:20000',
      CCD_CIS8_CONTRACT: '12801,0',
      CCD_CIS8004_CONTRACT: '12802,0',
      CCD_VERIFY_URL_BASE: 'https://agent-registry-mcp.concordium.com/v1/check-badge/',
    })
    const keys = await loadKeySet(cfg.signingKeys)
    const app = createApp(cfg, keys, { lookup: lookupFromConfig(cfg), log: () => {} })
    const post = async (i: number) => {
      const { headers, body } = await signed(jwkOf(i))
      const res = await app.request(ENROLL, { method: 'POST', headers, body })
      return { status: res.status, json: (await res.json()) as any }
    }

    const a1 = await post(1)
    expect(a1.status).toBe(200)
    const claims = decodeJwt(a1.json.agent_token)
    console.log('LIVE agent-1:', JSON.stringify({ status: a1.status, agent: a1.json.agent, sub: claims.sub, concordium: claims.concordium, exp_minus_iat: (claims.exp as number) - (claims.iat as number) }))
    expect(claims.sub).toBe(`aauth:badge-${agents[0].token_id}@provider-a.example`)
    expect((claims.concordium as any).owner).toBe(owner)
    const jwks = createLocalJWKSet((await (await app.request('/.well-known/aauth/jwks.json')).json()) as any)
    await jwtVerify(a1.json.agent_token, jwks, { issuer: ISSUER, typ: 'aa-agent+jwt', algorithms: ['Ed25519'] })
    const thumb = await calculateJwkThumbprint({ kty: 'OKP', crv: 'Ed25519', x: jwkOf(1).x })
    const sdk: any = await verifyToken({ jwt: a1.json.agent_token, httpSignatureThumbprint: thumb, resource: 'https://resource.example', accept: ['agent'], fetch: async (u: any) => app.request(new URL(String(u)).pathname) })
    expect(sdk.sub).toBe(claims.sub)

    const a2 = await post(2)
    console.log('LIVE agent-2:', JSON.stringify(a2))
    expect(a2).toMatchObject({ status: 403, json: { error: 'not_eligible', reason: 'no_badge', registered: false, badgeActive: false } })
    const a3 = await post(3)
    console.log('LIVE agent-3:', JSON.stringify(a3))
    expect(a3).toMatchObject({ status: 403, json: { error: 'not_eligible', reason: 'cis8_revoked', registered: false, badgeActive: true } })

    const again = await post(1)
    expect(decodeJwt(again.json.agent_token).sub).toBe(claims.sub)
    expect(decodeJwt(again.json.agent_token).jti).not.toBe(claims.jti)
  }, 90_000)
})
