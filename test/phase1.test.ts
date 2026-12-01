import { describe, it, expect, beforeAll } from 'vitest'
import {
  generateKeyPair,
  exportJWK,
  calculateJwkThumbprint,
  createLocalJWKSet,
  jwtVerify,
  decodeProtectedHeader,
  type JWK,
} from 'jose'
import { verifyToken } from '@aauth/resource'
import { loadConfig, ConfigError, type ProviderConfig } from '../src/config.js'
import { loadKeySet, type KeySet } from '../src/keys.js'
import { createApp, METADATA_PATH } from '../src/app.js'
import { mintAgentToken, AGENT_TOKEN_TYP, AGENT_DWK } from '../src/token.js'

// Test-only issuers: neutral example domains (RFC 2606), not any real deployment.
const ISSUER_A = 'https://provider-a.example'
const ISSUER_B = 'https://provider-b.example'

async function privateJwkString(): Promise<string> {
  const { privateKey } = await generateKeyPair('Ed25519', { extractable: true })
  return JSON.stringify(await exportJWK(privateKey))
}

async function agentKey(): Promise<JWK> {
  const { publicKey } = await generateKeyPair('Ed25519', { extractable: true })
  return exportJWK(publicKey)
}

interface Provider {
  cfg: ProviderConfig
  keys: KeySet
  app: ReturnType<typeof createApp>
}

async function provider(issuer: string, withNext = false): Promise<Provider> {
  const env: NodeJS.ProcessEnv = { AAUTH_ISSUER: issuer, AAUTH_SIGNING_KEY: await privateJwkString() }
  if (withNext) env.AAUTH_NEXT_SIGNING_KEY = await privateJwkString()
  const cfg = loadConfig(env)
  const keys = await loadKeySet(cfg.signingKeys)
  return { cfg, keys, app: createApp(cfg, keys) }
}

async function getJson(p: Provider, path: string) {
  const res = await p.app.request(path)
  expect(res.status).toBe(200)
  expect(res.headers.get('content-type')).toContain('application/json')
  expect(res.headers.get('cache-control')).toBe('public, max-age=300')
  return res.json() as Promise<any>
}

/** A fetch that routes https://<issuer-host>/... into the matching in-process app. */
function routedFetch(providers: Provider[]) {
  return async (input: string | URL | Request): Promise<Response> => {
    const url = new URL(typeof input === 'string' ? input : input instanceof URL ? input.href : input.url)
    const p = providers.find((x) => x.cfg.issuer === `https://${url.hostname}`)
    if (!p) return new Response('unknown host', { status: 404 })
    return p.app.request(url.pathname)
  }
}

let A: Provider
let B: Provider

beforeAll(async () => {
  A = await provider(ISSUER_A, true)
  B = await provider(ISSUER_B)
})

describe('well-known endpoints', () => {
  it('serves provider metadata in the SPEC-NOTES shape', async () => {
    const meta = await getJson(A, METADATA_PATH)
    expect(meta).toEqual({ issuer: ISSUER_A, jwks_uri: `${ISSUER_A}/.well-known/aauth/jwks.json` })
  })

  it('serves the Ed25519 public keys (current + next), no private material', async () => {
    const jwks = await getJson(A, '/.well-known/aauth/jwks.json')
    expect(jwks.keys).toHaveLength(2)
    for (const k of jwks.keys) {
      expect(k).toMatchObject({ kty: 'OKP', crv: 'Ed25519', alg: 'Ed25519', use: 'sig' })
      expect(k.d).toBeUndefined()
      expect(k.kid).toBe(await calculateJwkThumbprint({ kty: 'OKP', crv: 'Ed25519', x: k.x }, 'sha256'))
    }
    expect(jwks.keys[0].kid).toBe(A.keys.current.kid)
  })

  it('JWKS path is configurable', async () => {
    const cfg = loadConfig({ AAUTH_ISSUER: ISSUER_A, AAUTH_SIGNING_KEY: await privateJwkString(), AAUTH_JWKS_PATH: '/keys.json' })
    const app = createApp(cfg, await loadKeySet(cfg.signingKeys))
    expect((await app.request('/keys.json')).status).toBe(200)
    expect(await (await app.request(METADATA_PATH)).json()).toMatchObject({ jwks_uri: `${ISSUER_A}/keys.json` })
  })
})

describe('agent token', () => {
  it('jose 6 signs with alg "Ed25519" and the token verifies against the JWKS', async () => {
    const agent = await agentKey()
    const token = await mintAgentToken(A.cfg, A.keys, { local: 'badge-1060', agentJwk: agent })
    const header = decodeProtectedHeader(token)
    expect(header).toEqual({ alg: 'Ed25519', typ: AGENT_TOKEN_TYP, kid: A.keys.current.kid })

    const jwks = createLocalJWKSet(await getJson(A, '/.well-known/aauth/jwks.json'))
    const { payload } = await jwtVerify(token, jwks, {
      issuer: ISSUER_A,
      typ: AGENT_TOKEN_TYP,
      algorithms: ['Ed25519'],
    })
    expect(payload.dwk).toBe(AGENT_DWK)
    expect(payload.sub).toBe('aauth:badge-1060@provider-a.example')
    expect(typeof payload.jti).toBe('string')
    expect(payload.exp! - payload.iat!).toBe(3600)
    expect(payload.cnf).toEqual({ jwk: { kty: 'OKP', crv: 'Ed25519', x: agent.x, alg: 'Ed25519' } })
  })

  it('jose refuses the token when only the polymorphic EdDSA is allowed', async () => {
    const token = await mintAgentToken(A.cfg, A.keys, { local: 'badge-1', agentJwk: await agentKey() })
    const jwks = createLocalJWKSet(await getJson(A, '/.well-known/aauth/jwks.json'))
    await expect(jwtVerify(token, jwks, { algorithms: ['EdDSA'] })).rejects.toThrow()
  })

  it('carries the concordium extension claim when given', async () => {
    const token = await mintAgentToken(A.cfg, A.keys, {
      local: 'badge-7',
      agentJwk: await agentKey(),
      concordium: { network: 'ccd:test', owner: 'acct', badge: 'ccd:test/cis-2:x' },
    })
    const { payload } = await jwtVerify(token, createLocalJWKSet(await getJson(A, '/.well-known/aauth/jwks.json')))
    expect(payload.concordium).toEqual({ network: 'ccd:test', owner: 'acct', badge: 'ccd:test/cis-2:x' })
  })

  it('rejects invalid local parts', async () => {
    const agent = await agentKey()
    for (const local of ['Badge-1', 'a+b', '', 'x y']) {
      await expect(mintAgentToken(A.cfg, A.keys, { local, agentJwk: agent })).rejects.toThrow()
    }
  })

  it('passes the reference SDK verifier (@aauth/resource verifyToken)', async () => {
    const agent = await agentKey()
    const token = await mintAgentToken(A.cfg, A.keys, {
      local: 'badge-1060',
      agentJwk: agent,
      concordium: { network: 'ccd:test', owner: 'acct', badge: 'ccd:test/cis-2:x' },
    })
    const thumb = await calculateJwkThumbprint({ kty: 'OKP', crv: 'Ed25519', x: agent.x! }, 'sha256')
    const result: any = await verifyToken({
      jwt: token,
      httpSignatureThumbprint: thumb,
      resource: 'https://resource.example',
      accept: ['agent'],
      fetch: routedFetch([A, B]),
    })
    expect(result.iss).toBe(ISSUER_A)
    expect(result.sub ?? result.claims?.sub).toBe('aauth:badge-1060@provider-a.example')
  })

  it('reference SDK rejects the token if the HTTP signing key differs from cnf.jwk', async () => {
    const token = await mintAgentToken(A.cfg, A.keys, { local: 'badge-1', agentJwk: await agentKey() })
    const other = await agentKey()
    const thumb = await calculateJwkThumbprint({ kty: 'OKP', crv: 'Ed25519', x: other.x! }, 'sha256')
    await expect(
      verifyToken({ jwt: token, httpSignatureThumbprint: thumb, resource: 'https://resource.example', accept: ['agent'], fetch: routedFetch([A, B]) }),
    ).rejects.toThrow()
  })
})

describe('two domains, same build, config only', () => {
  it('each serves its own metadata and names', async () => {
    expect((await getJson(B, METADATA_PATH)).issuer).toBe(ISSUER_B)
    const tB = await mintAgentToken(B.cfg, B.keys, { local: 'badge-1', agentJwk: await agentKey() })
    const { payload } = await jwtVerify(tB, createLocalJWKSet(await getJson(B, '/.well-known/aauth/jwks.json')), { issuer: ISSUER_B })
    expect(payload.sub).toBe('aauth:badge-1@provider-b.example')
  })

  it("a token from one does not verify against the other's keys", async () => {
    const tA = await mintAgentToken(A.cfg, A.keys, { local: 'badge-1', agentJwk: await agentKey() })
    const tB = await mintAgentToken(B.cfg, B.keys, { local: 'badge-1', agentJwk: await agentKey() })
    const jwksA = createLocalJWKSet(await getJson(A, '/.well-known/aauth/jwks.json'))
    const jwksB = createLocalJWKSet(await getJson(B, '/.well-known/aauth/jwks.json'))
    await expect(jwtVerify(tA, jwksB)).rejects.toThrow()
    await expect(jwtVerify(tB, jwksA)).rejects.toThrow()
  })
})

describe('key rotation', () => {
  it('a token signed by the "next" key verifies once next becomes current', async () => {
    const cur = await privateJwkString()
    const nxt = await privateJwkString()
    const before = loadConfig({ AAUTH_ISSUER: ISSUER_A, AAUTH_SIGNING_KEY: cur, AAUTH_NEXT_SIGNING_KEY: nxt })
    const after = loadConfig({ AAUTH_ISSUER: ISSUER_A, AAUTH_SIGNING_KEY: nxt, AAUTH_NEXT_SIGNING_KEY: cur })
    const kBefore = await loadKeySet(before.signingKeys)
    const kAfter = await loadKeySet(after.signingKeys)
    const oldToken = await mintAgentToken(before, kBefore, { local: 'badge-1', agentJwk: await agentKey() })
    const newToken = await mintAgentToken(after, kAfter, { local: 'badge-1', agentJwk: await agentKey() })
    // Both published JWKS sets contain both keys, so tokens survive the swap either way.
    for (const ks of [kBefore, kAfter]) {
      const set = createLocalJWKSet({ keys: ks.all.map((k) => k.publicJwk) })
      await jwtVerify(oldToken, set)
      await jwtVerify(newToken, set)
    }
  })
})

describe('config validation', () => {
  const key = privateJwkString()
  it.each([
    'http://provider.example',
    'https://provider.example/',
    'https://provider.example:8443',
    'https://provider.example/aauth',
    'https://Provider.example',
  ])('rejects non-server-identifier issuer %s', async (issuer) => {
    expect(() => loadConfig({ AAUTH_ISSUER: issuer, AAUTH_SIGNING_KEY: 'x' })).toThrow(ConfigError)
    void (await key)
  })

  it('requires a signing key and caps the TTL at 24h', async () => {
    expect(() => loadConfig({ AAUTH_ISSUER: ISSUER_A })).toThrow(ConfigError)
    expect(() => loadConfig({ AAUTH_ISSUER: ISSUER_A, AAUTH_SIGNING_KEY: 'x', AAUTH_TOKEN_TTL_SECONDS: '90000' })).toThrow(ConfigError)
  })

  it('refuses a non-Ed25519 or public-only signing key', async () => {
    const { publicKey } = await generateKeyPair('Ed25519', { extractable: true })
    await expect(loadKeySet([JSON.stringify(await exportJWK(publicKey))])).rejects.toThrow(/private JWK/)
    const { privateKey } = await generateKeyPair('ES256', { extractable: true })
    await expect(loadKeySet([JSON.stringify(await exportJWK(privateKey))])).rejects.toThrow(/Ed25519/)
  })
})
