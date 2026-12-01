// Local demo server for the Concordium AAuth provider.
//
//   npx tsx demo/server.ts            (from the repo root)   →  open http://127.0.0.1:4810
//
// - Binds to 127.0.0.1 only. Nothing is deployed or exposed.
// - Tokens are only ever requested from the TESTNET provider. Mainnet is read-only.
// - The test agents' private keys are read from keys/test-agents/ (owner-only) and stay in this
//   process. Every JSON answer passes through a guard that refuses to send any private key value
//   or any full agent token to the page.
// - The resource in step 4 is the unmodified reference whoami (demo/whoami), run locally by
//   demo/whoami-host.ts. The production whoami is never called.
import { readFileSync, existsSync } from 'node:fs'
import { spawn, type ChildProcess } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'
import { Hono } from 'hono'
import { serve } from '@hono/node-server'
import { decodeJwt, decodeProtectedHeader, generateKeyPair, exportJWK } from 'jose'
import { createSignedFetch } from '@aauth/agent'
import { GrpcRegistryBackend } from '../packages/chain-read/src/index.js'
import { verifyConcordium } from '../packages/verify-concordium/src/index.js'

const HERE = dirname(fileURLToPath(import.meta.url))
const ROOT = join(HERE, '..')
const PORT = Number(process.env.DEMO_PORT ?? 4810)
const WHOAMI_PORT = Number(process.env.WHOAMI_PORT ?? 4811)
const WHOAMI = `http://127.0.0.1:${WHOAMI_PORT}`
const TIMEOUT_MS = 20_000

const TESTNET = {
  provider: 'https://aauth-testnet.agentcards.site',
  network: 'ccd:4221332d34e1694168c2a0c0b3fd0f27',
  grpc: 'grpc.testnet.concordium.com:20000',
  cis8: { index: 12801n, subindex: 0n },
  cis8004: { index: 12802n, subindex: 0n },
  explorer: 'https://testnet.ccdscan.io',
}
const MAINNET = {
  provider: 'https://aauth.agentcards.site',
  network: 'ccd:9dd9ca4d19e9393877d2c44b70f89acb',
  // Recorded by scripts/interop/mainnet-checks + scan (docs/INTEROP.md), 27 Nov 2026.
  coverage: { qualifying: 1576, liveBadges: 5492, at: '27 Nov 2026', source: 'docs/INTEROP.md (mainnet scan)' },
}

type AgentId = 'a1' | 'a4' | 'a2'
const AGENTS: Record<AgentId, { n: number; badge: string; label: string; hint?: { badge: string } }> = {
  a1: { n: 1, badge: '1533', label: 'Agent 1: key registered under the aauth:agent label' },
  a4: { n: 4, badge: '1546', label: 'Agent 4: an existing agentcards-style key (Solana label), no AAuth label', hint: { badge: '1546' } },
  a2: { n: 2, badge: '1534', label: 'Agent 2: badge revoked on chain' },
}

// ── Keys: loaded once, kept in this process only ──
const keys = new Map<AgentId, any>()
for (const id of Object.keys(AGENTS) as AgentId[]) {
  const f = join(ROOT, 'keys', 'test-agents', `agent-${AGENTS[id].n}.jwk`)
  if (!existsSync(f)) throw new Error(`missing key file for agent ${AGENTS[id].n} (keys/test-agents/)`)
  const jwk = JSON.parse(readFileSync(f, 'utf8'))
  if (jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519' || !jwk.d) throw new Error(`agent ${AGENTS[id].n}: not an Ed25519 private JWK`)
  jwk.alg = 'Ed25519'
  keys.set(id, jwk)
}
const SECRETS = new Set<string>([...keys.values()].map((k) => k.d))
const tokens = new Map<AgentId, string>() // full tokens: server memory only
const publicJwk = (id: AgentId) => {
  const { d, ...pub } = keys.get(id)
  return pub
}

// ── Guard: nothing secret leaves this process ──
function guard(body: unknown): string {
  const s = JSON.stringify(body, (_k, v) => (typeof v === 'bigint' ? v.toString() : v))
  for (const secret of [...SECRETS, ...tokens.values()]) {
    if (secret && s.includes(secret)) throw new Error('blocked: response would contain a private key or a full token')
  }
  return s
}
const short = (s: string, keep = 16) => (s.length <= keep * 2 + 3 ? s : `${s.slice(0, keep)}…${s.slice(-6)} [${s.length} chars]`)
const shortToken = (t: string) => {
  const [h, p, sig] = t.split('.')
  return `${h.slice(0, 12)}….${p.slice(0, 12)}….${(sig ?? '').slice(0, 8)}… [${t.length} chars, shortened]`
}
function redactHeaders(h: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(h)) {
    const key = k.toLowerCase()
    if (key === 'signature') out[key] = v.replace(/:([A-Za-z0-9+/=]{12})[A-Za-z0-9+/=]+:/, ':$1…:')
    else if (key === 'signature-key') out[key] = v.replace(/jwt="([^"]+)"/, (_m, t) => `jwt="${shortToken(t)}"`)
    else out[key] = v
  }
  return out
}

// ── Chain (testnet, read-only) ──
const chain = new GrpcRegistryBackend({ endpoint: TESTNET.grpc, tls: true, cis8: TESTNET.cis8, cis8004: TESTNET.cis8004, timeoutMs: 12_000 })
const hex = (u: Uint8Array) => Buffer.from(u).toString('hex')

// ── whoami (unmodified), as a local child process ──
const whoamiFetches: { t: number; url: string; status?: number; error?: string }[] = []
let whoamiReady = false
let whoami: ChildProcess | undefined
function startWhoami() {
  if (!existsSync(join(HERE, 'whoami', 'src', 'index.ts'))) {
    console.error('whoami checkout missing: run  git clone https://github.com/aauth-dev/whoami.git demo/whoami  (see demo/README.md)')
    return
  }
  whoami = spawn(process.execPath, ['--import', 'tsx', join(HERE, 'whoami-host.ts')], {
    cwd: ROOT,
    env: { ...process.env, WHOAMI_PORT: String(WHOAMI_PORT) },
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  let buf = ''
  whoami.stdout!.on('data', (d) => {
    buf += d.toString()
    let i: number
    while ((i = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, i).trim()
      buf = buf.slice(i + 1)
      if (line.startsWith('WHOAMI-READY')) {
        whoamiReady = true
        console.log(`whoami (unmodified reference resource) ready at ${WHOAMI}`)
      } else if (line.startsWith('WHOAMI-FETCH ')) {
        try {
          whoamiFetches.push(JSON.parse(line.slice(13)))
          if (whoamiFetches.length > 200) whoamiFetches.shift()
        } catch {}
      }
      // whoami's own request logs are not echoed: they could carry request headers.
    }
  })
  whoami.stderr!.on('data', (d) => {
    const s = d.toString()
    if (/error/i.test(s)) console.error('whoami: ' + s.split('\n')[0].slice(0, 200))
  })
  whoami.on('exit', (code) => {
    whoamiReady = false
    console.error(`whoami exited (${code})`)
  })
}

// ── Helpers ──
async function readJson(r: Response) {
  const text = await r.text()
  try {
    return JSON.parse(text)
  } catch {
    return text.slice(0, 500)
  }
}
function rateInfo(r: Response) {
  const ra = r.headers.get('retry-after')
  return r.status === 429 ? { rateLimited: true, retryAfterSeconds: ra ? Number(ra) : 60 } : {}
}

async function enrol(id: AgentId, provider = TESTNET.provider, signingKey = keys.get(id)) {
  let sent: any
  const f = createSignedFetch(async () => ({ signingKey, signatureKey: { type: 'hwk' } }), {
    signBody: true,
    onSigned: (s) => (sent = s),
  })
  const hint = AGENTS[id]?.hint
  const body = JSON.stringify({ nonce: `${Date.now()}-${Math.random().toString(36).slice(2)}`, ...(hint && provider === TESTNET.provider ? { hint } : {}) })
  const r = await f(`${provider}/.well-known/aauth/enroll`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body,
    signal: AbortSignal.timeout(TIMEOUT_MS),
  })
  const resBody = await readJson(r)
  return { r, resBody, sent }
}

// ── App ──
const app = new Hono()
app.use('*', async (c, next) => {
  const t = Date.now()
  await next()
  console.log(`${c.req.method} ${c.req.path} ${c.res.status} ${Date.now() - t}ms`) // path + status only
})
const ok = (c: any, body: unknown, status = 200) => c.body(guard(body), status, { 'content-type': 'application/json' })
const fail = (c: any, e: unknown) => {
  const err = e as Error
  const timeout = err.name === 'TimeoutError' || err.name === 'AbortError' || /timeout|deadline/i.test(err.message)
  return ok(c, { outcome: 'failed', error: timeout ? `timed out after ${TIMEOUT_MS / 1000}s (network slow?)` : err.message }, 200)
}
const agentParam = (c: any): AgentId => {
  const a = c.req.query('agent')
  if (a !== 'a1' && a !== 'a4') throw new Error('agent must be a1 or a4')
  return a
}

app.get('/', (c) => c.html(readFileSync(join(HERE, 'public', 'index.html'), 'utf8')))
app.get('/api/config', (c) =>
  ok(c, {
    testnet: TESTNET.provider,
    mainnet: MAINNET.provider,
    whoami: WHOAMI,
    whoamiReady,
    agents: Object.fromEntries(Object.entries(AGENTS).map(([k, v]) => [k, { label: v.label, badge: v.badge }])),
  }),
)

// Step 1: the agent, read live from testnet.
app.get('/api/agent', async (c) => {
  try {
    const id = agentParam(c)
    const a = AGENTS[id]
    const pub = publicJwk(id)
    const badge = await chain.agentOf!(BigInt(a.badge))
    if (!badge) return ok(c, { outcome: 'failed', error: `badge ${a.badge} not found on testnet` })
    const ref = badge.externalReference
    const key = ref && ref.kind === 'Cis8' ? ref.key : undefined
    const binding = key ? await chain.ownerOfKey(key) : null
    const keyMatches = key ? hex(key.public_key) === Buffer.from(pub.x, 'base64url').toString('hex') : false
    const pass = badge.status === 'Active' && binding?.status === 'Active' && binding.owner === badge.ownerAccount && keyMatches
    return ok(c, {
      outcome: pass ? 'passed' : 'failed',
      aauthName: `aauth:badge-${a.badge}@aauth-testnet.agentcards.site`,
      publicKey: { kty: pub.kty, crv: pub.crv, x: pub.x },
      badge: {
        id: a.badge,
        status: badge.status,
        owner: badge.ownerAccount,
        agentUri: badge.agentUri,
        linkedKey: key ? { label: key.namespace, keyType: key.key_type, publicKeyHex: hex(key.public_key), sameAsAgentKey: keyMatches } : null,
      },
      keyBinding: binding ? { status: binding.status, owner: binding.owner, sameOwnerAsBadge: binding.owner === badge.ownerAccount } : null,
      links: {
        badgeContract: `${TESTNET.explorer}/?dcount=1&dentity=contract&dcontractAddressIndex=12802&dcontractAddressSubindex=0`,
        owner: `${TESTNET.explorer}/?dcount=1&dentity=account&daddress=${badge.ownerAccount}`,
      },
      readFrom: `${TESTNET.grpc} (public testnet node), read-only`,
    })
  } catch (e) {
    return fail(c, e)
  }
})

// Step 2: enrol at the testnet provider.
app.post('/api/enrol', async (c) => {
  try {
    const id = agentParam(c)
    const { r, resBody, sent } = await enrol(id)
    if (r.status === 200 && resBody?.agent_token) {
      tokens.set(id, resBody.agent_token)
      resBody.agent_token = shortToken(resBody.agent_token)
    }
    return ok(c, {
      outcome: r.status === 200 ? 'passed' : r.status === 429 ? 'refused' : 'failed',
      request: sent ? { method: sent.method, url: sent.url, headers: redactHeaders(sent.headers), body: sent.body } : null,
      response: { status: r.status, body: resBody },
      ...rateInfo(r),
    })
  } catch (e) {
    return fail(c, e)
  }
})

// Step 3: the token, decoded (never sent whole).
const STANDARD = ['iss', 'dwk', 'sub', 'jti', 'iat', 'exp', 'cnf']
app.get('/api/token', (c) => {
  try {
    const id = agentParam(c)
    const t = tokens.get(id)
    if (!t) return ok(c, { outcome: 'failed', error: 'no token yet: run step 2 first' })
    const header = decodeProtectedHeader(t)
    const claims = decodeJwt(t) as Record<string, any>
    const standard: Record<string, unknown> = {}
    const extra: Record<string, unknown> = {}
    for (const [k, v] of Object.entries(claims)) (STANDARD.includes(k) ? standard : extra)[k] = v
    return ok(c, {
      outcome: 'passed',
      header,
      standard,
      extra,
      times: { issued: new Date(claims.iat * 1000).toISOString(), expires: new Date(claims.exp * 1000).toISOString() },
      signature: shortToken(t).split('….').pop(),
    })
  } catch (e) {
    return fail(c, e)
  }
})

// Step 4: call the local, unmodified whoami with the token.
app.post('/api/call', async (c) => {
  try {
    const id = agentParam(c)
    const t = tokens.get(id)
    if (!t) return ok(c, { outcome: 'failed', error: 'no token yet: run step 2 first' })
    if (!whoamiReady) return ok(c, { outcome: 'failed', error: 'local whoami is not running (see the server window)' })
    let sent: any
    const f = createSignedFetch(async () => ({ signingKey: keys.get(id), signatureKey: { type: 'jwt', jwt: t } }), { onSigned: (s) => (sent = s) })
    const start = Date.now()
    const r = await f(`${WHOAMI}/`, { method: 'GET', signal: AbortSignal.timeout(TIMEOUT_MS) })
    const body = await readJson(r)
    await new Promise((res) => setTimeout(res, 150)) // let the child's log lines arrive
    const fetched = whoamiFetches.filter((x) => x.t >= start - 50).map(({ url, status, error }) => ({ url, status, error }))
    return ok(c, {
      outcome: r.status === 200 ? 'passed' : 'failed',
      request: sent ? { method: sent.method, url: sent.url, headers: redactHeaders(sent.headers) } : null,
      response: { status: r.status, body },
      resourceFetched: fetched,
      resource: 'aauth-dev/whoami @ 85ec1e7, unmodified, no Concordium code, running on this PC',
    })
  } catch (e) {
    return fail(c, e)
  }
})

// Step 5: the optional extra check, on chain.
app.post('/api/verify', async (c) => {
  try {
    const id = agentParam(c)
    const t = tokens.get(id)
    if (!t) return ok(c, { outcome: 'failed', error: 'no token yet: run step 2 first' })
    const res = await verifyConcordium(t, {
      network: TESTNET.network,
      cis8004: TESTNET.cis8004,
      cis8: TESTNET.cis8,
      allowedNamespaces: '*',
      grpcEndpoint: TESTNET.grpc,
    } as any)
    return ok(c, { outcome: res.status === 'confirmed' ? 'passed' : res.status === 'refused' ? 'refused' : 'failed', result: res })
  } catch (e) {
    return fail(c, e)
  }
})

// Step 6: the revoked agent tries the same enrolment.
app.post('/api/revoked', async (c) => {
  try {
    const badge = await chain.agentOf!(BigInt(AGENTS.a2.badge)).catch(() => null)
    const { r, resBody, sent } = await enrol('a2')
    if (resBody?.agent_token) {
      tokens.set('a2', resBody.agent_token)
      resBody.agent_token = shortToken(resBody.agent_token)
    }
    return ok(c, {
      // Here a refusal is the expected, correct result.
      outcome: r.status === 403 ? 'refused' : r.status === 429 ? 'refused' : 'failed',
      expected: r.status === 403,
      badgeOnChain: badge ? { id: AGENTS.a2.badge, status: badge.status, owner: badge.ownerAccount } : { id: AGENTS.a2.badge, status: 'not readable' },
      request: sent ? { method: sent.method, url: sent.url, headers: redactHeaders(sent.headers), body: sent.body } : null,
      response: { status: r.status, body: resBody },
      ...rateInfo(r),
    })
  } catch (e) {
    return fail(c, e)
  }
})

// Mainnet panel: read-only. One signed request from a throwaway key shows which network the
// mainnet provider checks against (it refuses: the key is registered nowhere). No token, no transaction.
let mainnetCache: { at: number; body: any } | undefined
app.get('/api/mainnet', async (c) => {
  try {
    if (mainnetCache && Date.now() - mainnetCache.at < 5 * 60_000) return ok(c, mainnetCache.body)
    const meta = await readJson(await fetch(`${MAINNET.provider}/.well-known/aauth-agent.json`, { signal: AbortSignal.timeout(TIMEOUT_MS) }))
    const jwks = await readJson(await fetch(meta.jwks_uri, { signal: AbortSignal.timeout(TIMEOUT_MS) }))
    const { privateKey } = await generateKeyPair('EdDSA', { crv: 'Ed25519', extractable: true })
    const throwaway = { ...(await exportJWK(privateKey)), alg: 'Ed25519' }
    const { r, resBody } = await enrol('a1', MAINNET.provider, throwaway)
    const reported = typeof resBody?.detail === 'string' ? (resBody.detail.match(/ccd:[0-9a-f]{32}/) ?? [])[0] : undefined
    const body = {
      outcome: meta?.issuer === MAINNET.provider && Array.isArray(jwks?.keys) ? 'passed' : 'failed',
      metadata: meta,
      jwks,
      networkProbe: { what: 'a signed enrol from a fresh throwaway key (registered nowhere)', status: r.status, body: resBody, reportedNetwork: reported, isMainnet: reported === MAINNET.network },
      coverage: MAINNET.coverage,
      note: 'No mainnet token is shown: this demo holds no mainnet agent key.',
    }
    mainnetCache = { at: Date.now(), body }
    return ok(c, body)
  } catch (e) {
    return fail(c, e)
  }
})

app.onError((e, c) => c.json({ outcome: 'failed', error: e.message }, 500))

startWhoami()
const server = serve({ fetch: app.fetch, hostname: '127.0.0.1', port: PORT }, () => {
  console.log(`Demo running: open http://127.0.0.1:${PORT}   (Ctrl+C to stop)`)
})
const stop = () => {
  whoami?.kill()
  server.close()
  process.exit(0)
}
process.on('exit', () => whoami?.kill())
server.on('error', (e: any) => {
  console.error(e.code === 'EADDRINUSE' ? `Port ${PORT} is busy: is the demo already running? Close it first.` : e.message)
  whoami?.kill()
  process.exit(1)
})
process.on('SIGINT', stop)
process.on('SIGTERM', stop)
