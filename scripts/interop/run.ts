// Phase 4 interop run: the stock AAuth reference agent SDK (@aauth/agent)
// enrols with our provider, then calls the reference whoami resource.
//
//   NODE_EXTRA_CA_CERTS=keys/tls/ca.pem npx tsx scripts/interop/run.ts
//
// Env: PROVIDER (default https://localhost), WHOAMI (default http://127.0.0.1:8787).
// Agent keys come from keys/test-agents/ (gitignored, owner-only). Tokens are
// printed redacted only. Writes a redacted transcript to docs/interop-run.json.
import { readFileSync, writeFileSync } from 'node:fs'
import { generateKeyPair, exportJWK, decodeJwt, decodeProtectedHeader } from 'jose'
import { createSignedFetch } from '@aauth/agent'
import { loadConfig } from '../../src/config.js'
import { loadKeySet } from '../../src/keys.js'
import { mintAgentToken } from '../../src/token.js'
import { GrpcRegistryBackend } from '../../src/chain/grpc-backend.js'
import bs58check from 'bs58check'

import { Agent, setGlobalDispatcher } from 'undici'
import { lookup as dnsLookup } from 'node:dns'

const PROVIDER = process.env.PROVIDER ?? 'https://localhost'
// whoami's own identity. The local `wrangler dev` worker sees every request as
// addressed to whoami.aauth.dev (its route in wrangler.toml), so the agent must
// address — and sign for — that authority. WHOAMI_LOCAL maps that one name to the
// local process, for this process only (a process-scoped "hosts entry").
const WHOAMI = process.env.WHOAMI ?? 'http://whoami.aauth.dev'
const WHOAMI_LOCAL = process.env.WHOAMI_LOCAL ?? '127.0.0.1'
const whoamiHost = new URL(WHOAMI).hostname
setGlobalDispatcher(
  new Agent({
    connect: {
      lookup: (host: string, opts: any, cb: any) =>
        host === whoamiHost ? (opts?.all ? cb(null, [{ address: WHOAMI_LOCAL, family: 4 }]) : cb(null, WHOAMI_LOCAL, 4)) : dnsLookup(host, opts, cb),
    },
  }),
)
const ENROLL = `${PROVIDER}/.well-known/aauth/enroll`
const agents = JSON.parse(readFileSync('keys/test-agents/agents.json', 'utf8')).agents
const keyOf = (n: number) => JSON.parse(readFileSync(`keys/test-agents/agent-${n}.jwk`, 'utf8'))

const redact = (jwt: string) => (jwt ? `${jwt.slice(0, 12)}…[redacted ${jwt.length} chars]…${jwt.slice(-6)}` : jwt)
const redactHeaders = (h: Record<string, string>) =>
  Object.fromEntries(Object.entries(h).map(([k, v]) => [k, k === 'signature-key' ? v.replace(/jwt="([^"]+)"/, (_, t) => `jwt="${redact(t)}"`) : k === 'signature' ? v.slice(0, 18) + '…' : v]))

const transcript: any = { provider: PROVIDER, whoami: WHOAMI, steps: [] }
const step = (name: string, data: unknown) => {
  transcript.steps.push({ name, ...(data as object) })
  console.log(`\n### ${name}\n${JSON.stringify(data, null, 2)}`)
}

/** Enrol with our provider using the reference SDK's signed fetch (hwk scheme, body signed). */
async function enrol(n: number) {
  let sent: any
  const f = createSignedFetch(async () => ({ signingKey: keyOf(n), signatureKey: { type: 'hwk' } }), { signBody: true, onSigned: (s) => (sent = s) })
  const res = await f(ENROLL, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ nonce: `${Date.now()}-${n}` }) })
  const json: any = await res.json()
  return { status: res.status, json, sent }
}

/** Call whoami with the reference SDK's signed fetch (jwt scheme carrying the agent token). */
async function callWhoami(signingKey: any, token: string) {
  let sent: any
  const f = createSignedFetch(async () => ({ signingKey, signatureKey: { type: 'jwt', jwt: token } }), { onSigned: (s) => (sent = s) })
  const res = await f(`${WHOAMI}/`, { method: 'GET' })
  const text = await res.text()
  let body: any = text
  try {
    body = JSON.parse(text)
  } catch {}
  return { status: res.status, body, signatureError: res.headers.get('signature-error'), sent }
}

// ── 1 + 4: happy path ──
const e1 = await enrol(1)
if (e1.status !== 200) throw new Error(`agent-1 enrolment failed: ${e1.status} ${JSON.stringify(e1.json)}`)
const token = e1.json.agent_token as string
step('1a. agent-1 enrols with our provider (reference SDK createSignedFetch, Signature-Key hwk)', {
  request: { method: 'POST', url: ENROLL, headers: redactHeaders(e1.sent.headers), body: e1.sent.body },
  response: { status: e1.status, body: { ...e1.json, agent_token: redact(token) } },
  token_header: decodeProtectedHeader(token),
  token_claims: decodeJwt(token),
})
const w1 = await callWhoami(keyOf(1), token)
step('1b. agent-1 calls whoami (reference SDK createSignedFetch, Signature-Key jwt = agent token)', {
  request: { method: 'GET', url: `${WHOAMI}/`, headers: redactHeaders(w1.sent.headers) },
  response: { status: w1.status, body: w1.body },
})
transcript.check1 = w1.status === 200 && w1.body?.sub === decodeJwt(token).sub
transcript.check4 = 'concordium' in decodeJwt(token) && w1.status === 200

// ── 5: revoked agents cannot get a token ──
for (const n of [2, 3]) {
  const e = await enrol(n)
  step(`5. agent-${n} tries to enrol`, { status: e.status, body: e.json })
}

// ── 6: agent-1's token, signed by a different key ──
const { privateKey: otherPriv } = await generateKeyPair('Ed25519', { extractable: true })
const other = { ...(await exportJWK(otherPriv)), alg: 'Ed25519' }
const w6 = await callWhoami(other, token)
step('6. agent-1 token presented with a request signed by a different key', { status: w6.status, body: w6.body, signatureError: w6.signatureError })

// ── 7a: tampered token (payload byte changed, signature kept) ──
const [h, p, s] = token.split('.')
const payload = JSON.parse(Buffer.from(p, 'base64url').toString())
payload.sub = 'aauth:badge-9999@localhost'
const tampered = `${h}.${Buffer.from(JSON.stringify(payload)).toString('base64url')}.${s}`
const w7a = await callWhoami(keyOf(1), tampered)
step('7a. tampered token (sub changed, original signature)', { status: w7a.status, body: w7a.body, signatureError: w7a.signatureError })

// ── 7b: expired token, correctly signed by our provider key ──
const cfg = loadConfig({ AAUTH_ISSUER: PROVIDER, AAUTH_SIGNING_KEY_FILE: 'keys/interop/provider.jwk' })
const keys = await loadKeySet(cfg.signingKeys)
const expired = await mintAgentToken(cfg, keys, {
  local: `badge-${agents[0].token_id}`,
  agentJwk: { kty: 'OKP', crv: 'Ed25519', x: keyOf(1).x },
  now: Math.floor(Date.now() / 1000) - 7200, // issued 2 h ago, expired 1 h ago
})
const w7b = await callWhoami(keyOf(1), expired)
step('7b. expired token (validly signed by our provider, exp 1 h in the past)', { status: w7b.status, body: w7b.body, signatureError: w7b.signatureError })

// ── 8: optional — confirm the badge on testnet with one read ──
const claim: any = decodeJwt(token).concordium
const short = claim.badge.split('/cis-2:')[1]
const raw = bs58check.decode(short) // 0x02 || uleb(index) || uleb(subindex) || token_id u64 LE
const tokenId = Buffer.from(raw.slice(raw.length - 8)).readBigUInt64LE(0)
const be = new GrpcRegistryBackend({ endpoint: 'grpc.testnet.concordium.com:20000', tls: true, cis8: { index: 12801n, subindex: 0n }, cis8004: { index: 12802n, subindex: 0n } })
const view = await be.agentOf(tokenId)
step('8. optional verifier step: one testnet read (CIS-8004 agentOf) for the badge in the concordium claim', {
  claim,
  decoded_token_id: tokenId.toString(),
  agentOf: view && { status: view.status, ownerAccount: view.ownerAccount },
  confirmed: view?.status === 'Active' && view?.ownerAccount === claim.owner,
})

writeFileSync('docs/interop-run.json', JSON.stringify(transcript, (_, v) => (typeof v === 'bigint' ? v.toString() : v), 2))
console.log(`\ncheck1=${transcript.check1} check4=${transcript.check4} — transcript (redacted) written to docs/interop-run.json`)
process.exit(0)
