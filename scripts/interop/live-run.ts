// Live run against a deployed provider (default: https://aauth-testnet.agentcards.site, testnet; set PROVIDER).
// The stock AAuth agent SDK (@aauth/agent) enrols at the live URL; the resource is
// the unmodified reference whoami, either run locally or the production instance.
//
//   npx tsx scripts/interop/live-run.ts local      # B3, B4, B7: local whoami (wrangler dev on 127.0.0.1:80)
//   npx tsx scripts/interop/live-run.ts expired    # B4: the token saved by `local`, once it has expired
//   npx tsx scripts/interop/live-run.ts ratelimit  # B5: per-key (service) and per-address (nginx) limits
//   npx tsx scripts/interop/live-run.ts prod       # B6: ONE call to https://whoami.aauth.dev, no retry
//
// Agent keys come from keys/test-agents/ (gitignored, owner-only) and never leave this PC.
// Tokens are printed redacted. The one full token kept for the expiry check is written
// owner-only under keys/live/. Transcripts go to docs/interop-live-<mode>.json, redacted.
import { readFileSync, writeFileSync, existsSync, mkdirSync } from 'node:fs'
import { generateKeyPair, exportJWK, decodeJwt, decodeProtectedHeader } from 'jose'
import { createSignedFetch } from '@aauth/agent'
import { Agent, setGlobalDispatcher } from 'undici'
import { lookup as dnsLookup } from 'node:dns'
import { verifyConcordium } from '../../packages/verify-concordium/src/index.js'
// @ts-ignore — plain JS helper
import { writeSecretFile, restrictToOwner } from '../lib/secure-file.mjs'

const MODE = process.argv[2]
if (!['local', 'expired', 'ratelimit', 'prod'].includes(MODE)) {
  console.error('usage: live-run.ts local|expired|ratelimit|prod')
  process.exit(2)
}
// The testnet reference deployment by default; the test agents live on testnet.
const PROVIDER = process.env.PROVIDER ?? 'https://aauth-testnet.agentcards.site'
const PROVIDER_HOST = new URL(PROVIDER).host
const ENROLL = `${PROVIDER}/.well-known/aauth/enroll`
const WHOAMI = 'https://whoami.aauth.dev'
const WHOAMI_LOCAL_URL = 'http://whoami.aauth.dev' // local wrangler dev presents itself as whoami.aauth.dev
const TOKEN_FILE = `keys/live/agent-1-token.${PROVIDER_HOST}.jwt`

// Local modes only: map whoami.aauth.dev to 127.0.0.1 for this process (a process-scoped hosts entry).
// The prod mode installs no override, so it reaches the real whoami.aauth.dev.
if (MODE === 'local' || MODE === 'expired') {
  setGlobalDispatcher(
    new Agent({
      connect: {
        lookup: (host: string, opts: any, cb: any) =>
          host === 'whoami.aauth.dev' ? (opts?.all ? cb(null, [{ address: '127.0.0.1', family: 4 }]) : cb(null, '127.0.0.1', 4)) : dnsLookup(host, opts, cb),
      },
    }),
  )
}

const keyOf = (n: number) => JSON.parse(readFileSync(`keys/test-agents/agent-${n}.jwk`, 'utf8'))
const redact = (jwt: string) => (jwt ? `${jwt.slice(0, 12)}…[redacted ${jwt.length} chars]…${jwt.slice(-6)}` : jwt)
const redactHeaders = (h: Record<string, string>) =>
  Object.fromEntries(Object.entries(h).map(([k, v]) => [k, k === 'signature-key' ? v.replace(/jwt="([^"]+)"/, (_, t) => `jwt="${redact(t)}"`) : k === 'signature' ? v.slice(0, 18) + '…' : v]))

const transcript: any = { mode: MODE, provider: PROVIDER, at: new Date().toISOString(), steps: [] }
const step = (name: string, data: unknown) => {
  transcript.steps.push({ name, ...(data as object) })
  console.log(`\n### ${name}\n${JSON.stringify(data, (_, v) => (typeof v === 'bigint' ? v.toString() : v), 2)}`)
}
const save = () => {
  writeFileSync(`docs/interop-live-${MODE}.json`, JSON.stringify(transcript, (_, v) => (typeof v === 'bigint' ? v.toString() : v), 2))
  console.log(`\ntranscript (redacted) written to docs/interop-live-${MODE}.json`)
}

let nonce = 0
async function enrol(n: number, hint?: object) {
  let sent: any
  const f = createSignedFetch(async () => ({ signingKey: keyOf(n), signatureKey: { type: 'hwk' } }), { signBody: true, onSigned: (s) => (sent = s) })
  const res = await f(ENROLL, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ nonce: `${Date.now()}-${n}-${nonce++}`, ...(hint ? { hint } : {}) }) })
  const text = await res.text()
  let json: any = text
  try {
    json = JSON.parse(text)
  } catch {}
  return { status: res.status, json, retryAfter: res.headers.get('retry-after'), sent }
}

async function callWhoami(base: string, signingKey: any, token: string) {
  let sent: any
  const f = createSignedFetch(async () => ({ signingKey, signatureKey: { type: 'jwt', jwt: token } }), { onSigned: (s) => (sent = s) })
  const res = await f(`${base}/`, { method: 'GET' })
  const text = await res.text()
  let body: any = text
  try {
    body = JSON.parse(text)
  } catch {}
  return { status: res.status, body, signatureError: res.headers.get('signature-error'), sent }
}

const verifyCfg = { network: 'ccd:4221332d34e1694168c2a0c0b3fd0f27', cis8004: { index: 12802n, subindex: 0n }, cis8: { index: 12801n, subindex: 0n }, grpcEndpoint: 'grpc.testnet.concordium.com:20000', grpcTls: true }

if (MODE === 'local') {
  // B3: happy path, live provider → local unmodified whoami (which fetches our keys over the internet)
  const e1 = await enrol(1)
  if (e1.status !== 200) throw new Error(`agent-1 enrolment failed: ${e1.status} ${JSON.stringify(e1.json)}`)
  const token = e1.json.agent_token as string
  step('B3a. agent-1 enrols at the live provider (reference SDK, Signature-Key hwk)', {
    request: { method: 'POST', url: ENROLL, headers: redactHeaders(e1.sent.headers), body: e1.sent.body },
    response: { status: e1.status, body: { ...e1.json, agent_token: redact(token) } },
    token_header: decodeProtectedHeader(token),
    token_claims: decodeJwt(token),
  })
  const w1 = await callWhoami(WHOAMI_LOCAL_URL, keyOf(1), token)
  step('B3b. agent-1 calls the LOCAL unmodified whoami (Signature-Key jwt = live token)', {
    request: { method: 'GET', url: `${WHOAMI_LOCAL_URL}/ (mapped to 127.0.0.1 in this process)`, headers: redactHeaders(w1.sent.headers) },
    response: { status: w1.status, body: w1.body },
  })
  transcript.B3 = w1.status === 200 && w1.body?.sub === `aauth:badge-1533@${PROVIDER_HOST}` && w1.body?.iss === PROVIDER

  // Request 10: agent 4 — key bound under the Solana-mainnet namespace, NO aauth:agent registration.
  if (existsSync('keys/test-agents/agent-4.jwk')) {
    const e4 = await enrol(4, { badge: 1546 })
    const t4 = e4.json.agent_token as string
    step('R10a. agent-4 (CIS-8 namespace solana:5eykt…, no aauth:agent) enrols with a badge hint', {
      request: { method: 'POST', url: ENROLL, body: e4.sent?.body },
      response: { status: e4.status, body: e4.status === 200 ? { ...e4.json, agent_token: redact(t4) } : e4.json },
      token_claims: t4 ? decodeJwt(t4) : undefined,
    })
    if (e4.status === 200) {
      const w4 = await callWhoami(WHOAMI_LOCAL_URL, keyOf(4), t4)
      step('R10a. agent-4 calls the LOCAL unmodified whoami', { response: { status: w4.status, body: w4.body } })
      const v4 = await verifyConcordium(t4, verifyCfg)
      step('R10a. verify-concordium on agent-4 token (testnet)', { result: v4 })
      transcript.R10a = w4.status === 200 && w4.body?.sub === `aauth:badge-1546@${PROVIDER_HOST}` && v4.status === 'confirmed'
    }
    const none = await enrol(4)
    step('R10a. agent-4 without a hint', { status: none.status, body: none.json })
    const lie = await enrol(4, { badge: 1533 })
    step("R10c. agent-4 claiming agent-1's badge", { status: lie.status, body: lie.json })
    const secp = await enrol(4, { badge: 1537 })
    step('R10d. agent-4 naming a badge that links a secp256k1 key', { status: secp.status, body: secp.json })
  }

  // B4: negatives — provider refuses agents 2 and 3; local whoami rejects wrong key and tampered token
  for (const n of [2, 3]) {
    const e = await enrol(n)
    step(`B4. agent-${n} tries to enrol at the live provider`, { status: e.status, body: e.json })
  }
  const { privateKey } = await generateKeyPair('Ed25519', { extractable: true })
  const other = { ...(await exportJWK(privateKey)), alg: 'Ed25519' }
  const w6 = await callWhoami(WHOAMI_LOCAL_URL, other, token)
  step('B4. live token presented with a request signed by a different key (local whoami)', { status: w6.status, body: w6.body, signatureError: w6.signatureError })
  const [h, p, s] = token.split('.')
  const payload = JSON.parse(Buffer.from(p, 'base64url').toString())
  payload.sub = `aauth:badge-9999@${PROVIDER_HOST}`
  const tampered = `${h}.${Buffer.from(JSON.stringify(payload)).toString('base64url')}.${s}`
  const w7 = await callWhoami(WHOAMI_LOCAL_URL, keyOf(1), tampered)
  step('B4. tampered live token, sub changed, original signature (local whoami)', { status: w7.status, body: w7.body, signatureError: w7.signatureError })

  // B7: the optional helper confirms the live token on testnet
  const v = await verifyConcordium(token, verifyCfg)
  step('B7. verify-concordium on the live token (testnet)', { result: v })
  transcript.B7 = v.status === 'confirmed'

  // Keep this one token, owner-only, for the expiry check an hour from now.
  if (!existsSync('keys/live')) {
    mkdirSync('keys/live')
    restrictToOwner('keys/live', { dir: true })
  }
  if (!existsSync(TOKEN_FILE)) writeSecretFile(TOKEN_FILE, token)
  console.log(`\nB3=${transcript.B3} B7=${transcript.B7}; token kept owner-only at ${TOKEN_FILE} for the expiry check, exp=${new Date(decodeJwt(token).exp! * 1000).toISOString()}`)
}

if (MODE === 'expired') {
  const token = readFileSync(TOKEN_FILE, 'utf8').trim()
  const exp = decodeJwt(token).exp!
  if (exp * 1000 > Date.now()) throw new Error(`token has not expired yet (exp ${new Date(exp * 1000).toISOString()})`)
  const w = await callWhoami(WHOAMI_LOCAL_URL, keyOf(1), token)
  step('B4. expired live token (validly signed by the live provider, exp passed) — local whoami', { exp: new Date(exp * 1000).toISOString(), status: w.status, body: w.body, signatureError: w.signatureError })
}

if (MODE === 'ratelimit') {
  // Per key (service, 10/min): 11 signed enrolments of agent-1, 2.2 s apart so nginx's per-address limit (30/min) does not trigger.
  const perKey: any[] = []
  for (let i = 1; i <= 11; i++) {
    const e = await enrol(1)
    perKey.push({ i, status: e.status, retryAfter: e.retryAfter, body: e.status === 200 ? '(token, not shown)' : e.json })
    if (i < 11) await new Promise((r) => setTimeout(r, 2200))
  }
  step('B5a. per-key limit: 11 signed enrolments of agent-1 within ~25 s', { results: perKey })
  // Let nginx's bucket refill, then per address (nginx, 30/min burst 10): 14 quick unsigned POSTs.
  await new Promise((r) => setTimeout(r, 25_000))
  const perIp: any[] = []
  for (let i = 1; i <= 14; i++) {
    const res = await fetch(ENROLL, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' })
    const text = await res.text()
    perIp.push({ i, status: res.status, from: /<html/i.test(text) ? 'nginx' : 'service', sigError: res.headers.get('signature-error') })
  }
  step('B5b. per-address limit: 14 quick unsigned POSTs to /enroll', { results: perIp })
}

if (MODE === 'prod') {
  const e1 = await enrol(1)
  if (e1.status !== 200) throw new Error(`agent-1 enrolment failed: ${e1.status} ${JSON.stringify(e1.json)}`)
  const token = e1.json.agent_token as string
  step('B6a. agent-1 enrols at the live provider', { response: { status: e1.status, body: { ...e1.json, agent_token: redact(token) } } })
  // Exactly ONE request to the production whoami. No retry in this script.
  const w = await callWhoami(WHOAMI, keyOf(1), token)
  step('B6b. ONE signed call from agent-1 to the production whoami', {
    request: { method: 'GET', url: `${WHOAMI}/`, headers: redactHeaders(w.sent.headers) },
    response: { status: w.status, body: w.body, signatureError: w.signatureError },
  })
  transcript.B6 = w.status === 200
}

save()
process.exit(0)
