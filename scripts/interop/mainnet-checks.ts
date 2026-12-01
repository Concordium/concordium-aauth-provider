// Live checks against the MAINNET reference deployment that need no mainnet agent.
// Read-only on chain; sends no transactions.
//   npx tsx scripts/interop/mainnet-checks.ts
import { readFileSync, writeFileSync } from 'node:fs'
import { generateKeyPair, exportJWK } from 'jose'
import { createSignedFetch } from '@aauth/agent'

const PROVIDER = process.env.PROVIDER ?? 'https://aauth.agentcards.site'
const ENROLL = `${PROVIDER}/.well-known/aauth/enroll`
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms))
const out: any = { provider: PROVIDER, at: new Date().toISOString(), steps: [] }
const step = (name: string, data: unknown) => {
  out.steps.push({ name, ...(data as object) })
  console.log(`\n### ${name}\n${JSON.stringify(data, null, 2)}`)
}
let n = 0
async function enrol(signingKey: any) {
  const f = createSignedFetch(async () => ({ signingKey, signatureKey: { type: 'hwk' } }), { signBody: true })
  const r = await f(ENROLL, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ nonce: `${Date.now()}-${++n}` }) })
  const text = await r.text()
  let body: any = text
  try {
    body = JSON.parse(text)
  } catch {}
  return { status: r.status, body: r.status === 200 ? '(token, not shown)' : body, retryAfter: r.headers.get('retry-after'), signatureError: r.headers.get('signature-error') }
}

// 1. Unsigned request → 401
const u = await fetch(ENROLL, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' })
step('C3. unsigned POST to /enroll', { status: u.status, signatureError: u.headers.get('signature-error'), body: await u.text() })

// 2. Signed request from a key nobody registered → 403 not_bound
const { privateKey } = await generateKeyPair('Ed25519', { extractable: true })
const stranger = { ...(await exportJWK(privateKey)), alg: 'Ed25519' }
step('C3. signed request from a fresh, unregistered key', await enrol(stranger))

// 3. Agent 1's TESTNET key on mainnet → 403 not_bound
const agent1 = { ...JSON.parse(readFileSync('keys/test-agents/agent-1.jwk', 'utf8')), alg: 'Ed25519' }
step("C3. Agent 1's testnet key at the mainnet address", await enrol(agent1))

// 4. Per-key limit (service, 10/min): 9 more from the stranger key, 2.2 s apart → 10th and 11th refused 429
await sleep(2200)
const perKey: any[] = []
for (let i = 2; i <= 11; i++) {
  const r = await enrol(stranger)
  perKey.push({ i, status: r.status, retryAfter: r.retryAfter, error: (r.body as any)?.error })
  if (i < 11) await sleep(2200)
}
step('C3. per-key limit: enrolments 2–11 from the same unregistered key within a minute', { results: perKey })

// 5. Per-address limit (nginx, 30/min burst 10): after the bucket refills, 14 quick unsigned POSTs
await sleep(25_000)
const perIp: any[] = []
for (let i = 1; i <= 14; i++) {
  const r = await fetch(ENROLL, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' })
  const t = await r.text()
  perIp.push({ i, status: r.status, from: /<html/i.test(t) ? 'nginx' : 'service' })
}
step('C3. per-address limit: 14 quick unsigned POSTs', { results: perIp })

writeFileSync('docs/interop-live-mainnet-checks.json', JSON.stringify(out, null, 2))
console.log('\ntranscript written to docs/interop-live-mainnet-checks.json')
process.exit(0)
