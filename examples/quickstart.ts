// Quick start: get an AAuth agent token for your Concordium agent, and (optionally)
// call an AAuth resource with it, using the reference AAuth agent SDK.
//
//   npx tsx examples/quickstart.ts --key my-agent.jwk                          # testnet address
//   npx tsx examples/quickstart.ts --key my-agent.jwk --network mainnet
//   npx tsx examples/quickstart.ts --key my-agent.jwk --call https://whoami.aauth.dev/
//
// --key       your agent's Ed25519 PRIVATE key as a JWK file ({"kty":"OKP","crv":"Ed25519","x":…,"d":…}).
//             It is the Ed25519 key bound in CIS-8 (any namespace) and linked from your badge. It never leaves this process.
// --network   testnet (default) or mainnet. Or --provider <https://…> for any other provider.
// --badge     your badge (CIS-8004 token id). Needed when your key is registered under a CIS-8
//             namespace other than aauth:agent or the network's own; it is only a hint, checked on chain.
// --namespace optional: the CIS-8 namespace your key is registered under (also only a hint).
// --call      optional: one signed GET to this AAuth resource, carrying the token.
// --print-token  print the full token (otherwise it is shown redacted).
import { readFileSync } from 'node:fs'
import { createSignedFetch } from '@aauth/agent'

const PROVIDERS = { testnet: 'https://aauth-testnet.agentcards.site', mainnet: 'https://aauth.agentcards.site' } as const

function arg(name: string): string | undefined {
  const i = process.argv.indexOf(`--${name}`)
  return i > 0 ? process.argv[i + 1] : undefined
}
const keyFile = arg('key')
if (!keyFile) {
  console.error('usage: npx tsx examples/quickstart.ts --key <agent.jwk> [--network testnet|mainnet | --provider <url>] [--badge <id>] [--namespace <ns>] [--call <url>] [--print-token]')
  process.exit(2)
}
const network = (arg('network') ?? 'testnet') as keyof typeof PROVIDERS
const provider = arg('provider') ?? PROVIDERS[network]
if (!provider) throw new Error(`unknown --network ${network}`)
const call = arg('call')
const badge = arg('badge')
const namespace = arg('namespace')
const hint = { ...(badge ? { badge } : {}), ...(namespace ? { namespace } : {}) }
const printToken = process.argv.includes('--print-token')

const signingKey = JSON.parse(readFileSync(keyFile, 'utf8'))
if (signingKey.kty !== 'OKP' || signingKey.crv !== 'Ed25519' || !signingKey.d) throw new Error('--key must be an Ed25519 private JWK (kty OKP, crv Ed25519, with d)')
signingKey.alg = 'Ed25519'

// 1. Enrol: a POST signed with the agent's own key, conveyed as Signature-Key: sig=hwk (it has no token yet).
const enrolFetch = createSignedFetch(async () => ({ signingKey, signatureKey: { type: 'hwk' } }), { signBody: true })
const res = await enrolFetch(`${provider}/.well-known/aauth/enroll`, {
  method: 'POST',
  headers: { 'content-type': 'application/json' },
  // Vary the body (identical signatures are refused as replays). The optional hint says where to look on chain.
  body: JSON.stringify({ nonce: `${Date.now()}-${Math.random().toString(36).slice(2)}`, ...(Object.keys(hint).length ? { hint } : {}) }),
})
const body: any = await res.json().catch(() => ({}))
if (res.status !== 200) {
  console.error(JSON.stringify({ step: 'enrol', provider, status: res.status, body }, null, 2))
  console.error(res.status === 403 ? 'Not eligible: see docs/QUICKSTART.md, "Before your first token".' : '')
  process.exit(1)
}
const token: string = body.agent_token
console.log(JSON.stringify({ step: 'enrol', provider, status: 200, agent: body.agent, expires_in: body.expires_in, agent_token: printToken ? token : `${token.slice(0, 12)}…[${token.length} chars]` }, null, 2))

// 2. Optional: one call to an AAuth resource, signed with the same key, carrying the token (Signature-Key: sig=jwt).
if (call) {
  const callFetch = createSignedFetch(async () => ({ signingKey, signatureKey: { type: 'jwt', jwt: token } }))
  const r = await callFetch(call, { method: 'GET' })
  const text = await r.text()
  let out: unknown = text
  try {
    out = JSON.parse(text)
  } catch {}
  console.log(JSON.stringify({ step: 'call', url: call, status: r.status, body: out }, null, 2))
  process.exit(r.status === 200 ? 0 : 1)
}
process.exit(0)
