// Read-only: record the decoded ownerOfKey / agentByExternalReference responses
// for our own testnet test agents (keys/test-agents/agents.json, public data) plus
// one random unbound key, into test/fixtures/testnet-recorded.json.
//   npx tsx scripts/record-fixtures.ts [keys/test-agents/agents.json]
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs'
import { randomBytes } from 'node:crypto'
import { GrpcRegistryBackend } from '../src/chain/grpc-backend.js'

const agentsFile = process.argv[2] ?? 'keys/test-agents/agents.json'
const { agents, owner, namespace } = JSON.parse(readFileSync(agentsFile, 'utf8'))
const LABELS: Record<number, string> = { 1: 'live', 2: 'revoked-badge', 3: 'revoked-binding' }
const be: any = new GrpcRegistryBackend({ endpoint: 'grpc.testnet.concordium.com:20000', tls: true, cis8: { index: 12801n, subindex: 0n }, cis8004: { index: 12802n, subindex: 0n } })
const { cis8, cis8004 } = await be.load()
const keyJson = (hex: string) => ({ namespace, key_type: 'ed25519', public_key: [...Buffer.from(hex, 'hex')] })
async function record(hex: string) {
  const k = keyJson(hex)
  return {
    ownerOfKey: await be.view(cis8, 'ownerOfKey', { external_key: k }),
    agentByExternalReference: await be.view(cis8004, 'agentByExternalReference', { contract_address: { index: 12801, subindex: 0 }, kind: { Cis8: [k] } }),
  }
}
const keys: Record<string, unknown> = {}
for (const a of agents) keys[a.public_key_hex] = { label: LABELS[a.n], token_id: a.token_id, ...(await record(a.public_key_hex)) }
const random = randomBytes(32).toString('hex')
keys[random] = { label: 'random', ...(await record(random)) }
const file = {
  recorded_at: new Date().toISOString(),
  network: 'ccd:4221332d34e1694168c2a0c0b3fd0f27',
  cis8: '12801,0',
  cis8004: '12802,0',
  namespace,
  key_type: 'ed25519',
  owner,
  note: 'Real testnet responses for this project\'s own test agents (scripts/testnet/setup-agents.ts): live, revoked-badge (CIS-8004 revoke), revoked-binding (CIS-8 revoke only); random = unbound key.',
  keys,
}
mkdirSync('test/fixtures', { recursive: true })
writeFileSync('test/fixtures/testnet-recorded.json', JSON.stringify(file, (_, v) => (typeof v === 'bigint' ? v.toString() : v), 2))
const status = (o: any) => (o?.Some?.[0]?.status ? Object.keys(o.Some[0].status)[0] : 'None')
for (const [k, v] of Object.entries<any>(keys)) console.log(v.label.padEnd(16), k.slice(0, 16), 'CIS-8:', status(v.ownerOfKey), '| CIS-8004:', status(v.agentByExternalReference))
process.exit(0)
