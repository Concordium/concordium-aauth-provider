import { readFileSync } from 'node:fs'
import { AgentKeyLookup, GrpcRegistryBackend } from '../../src/chain/index.js'
const agents = JSON.parse(readFileSync('keys/test-agents/agents.json', 'utf8')).agents
const be: any = new GrpcRegistryBackend({ endpoint: 'grpc.testnet.concordium.com:20000', tls: true, cis8: { index: 12801n, subindex: 0n }, cis8004: { index: 12802n, subindex: 0n } })
const lookup = new AgentKeyLookup({ backend: be, network: 'ccd:4221332d34e1694168c2a0c0b3fd0f27', cis8004: { index: 12802n, subindex: 0n }, namespace: 'aauth:agent', keyType: 'ed25519' })
for (const a of agents) {
  const pk = Buffer.from(a.public_key_hex, 'hex')
  const key = { namespace: 'aauth:agent', key_type: 'ed25519', public_key: pk }
  const r = await lookup.lookup(new Uint8Array(pk))
  const raw8 = await be.ownerOfKey(key); const raw8004 = await be.agentByExternalReference(key)
  const ag = await be.agentOf(BigInt(a.token_id))
  console.log(`agent-${a.n} lookup: ${JSON.stringify(r)}`)
  console.log(`  raw CIS-8 ownerOfKey: ${raw8 ? JSON.stringify(raw8) : 'None'}`)
  console.log(`  raw CIS-8004 agentByExternalReference: ${raw8004 ? 'Some(status ' + raw8004.status + ')' : 'None'}; agentOf(${a.token_id}) status: ${ag?.status}`)
}
