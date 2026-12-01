// Read-only: for revoked testnet agents, find former CIS-8 Ed25519 keys and read their CIS-8 status.
import { GrpcRegistryBackend } from '../src/chain/grpc-backend.js'
const be = new GrpcRegistryBackend({ endpoint: 'grpc.testnet.concordium.com:20000', tls: true, cis8: { index: 12801n, subindex: 0n }, cis8004: { index: 12802n, subindex: 0n } })
const ids: number[] = (await (await fetch('https://agent-registry-indexer.concordium.com/agents?network=testnet&status=Revoked&limit=300')).json()).agents.map((a: any) => a.token_id)
// agentOf via raw view to get external_reference (decodeAgent drops it), so reuse internals:
const anyBe: any = be
const { cis8004 } = await anyBe.load()
const out: any[] = []
for (const id of ids.reverse()) {
  await new Promise((r) => setTimeout(r, 250))
  let v: any
  try { v = await anyBe.view(cis8004, 'agentOf', Buffer.from(new BigUint64Array([BigInt(id)]).buffer).toString('hex')) } catch (e: any) { await new Promise((r) => setTimeout(r, 5000)); continue }
  const a = v?.Some?.[0]; const key = a?.external_reference?.Some?.[0]?.kind?.Cis8?.[0]
  if (!key || key.key_type !== 'ed25519') continue
  const pk = Uint8Array.from(key.public_key.map(Number))
  const b = await be.ownerOfKey({ namespace: key.namespace, key_type: key.key_type, public_key: pk })
  const r = { token_id: id, agent_status: Object.keys(a.status)[0], namespace: key.namespace, public_key_hex: Buffer.from(pk).toString('hex'), cis8: b ? b.status : 'none', cis8_owner: b?.owner ?? null, agent_owner: a.owner_account }
  out.push(r); console.log(JSON.stringify(r))
  if (out.length >= 6) break
}
console.log(JSON.stringify({ revoked_scanned: ids.length, ed25519_found: out.length }))
