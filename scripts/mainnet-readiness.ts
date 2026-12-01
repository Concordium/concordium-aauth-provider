// Read-only: how many live CIS-8004 badges exist on a network, and how many would the
// provider accept today (an Ed25519 key bound in CIS-8 under namespace aauth:agent,
// Active, same owner, and linked from the badge). Counts only — no owners or keys printed.
//
//   npx tsx scripts/mainnet-readiness.ts [mainnet|testnet] [out.json]
import { writeFileSync } from 'node:fs'
import { decodeAgent } from '../packages/chain-read/src/index.js'
import { ConcordiumGRPCNodeClient, credentials } from '@concordium/web-sdk/nodejs'
import { ContractAddress, ContractName, EntrypointName, ReceiveName, deserializeReceiveReturnValue, serializeUpdateContractParameters } from '@concordium/web-sdk'

const NETS = {
  mainnet: { host: 'grpc.mainnet.concordium.software', cis8: 10081n, cis8004: 10082n },
  testnet: { host: 'grpc.testnet.concordium.com', cis8: 12801n, cis8004: 12802n },
} as const
const netName = (process.argv[2] ?? 'mainnet') as keyof typeof NETS
const out = process.argv[3]
const net = NETS[netName]
const client = new ConcordiumGRPCNodeClient(net.host, 20000, credentials.createSsl(), { timeout: 15000 })
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms))

async function contract(index: bigint) {
  const address = ContractAddress.create(index, 0n)
  const info = await client.getInstanceInfo(address)
  const schema = ((await client.getEmbeddedSchema(info.sourceModule)) as any).buffer as ArrayBuffer
  return { address, name: ContractName.fromInitName(info.name).value, schema }
}
const C8004 = await contract(net.cis8004)
const C8 = await contract(net.cis8)

async function view(c: Awaited<ReturnType<typeof contract>>, entrypoint: string, param: unknown): Promise<any> {
  const cn = ContractName.fromString(c.name)
  const ep = EntrypointName.fromString(entrypoint)
  for (let attempt = 0; ; attempt++) {
    try {
      const res: any = await client.invokeContract({ contract: c.address, method: ReceiveName.fromString(`${c.name}.${entrypoint}`), parameter: serializeUpdateContractParameters(cn, ep, param, c.schema) })
      if (res.tag !== 'success' || !res.returnValue) return { __failed: res.tag }
      const rv = res.returnValue.buffer as Uint8Array
      return deserializeReceiveReturnValue(rv.buffer.slice(rv.byteOffset, rv.byteOffset + rv.byteLength) as ArrayBuffer, c.schema, cn, ep)
    } catch (e) {
      if (attempt >= 4) throw e
      await sleep(3000 * (attempt + 1)) // public node throttles bursts
    }
  }
}

const tally = {
  network: netName,
  scanned_ids: 0,
  badges: { Active: 0, Revoked: 0, other: 0 },
  active_with_external_reference: { none: 0, cis8: 0, other_kind: 0 },
  active_cis8_keys_by_namespace_and_type: {} as Record<string, number>,
  aauth_agent_ed25519: { linked_from_active_badge: 0, binding_active_same_owner_and_reverse_link: 0, rejected: {} as Record<string, number> },
  // Request 10 rule: ANY namespace, Ed25519, binding Active + same owner + the badge's own link.
  any_namespace_ed25519: { linked_from_active_badge: 0, accepted: 0, accepted_by_namespace: {} as Record<string, number>, proof_schemes: {} as Record<string, number>, rejected: {} as Record<string, number> },
  non_ed25519_links_refused_as_unsupported_key_type: 0,
  view_failures: 0,
  started_at: new Date().toISOString(),
  finished_at: '',
}
const total = Number((await (await fetch(`https://agent-registry-indexer.concordium.com/agents?network=${netName}&limit=1`)).json()).total)
let emptyRun = 0
for (let id = 0; emptyRun < 25; id++) {
  await sleep(120)
  const v = await view(C8004, 'agentOf', Buffer.from(new BigUint64Array([BigInt(id)]).buffer).toString('hex'))
  tally.scanned_ids++
  if (v?.__failed) {
    tally.view_failures++
    continue
  }
  const a = v?.Some?.[0]
  if (!a) {
    if (id > total) emptyRun++
    continue
  }
  emptyRun = 0
  const status = Object.keys(a.status ?? {})[0]
  if (status === 'Active') tally.badges.Active++
  else if (status === 'Revoked') tally.badges.Revoked++
  else tally.badges.other++
  if (status !== 'Active') continue
  const ref = a.external_reference?.Some?.[0]
  if (!ref) {
    tally.active_with_external_reference.none++
    continue
  }
  const key = ref.kind?.Cis8?.[0]
  if (!key) {
    tally.active_with_external_reference.other_kind++
    continue
  }
  tally.active_with_external_reference.cis8++
  const k = `${key.namespace} | ${key.key_type}`
  tally.active_cis8_keys_by_namespace_and_type[k] = (tally.active_cis8_keys_by_namespace_and_type[k] ?? 0) + 1
  if (key.key_type !== 'ed25519') tally.non_ed25519_links_refused_as_unsupported_key_type++
  else {
    const t = tally.any_namespace_ed25519
    t.linked_from_active_badge++
    const ext = { namespace: key.namespace, key_type: key.key_type, public_key: key.public_key.map(Number) }
    const b = (await view(C8, 'ownerOfKey', { external_key: ext }))?.Some?.[0]
    const backView = await view(C8004, 'agentByExternalReference', { contract_address: { index: Number(net.cis8), subindex: 0 }, kind: { Cis8: [ext] } })
    const backOk = decodeAgent(backView)?.tokenId === BigInt(id)
    if (b) t.proof_schemes[String(b.proof_scheme)] = (t.proof_schemes[String(b.proof_scheme)] ?? 0) + 1
    const reason = !b ? 'not_bound' : Object.keys(b.status)[0] !== 'Active' ? 'cis8_revoked' : b.owner !== a.owner_account ? 'owner_mismatch' : !backOk ? 'no_reverse_link' : 'ok'
    if (reason === 'ok') {
      t.accepted++
      t.accepted_by_namespace[key.namespace] = (t.accepted_by_namespace[key.namespace] ?? 0) + 1
    } else t.rejected[reason] = (t.rejected[reason] ?? 0) + 1
  }
  if (key.namespace === 'aauth:agent' && key.key_type === 'ed25519') {
    tally.aauth_agent_ed25519.linked_from_active_badge++
    const ext = { namespace: key.namespace, key_type: key.key_type, public_key: key.public_key.map(Number) }
    const b = (await view(C8, 'ownerOfKey', { external_key: ext }))?.Some?.[0]
    const backView = await view(C8004, 'agentByExternalReference', { contract_address: { index: Number(net.cis8), subindex: 0 }, kind: { Cis8: [ext] } })
    const backOk = decodeAgent(backView)?.tokenId === BigInt(id)
    const reason = !b ? 'not_bound' : Object.keys(b.status)[0] !== 'Active' ? 'cis8_revoked' : b.owner !== a.owner_account ? 'owner_mismatch' : !backOk ? 'no_reverse_link' : 'ok'
    if (reason === 'ok') tally.aauth_agent_ed25519.binding_active_same_owner_and_reverse_link++
    else tally.aauth_agent_ed25519.rejected[reason] = (tally.aauth_agent_ed25519.rejected[reason] ?? 0) + 1
  }
  if (tally.scanned_ids % 500 === 0) console.log(JSON.stringify({ progress: id, active: tally.badges.Active }))
}
tally.finished_at = new Date().toISOString()
console.log(JSON.stringify({ ...tally, indexer_total: total }, null, 2))
if (out) writeFileSync(out, JSON.stringify({ ...tally, indexer_total: total }, null, 2))
process.exit(0)
