// Read-only: scan CIS-8004 agents on testnet (newest first) for ones whose
// external_reference is a CIS-8 Ed25519 key. Prints public data only.
//   npx tsx scripts/scan-ed25519-agents.ts [maxTokens]
import { ConcordiumGRPCNodeClient, credentials } from '@concordium/web-sdk/nodejs'
import { AccountAddress, ContractAddress, ContractName, EntrypointName, ReceiveName, deserializeReceiveReturnValue, serializeUpdateContractParameters } from '@concordium/web-sdk'

const client = new ConcordiumGRPCNodeClient('grpc.testnet.concordium.com', 20000, credentials.createSsl(), { timeout: 15000 })
const addr = ContractAddress.create(12802n, 0n)
const info = await client.getInstanceInfo(addr)
const schema = ((await client.getEmbeddedSchema(info.sourceModule)) as any).buffer as ArrayBuffer
const cn = ContractName.fromString('CIS-8004')
const ep = EntrypointName.fromString('agentOf')
const total = Number((await (await fetch('https://agent-registry-indexer.concordium.com/agents?network=testnet&limit=1')).json()).total)
const max = Number(process.argv[2] ?? 600)
const found: any[] = []
let scanned = 0
for (let id = total + 20; id >= Math.max(0, total + 20 - max) && found.length < 5; id--) {
  const hex = Buffer.from(new BigUint64Array([BigInt(id)]).buffer).toString('hex')
  await new Promise((r) => setTimeout(r, 250))
  let res: any
  try { res = await client.invokeContract({ contract: addr, method: ReceiveName.fromString('CIS-8004.agentOf'), parameter: serializeUpdateContractParameters(cn, ep, hex, schema), invoker: AccountAddress.fromBase58('3whdieGHx43KKRwQYbC5pAUdmWZ61B7yreNRU9i36MtdCvajR8') }) } catch (e: any) { console.log(JSON.stringify({ id, err: e.code ?? e.message })); await new Promise((r) => setTimeout(r, 5000)); continue }
  scanned++
  if (res.tag !== 'success' || !res.returnValue) continue
  const rv = res.returnValue.buffer as Uint8Array
  const out: any = deserializeReceiveReturnValue(rv.buffer.slice(rv.byteOffset, rv.byteOffset + rv.byteLength) as ArrayBuffer, schema, cn, ep)
  const a = out?.Some?.[0]
  const ref = a?.external_reference?.Some?.[0]
  const key = ref?.kind?.Cis8?.[0]
  if (key && key.key_type === 'ed25519') {
    found.push({ token_id: id, status: Object.keys(a.status)[0], owner: a.owner_account, namespace: key.namespace, key_type: key.key_type, public_key_hex: Buffer.from(key.public_key.map(Number)).toString('hex'), cis8: `${ref.contract_address.index},${ref.contract_address.subindex}` })
    console.log(JSON.stringify(found.at(-1)))
  }
}
console.log(JSON.stringify({ scanned, found: found.length, indexer_total: total }))
