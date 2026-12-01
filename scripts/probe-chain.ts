// Read-only probe: fetch the embedded schemas of the configured CIS-8 / CIS-8004
// instances and run a couple of views. No transactions.
//   CCD_GRPC=grpc.testnet.concordium.com:20000 npx tsx scripts/probe-chain.ts
import { ConcordiumGRPCNodeClient, credentials } from '@concordium/web-sdk/nodejs'
import { ContractAddress, ReceiveName, Parameter, AccountAddress, ContractName, EntrypointName, serializeUpdateContractParameters, deserializeReceiveReturnValue } from '@concordium/web-sdk'
import { randomBytes } from 'node:crypto'

const SV = Number(process.env.SV ?? 2)
const [host, port] = (process.env.CCD_GRPC ?? 'grpc.testnet.concordium.com:20000').split(':')
const client = new ConcordiumGRPCNodeClient(host, Number(port), credentials.createSsl(), { timeout: 15000 })

async function schemaFor(index: bigint) {
  const info = await client.getInstanceInfo(ContractAddress.create(index, 0n))
  const schema = await client.getEmbeddedSchema(info.sourceModule)
  return { name: ContractName.fromInitName(info.name).value, schema, methods: info.methods.map((m) => ReceiveName.toString(m)) }
}

const cis8 = await schemaFor(12801n)
const cis8004 = await schemaFor(12802n)
console.log('cis8', cis8.name, cis8.methods.filter((m) => /owner|key/i.test(m)))
console.log('cis8004', cis8004.name, cis8004.methods.filter((m) => /agent/i.test(m)))

async function view(index: bigint, c: { name: string; schema: unknown }, ep: string, json: unknown) {
  const param = serializeUpdateContractParameters(ContractName.fromString(c.name), EntrypointName.fromString(ep), json, (c.schema as any).buffer)
  const res = await client.invokeContract({
    contract: ContractAddress.create(index, 0n),
    method: ReceiveName.fromString(`${c.name}.${ep}`),
    parameter: param,
    invoker: AccountAddress.fromBase58('3whdieGHx43KKRwQYbC5pAUdmWZ61B7yreNRU9i36MtdCvajR8'),
  })
  if (res.tag !== 'success' || !res.returnValue) return { tag: res.tag, res }
  const raw = res.returnValue
  return { raw: Buffer.from(raw.buffer).toString('hex'), decoded: deserializeReceiveReturnValue(raw.buffer, (c.schema as any).buffer, ContractName.fromString(c.name), EntrypointName.fromString(ep)) }
}

const agent = await view(12802n, cis8004, 'agentOf', '2404000000000000')
console.log('agentOf 1060', JSON.stringify(agent, (_, v) => (typeof v === 'bigint' ? v.toString() : v)).slice(0, 1500))
const rnd = [...randomBytes(32)]
const owner = await view(12801n, cis8, 'ownerOfKey', { external_key: { namespace: 'aauth:agent', key_type: 'ed25519', public_key: rnd } })
console.log('ownerOfKey random', JSON.stringify(owner))
const ref = await view(12802n, cis8004, 'agentByExternalReference', { contract_address: { index: 12801, subindex: 0 }, kind: { Cis8: [{ namespace: 'aauth:agent', key_type: 'ed25519', public_key: rnd }] } })
console.log('agentByExternalReference random', JSON.stringify(ref))
