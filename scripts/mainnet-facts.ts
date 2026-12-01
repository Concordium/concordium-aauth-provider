// Read-only: confirm mainnet facts from the chain itself (no transactions).
//   npx tsx scripts/mainnet-facts.ts [host:port]
import { ConcordiumGRPCNodeClient, credentials } from '@concordium/web-sdk/nodejs'
import { ContractAddress } from '@concordium/web-sdk'
const [host, port] = (process.argv[2] ?? 'grpc.mainnet.concordium.software:20000').split(':')
const client = new ConcordiumGRPCNodeClient(host, Number(port), credentials.createSsl(), { timeout: 15000 })
const cs = await client.getConsensusStatus()
const genesis = cs.genesisBlock.toString()
console.log(JSON.stringify({ node: `${host}:${port}`, genesisBlock: genesis, caip2: `ccd:${genesis.slice(0, 32)}`, bestBlockHeight: cs.bestBlockHeight.toString() }))
for (const [i, s] of [[10081n, 0n], [10082n, 0n]] as const) {
  const info: any = await client.getInstanceInfo(ContractAddress.create(i, s))
  console.log(JSON.stringify({ contract: `<${i},${s}>`, name: info.name.value ?? String(info.name), sourceModule: info.sourceModule.moduleRef ?? String(info.sourceModule), methods: (info.methods ?? []).map((m: any) => m.value ?? String(m)).slice(0, 40) }))
}
process.exit(0)
