// Read-only: run the provider's own lookup, with the DEPLOYED mainnet configuration (any CIS-8
// namespace), for one real, public mainnet badge whose external reference is a CIS-8 Ed25519 key.
// The badge number is passed as the hint, exactly as that agent would send it. Prints no owner.
import { ConcordiumGRPCNodeClient, credentials } from '@concordium/web-sdk/nodejs'
import { ContractAddress, ContractName, EntrypointName, ReceiveName, deserializeReceiveReturnValue, serializeUpdateContractParameters } from '@concordium/web-sdk'
import { GrpcRegistryBackend } from '../packages/chain-read/src/index.js'
import { lookupFromConfig } from '../src/chain/index.js'
import { CCD_MAINNET_CAIP2, loadConfig } from '../src/config.js'

const client = new ConcordiumGRPCNodeClient('grpc.mainnet.concordium.software', 20000, credentials.createSsl(), { timeout: 15000 })
const addr = ContractAddress.create(10082n, 0n)
const info = await client.getInstanceInfo(addr)
const schema = ((await client.getEmbeddedSchema(info.sourceModule)) as any).buffer as ArrayBuffer
const cn = ContractName.fromString('CIS-8004')
const ep = EntrypointName.fromString('agentOf')
let pick: { id: number; namespace: string; pk: Uint8Array } | undefined
for (let id = 0; id < 400 && !pick; id++) {
  const r: any = await client.invokeContract({ contract: addr, method: ReceiveName.fromString('CIS-8004.agentOf'), parameter: serializeUpdateContractParameters(cn, ep, Buffer.from(new BigUint64Array([BigInt(id)]).buffer).toString('hex'), schema) })
  if (r.tag !== 'success') continue
  const rv = r.returnValue.buffer as Uint8Array
  const a: any = (deserializeReceiveReturnValue(rv.buffer.slice(rv.byteOffset, rv.byteOffset + rv.byteLength) as ArrayBuffer, schema, cn, ep) as any)?.Some?.[0]
  const k = a?.external_reference?.Some?.[0]?.kind?.Cis8?.[0]
  if (a && Object.keys(a.status)[0] === 'Active' && k?.key_type === 'ed25519') pick = { id, namespace: k.namespace, pk: new Uint8Array(k.public_key.map(Number)) }
  await new Promise((r) => setTimeout(r, 120))
}
if (!pick) throw new Error('no live badge with an Ed25519 CIS-8 key in the first 400')
const backend = new GrpcRegistryBackend({ endpoint: 'grpc.mainnet.concordium.software:20000', tls: true, cis8: { index: 10081n, subindex: 0n }, cis8004: { index: 10082n, subindex: 0n } })
void backend
const cfg = loadConfig({ AAUTH_ISSUER: 'https://aauth.agentcards.site', AAUTH_SIGNING_KEY: JSON.stringify({ kty: 'OKP', crv: 'Ed25519', x: 'AA', d: 'AA' }), CCD_NETWORK: CCD_MAINNET_CAIP2, CCD_ALLOW_MAINNET: 'yes', CCD_GRPC_ENDPOINT: 'grpc.mainnet.concordium.software:20000', CCD_CIS8_CONTRACT: '10081,0', CCD_CIS8004_CONTRACT: '10082,0' })
const lookup = lookupFromConfig(cfg)
const net = await lookup.checkNetwork()
const r: any = await lookup.lookup(pick.pk, { badge: BigInt(pick.id) })
const noHint: any = await lookup.lookup(pick.pk)
console.log(JSON.stringify({ network_check: net, badge_token_id: pick.id, key_namespace: pick.namespace, with_badge_hint: { allowed: r.allowed, reason: r.reason, badgeTokenId: r.badgeTokenId, cis8Namespace: r.cis8Namespace, badgeTokenAddress: r.badgeTokenAddress }, without_hint: { allowed: noHint.allowed, reason: noHint.reason } }, null, 2))
process.exit(0)
