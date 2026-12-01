// TESTNET ONLY. From our own test account, create ONE test agent whose Ed25519 key is bound in
// CIS-8 under a NON-aauth namespace, the way the Agent Registry links a Solana wallet key
// (namespace = Solana mainnet CAIP-2, key type ed25519, proof scheme solana-ed25519), and a live
// CIS-8004 badge linking that key. Used to prove the any-namespace rule (request 10, check a).
//
//   npx tsx scripts/testnet/setup-anyns-agent.ts keys/test-account/account.export.json keys/test-agents
//
// The private key goes to <out-dir>/agent-4.jwk (owner-only); only public data is printed.
import { readFileSync, writeFileSync, existsSync, mkdirSync } from 'node:fs'
// @ts-ignore — plain JS helper
import { writeSecretFile, restrictToOwner } from '../lib/secure-file.mjs'
import { join } from 'node:path'
import { createPrivateKey, sign as edSign } from 'node:crypto'
import { generateKeyPair, exportJWK } from 'jose'
import { ConcordiumGRPCNodeClient, credentials } from '@concordium/web-sdk/nodejs'
import {
  AccountAddress, AccountTransactionType, CcdAmount, ContractAddress, ContractName, Energy, EntrypointName, ReceiveName,
  TransactionExpiry, TransactionHash, buildBasicAccountSigner, serializeUpdateContractParameters, signTransaction,
} from '@concordium/web-sdk'
import { GrpcRegistryBackend } from '../../src/chain/grpc-backend.js'

const [accountFile, outDir] = process.argv.slice(2)
if (!accountFile || !outDir) throw new Error('usage: setup-anyns-agent.ts <account.export.json> <out-dir>')
const TESTNET_GENESIS = '4221332d34e1694168c2a0c0b3fd0f273809612cb13d000d5c2e00e85f50f796'
const CIS8 = { index: 12801n, subindex: 0n }
const CIS8004 = { index: 12802n, subindex: 0n }
const NAMESPACE = 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp' // Solana mainnet CAIP-2, as used by live registry badges
const KEY_TYPE = 'ed25519'
const SCHEME = 'solana-ed25519'

const acct = JSON.parse(readFileSync(accountFile, 'utf8')).value
const sender = AccountAddress.fromBase58(acct.address)
const signer = buildBasicAccountSigner(acct.accountKeys.keys[0].keys[0].signKey)
const client = new ConcordiumGRPCNodeClient('grpc.testnet.concordium.com', 20000, credentials.createSsl(), { timeout: 20000 })
if ((await client.getConsensusStatus()).genesisBlock.toString() !== TESTNET_GENESIS) throw new Error('not testnet')
mkdirSync(outDir, { recursive: true })
restrictToOwner(outDir, { dir: true })

async function schemaOf(addr: { index: bigint; subindex: bigint }) {
  const info = await client.getInstanceInfo(ContractAddress.create(addr.index, addr.subindex))
  return { name: ContractName.fromInitName(info.name).value, schema: ((await client.getEmbeddedSchema(info.sourceModule)) as any).buffer as ArrayBuffer }
}
const s8 = await schemaOf(CIS8)
const s8004 = await schemaOf(CIS8004)

const txs: { step: string; hash: string; outcome: string; energy?: string }[] = []

/** Simulate, then send a contract update from our test account and wait for finalization. Throws on reject. */
async function update(step: string, addr: { index: bigint; subindex: bigint }, c: { name: string; schema: ArrayBuffer }, ep: string, json: unknown) {
  const address = ContractAddress.create(addr.index, addr.subindex)
  const receiveName = ReceiveName.fromString(`${c.name}.${ep}`)
  const message = serializeUpdateContractParameters(ContractName.fromString(c.name), EntrypointName.fromString(ep), json, c.schema)
  const sim = await client.invokeContract({ contract: address, method: receiveName, parameter: message, invoker: sender })
  if (sim.tag !== 'success') throw new Error(`${step}: simulation rejected: ${JSON.stringify(sim, (_, v) => (typeof v === 'bigint' ? v.toString() : v)).slice(0, 400)}`)
  const maxEnergy = Energy.create(BigInt(sim.usedEnergy.value) + 1000n)
  const nonce = (await client.getNextAccountNonce(sender)).nonce
  const tx = {
    header: { sender, nonce, expiry: TransactionExpiry.futureMinutes(10) },
    type: AccountTransactionType.Update,
    payload: { amount: CcdAmount.zero(), address, receiveName, message, maxContractExecutionEnergy: maxEnergy },
  }
  const hash = await client.sendAccountTransaction(tx as any, await signTransaction(tx as any, signer))
  const res: any = await client.waitForTransactionFinalization(hash, 180_000)
  const s = res.summary
  const ok = s?.transactionType !== 'failed' && !s?.rejectReason
  txs.push({ step, hash: TransactionHash.toHexString(hash), outcome: ok ? 'success' : `rejected ${JSON.stringify(s?.rejectReason)}`, energy: String(s?.energyCost?.value ?? '') })
  console.log(`${step}: ${TransactionHash.toHexString(hash)} ${ok ? 'OK' : 'REJECTED ' + JSON.stringify(s?.rejectReason)}`)
  if (!ok) throw new Error(`${step} rejected`)
}

/** "CIS-8/v1/canonical" || serial(CanonicalPayload) — matches the deployed cisx contract. */
function canonicalBytes(owner: string, pk: Buffer): Buffer {
  const str = (s: string) => { const b = Buffer.from(s, 'utf8'); const l = Buffer.alloc(4); l.writeUInt32LE(b.length); return Buffer.concat([l, b]) }
  const vec = (b: Buffer) => { const l = Buffer.alloc(4); l.writeUInt32LE(b.length); return Buffer.concat([l, b]) }
  const u64 = (n: bigint) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(n); return b }
  return Buffer.concat([
    Buffer.from('CIS-8/v1/canonical', 'utf8'),
    Buffer.from(AccountAddress.fromBase58(owner).decodedAddress),
    u64(CIS8.index), u64(CIS8.subindex),
    Buffer.from(TESTNET_GENESIS, 'hex'),
    str(NAMESPACE),
    str(NAMESPACE), str(KEY_TYPE), vec(pk), // ExternalKeyId {namespace, key_type, public_key}
    str(SCHEME),
  ])
}

const keyJson = (pk: Buffer) => ({ namespace: NAMESPACE, key_type: KEY_TYPE, public_key: [...pk] })

const keyFile = join(outDir, 'agent-4.jwk')
if (existsSync(keyFile)) throw new Error(`${keyFile} exists — refusing to overwrite`)
const { privateKey } = await generateKeyPair('Ed25519', { extractable: true })
const jwk = { ...(await exportJWK(privateKey)), alg: 'Ed25519' }
writeSecretFile(keyFile, JSON.stringify(jwk))
const pk = Buffer.from(jwk.x!, 'base64url')
const sig = edSign(null, canonicalBytes(acct.address, pk), createPrivateKey({ key: jwk as any, format: 'jwk' }))
console.log(`agent-4 public key ${pk.toString('hex')} namespace ${NAMESPACE}`)
await update('agent-4 CIS-8 registerExternalKey', CIS8, s8, 'registerExternalKey', {
  external_key: keyJson(pk), proof: { scheme: SCHEME, signature: [...sig] }, metadata: [{ key: 'label', value: 'aauth-provider-test-agent-4-any-namespace' }],
})
await update('agent-4 CIS-8004 register', CIS8004, s8004, 'register', {
  agent_uri: { None: [] }, metadata_hash: { None: [] },
  external_reference: { Some: [{ contract_address: { index: Number(CIS8.index), subindex: Number(CIS8.subindex) }, kind: { Cis8: [keyJson(pk)] } }] },
  initial_metadata: [],
})
const be = new GrpcRegistryBackend({ endpoint: 'grpc.testnet.concordium.com:20000', tls: true, cis8: CIS8, cis8004: CIS8004 })
const ag = await be.agentByExternalReference({ namespace: NAMESPACE, key_type: KEY_TYPE, public_key: pk })
if (!ag) throw new Error('agent-4: no badge found after register')
const reg = JSON.parse(readFileSync(join(outDir, 'agents.json'), 'utf8'))
reg.agents.push({ n: 4, token_id: ag.tokenId.toString(), namespace: NAMESPACE, key_type: KEY_TYPE, proof_scheme: SCHEME, public_key_hex: pk.toString('hex'), x: jwk.x, state: 'live (non-aauth namespace)' })
reg.txs = [...(reg.txs ?? []), ...txs]
writeFileSync(join(outDir, 'agents.json'), JSON.stringify(reg, null, 2))
console.log(JSON.stringify({ agent: 4, token_id: ag.tokenId.toString(), status: ag.status, txs }, null, 2))
process.exit(0)
