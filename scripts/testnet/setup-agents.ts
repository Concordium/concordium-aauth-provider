// TESTNET ONLY. From our own test account, create three AAuth test agents on the
// existing testnet registries, then put them in the three states we test:
//   agent-1: CIS-8 bound + CIS-8004 badge live          → allowed
//   agent-2: bound + badge, then badge revoked (CIS-8004 revoke)
//   agent-3: bound + badge, then CIS-8 binding revoked (badge left live)
//
//   npx tsx scripts/testnet/setup-agents.ts keys/test-account/account.export.json keys/test-agents
//
// Agent private keys go to <out-dir>/agent-N.jwk (owner-only). Only public keys,
// addresses and transaction hashes are printed. Results → <out-dir>/agents.json
// (public data only).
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
if (!accountFile || !outDir) throw new Error('usage: setup-agents.ts <account.export.json> <out-dir>')
const TESTNET_GENESIS = '4221332d34e1694168c2a0c0b3fd0f273809612cb13d000d5c2e00e85f50f796'
const CIS8 = { index: 12801n, subindex: 0n }
const CIS8004 = { index: 12802n, subindex: 0n }
const NAMESPACE = 'aauth:agent'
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

const agents: any[] = []
for (const n of [1, 2, 3]) {
  const keyFile = join(outDir, `agent-${n}.jwk`)
  if (existsSync(keyFile)) throw new Error(`${keyFile} exists — refusing to overwrite`)
  const { privateKey } = await generateKeyPair('Ed25519', { extractable: true })
  const jwk = { ...(await exportJWK(privateKey)), alg: 'Ed25519' }
  writeSecretFile(keyFile, JSON.stringify(jwk))
  const pk = Buffer.from(jwk.x!, 'base64url')
  const sig = edSign(null, canonicalBytes(acct.address, pk), createPrivateKey({ key: jwk as any, format: 'jwk' }))
  console.log(`agent-${n} public key ${pk.toString('hex')}`)
  await update(`agent-${n} CIS-8 registerExternalKey`, CIS8, s8, 'registerExternalKey', {
    external_key: keyJson(pk), proof: { scheme: SCHEME, signature: [...sig] }, metadata: [{ key: 'label', value: `aauth-provider-test-agent-${n}` }],
  })
  await update(`agent-${n} CIS-8004 register`, CIS8004, s8004, 'register', {
    agent_uri: { None: [] }, metadata_hash: { None: [] },
    external_reference: { Some: [{ contract_address: { index: Number(CIS8.index), subindex: Number(CIS8.subindex) }, kind: { Cis8: [keyJson(pk)] } }] },
    initial_metadata: [],
  })
  agents.push({ n, public_key_hex: pk.toString('hex'), x: jwk.x })
}

// Resolve token ids from chain (agentByExternalReference) before revoking.
const be = new GrpcRegistryBackend({ endpoint: 'grpc.testnet.concordium.com:20000', tls: true, cis8: CIS8, cis8004: CIS8004 })
for (const a of agents) {
  const ag = await be.agentByExternalReference({ namespace: NAMESPACE, key_type: KEY_TYPE, public_key: Buffer.from(a.public_key_hex, 'hex') })
  if (!ag) throw new Error(`agent-${a.n}: no badge found after register`)
  a.token_id = ag.tokenId.toString()
  console.log(`agent-${a.n} badge token ${a.token_id}`)
}

const a2 = agents[1]
await update('agent-2 CIS-8004 revoke (badge)', CIS8004, s8004, 'revoke', {
  token_id: Buffer.from(new BigUint64Array([BigInt(a2.token_id)]).buffer).toString('hex'),
  reason: { Some: ['aauth provider test: revoked badge'] },
})
const a3 = agents[2]
await update('agent-3 CIS-8 revoke (binding only)', CIS8, s8, 'revoke', { identifier: keyJson(Buffer.from(a3.public_key_hex, 'hex')) })

writeFileSync(join(outDir, 'agents.json'), JSON.stringify({ network: 'testnet', owner: acct.address, namespace: NAMESPACE, cis8: '12801,0', cis8004: '12802,0', agents, txs }, null, 2))
console.log(`wrote ${join(outDir, 'agents.json')} (public data only)`)
process.exit(0)
