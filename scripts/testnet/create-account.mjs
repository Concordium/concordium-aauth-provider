// TESTNET ONLY. Create one fresh Concordium testnet identity (test IDP, index 0,
// no KYC) and one account from it, then request the testnet faucet drop.
//
//   node scripts/testnet/create-account.mjs keys/test-account
//
// Secrets (seed, identity object, account signing key) are written to the given
// folder with owner-only permissions and never printed. Only the account address
// and public facts are printed.
import { existsSync, mkdirSync } from 'node:fs'
import { writeSecretFile, restrictToOwner } from '../lib/secure-file.mjs'
import { join } from 'node:path'
import { randomBytes } from 'node:crypto'
import * as web from '@concordium/web-sdk'
import * as node from '@concordium/web-sdk/nodejs'

const OUT_DIR = process.argv[2]
if (!OUT_DIR) throw new Error('usage: create-account.mjs <out-dir>')
const NET = 'Testnet'
const ISSUANCE = 'https://id-service.testnet.concordium.com/api/v1/identity'
const TESTNET_GENESIS = '4221332d34e1694168c2a0c0b3fd0f273809612cb13d000d5c2e00e85f50f796'
const ID_FILE = join(OUT_DIR, 'identity.json')
const ACC_FILE = join(OUT_DIR, 'account.export.json')
if (existsSync(ID_FILE) || existsSync(ACC_FILE)) throw new Error(`${OUT_DIR} already holds an identity/account — refusing to overwrite`)
mkdirSync(OUT_DIR, { recursive: true })
restrictToOwner(OUT_DIR, { dir: true })
const writeSecret = (p, obj) => writeSecretFile(p, JSON.stringify(obj, null, 2))

const client = new node.ConcordiumGRPCNodeClient('grpc.testnet.concordium.com', 20000, node.credentials.createSsl(), { timeout: 20000 })
const genesis = (await client.getConsensusStatus()).genesisBlock.toString()
if (genesis !== TESTNET_GENESIS) throw new Error(`not testnet (genesis ${genesis})`)

const [global, idps, ars] = await Promise.all([
  client.getCryptographicParameters(),
  (async () => { const o = []; for await (const p of client.getIdentityProviders()) o.push(p); return o })(),
  (async () => { const o = []; for await (const a of client.getAnonymityRevokers()) o.push(a); return o })(),
])
const ipInfo = idps.find((p) => p.ipIdentity === 0)
if (!ipInfo) throw new Error('testnet IDP 0 not found')
console.log(`identity provider: ${ipInfo.ipDescription?.name ?? 'ip 0'} (ipIdentity 0)`)
const arsInfos = Object.fromEntries(ars.map((a) => [a.arIdentity, a]))
const arThreshold = Math.min(2, ars.length)

const seedHex = randomBytes(64).toString('hex')
const identityIndex = 0
const request = web.createIdentityRequest({ ipInfo, globalContext: global, arsInfos, arThreshold, seed: seedHex, net: NET, identityIndex })

// --- identity issuance (the testnet IDP's own test attribute form) ---
const started = await fetch(`${ISSUANCE}?scope=identity&response_type=code&redirect_uri=ConcordiumRedirectToken&state=${encodeURIComponent(JSON.stringify({ idObjectRequest: request }))}`, { redirect: 'manual' })
const formUrl = started.headers.get('location')
if (!formUrl) throw new Error(`issuance did not redirect (${started.status})`)
const html = await (await fetch(formUrl)).text()
const hidden = (n) => html.match(new RegExp(String.raw`name="${n}"\s+value="([^"]*)"`))?.[1]
if (!hidden('id_cred_pub')) throw new Error('could not read hidden fields from the IDP form')
const body = new URLSearchParams({
  id_cred_pub: hidden('id_cred_pub'), endpoint_version: hidden('endpoint_version') ?? 'v1', id_cred_pub_signature: hidden('id_cred_pub_signature'),
  fail_delay: '10', expiry: `${new Date().getUTCFullYear() + 2}-12`,
  firstName: 'AAuth', lastName: 'ProviderTest', sex: '0', dob: '19900101', countryOfResidence: 'DK', nationality: 'DK',
  idDocType: '1', idDocNo: '00000', idDocIssuer: 'DK', idDocIssuedAt: '20200101', idDocExpiresAt: '20300101', nationalIdNo: 'N-0', taxIdNo: 'T-0',
})
const submitted = await fetch(new URL('/api/submit', formUrl).href, { method: 'POST', body, redirect: 'manual', headers: { 'content-type': 'application/x-www-form-urlencoded', referer: formUrl } })
let loc = submitted.headers.get('location')
if (!loc) throw new Error(`IDP submit did not redirect (${submitted.status})`)
let pollUrl = ''
for (let hop = 0; hop < 8 && !pollUrl; hop++) {
  pollUrl = decodeURIComponent(loc.match(/[#&?]code_uri=([^&]+)/)?.[1] ?? '')
  if (pollUrl) break
  const next = await fetch(new URL(loc, formUrl).href, { redirect: 'manual' })
  loc = next.headers.get('location') ?? ''
  if (!loc) break
}
if (!pollUrl) throw new Error('IDP flow produced no poll URL')
let identityObject = null
for (let i = 0; i < 60 && !identityObject; i++) {
  const j = await (await fetch(pollUrl)).json().catch(() => null)
  if (j?.status === 'done') identityObject = j.token?.identityObject
  else if (j?.status === 'error') throw new Error('IDP returned an error')
  else await new Promise((r) => setTimeout(r, 1500))
}
if (!identityObject) throw new Error('timed out waiting for the identity object')
writeSecret(ID_FILE, { net: NET, ipIdentity: 0, identityIndex, seedHex, identityObject })
console.log('identity issued')

// --- account via credential deployment (free; credNumber 0) ---
const credNumber = 0
const expiry = web.TransactionExpiry.futureMinutes(10)
const credTx = web.createCredentialPayload(
  { ipInfo, globalContext: global, arsInfos, idObject: identityObject.value, revealedAttributes: [], credNumber, seedAsHex: seedHex, net: NET, identityIndex },
  expiry,
)
const wallet = web.ConcordiumHdWallet.fromHex(seedHex, NET)
const signKey = wallet.getAccountSigningKey(0, identityIndex, credNumber).toString('hex')
const verifyKey = wallet.getAccountPublicKey(0, identityIndex, credNumber).toString('hex')
const signature = await web.signCredentialTransaction(credTx, signKey)
const payload = web.serializeCredentialDeploymentPayload([signature], credTx)
const txHash = await client.sendCredentialDeploymentTransaction(payload, expiry)
const address = web.getAccountAddress(credTx.unsignedCdi.credId).address
writeSecret(ACC_FILE, { type: 'concordium-browser-wallet-account', v: 0, environment: 'testnet', value: { accountKeys: { keys: { 0: { keys: { 0: { signKey, verifyKey } } } }, threshold: 1 }, address, credentials: { 0: credTx.unsignedCdi.credId } } })
console.log(`credential deployment sent: ${web.TransactionHash.toHexString(txHash)}`)
const outcome = await client.waitForTransactionFinalization(txHash, 120_000)
console.log(`finalized in block ${outcome.blockHash.toString?.() ?? JSON.stringify(outcome.blockHash)}`)
console.log(`ACCOUNT ADDRESS: ${address}`)
process.exit(0)
