// Turn an existing Ed25519 private key into the JWK file the quick start uses. Runs locally;
// reads the secret from a file you give it, writes an owner-only JWK file, prints only the
// public key. Never paste a secret key on the command line.
//
//   npx tsx examples/key-to-jwk.ts --solana-secret <file with the base58 64-byte secret key> --out agent.jwk
//   npx tsx examples/key-to-jwk.ts --solana-secret <file with a NEAR "ed25519:<base58>" secret key> --out agent.jwk
//   npx tsx examples/key-to-jwk.ts --seed-hex <file with the 32-byte seed as hex> --out agent.jwk
//
// Solana wallets (and NEAR key files, "ed25519:<base58>") hold a base58 string of 64 bytes: the
// 32-byte seed followed by the 32-byte public key. The public key printed here must equal the key
// your badge links (check it before use).
//
// CAUTION: a wallet key may control funds on its own chain. Anyone who gets this JWK file can spend
// them, not just act as your agent. Prefer linking a fresh, dedicated agent key (docs/QUICKSTART.md).
import { readFileSync, existsSync } from 'node:fs'
import { createPrivateKey, createPublicKey } from 'node:crypto'
import bs58 from 'bs58'
// @ts-ignore — plain JS helper
import { writeSecretFile } from '../scripts/lib/secure-file.mjs'

const arg = (n: string) => {
  const i = process.argv.indexOf(`--${n}`)
  return i > 0 ? process.argv[i + 1] : undefined
}
const out = arg('out')
const sol = arg('solana-secret')
const seedHex = arg('seed-hex')
if (!out || (!sol && !seedHex)) {
  console.error('usage: npx tsx examples/key-to-jwk.ts (--solana-secret <file> | --seed-hex <file>) --out <agent.jwk>')
  process.exit(2)
}
if (existsSync(out)) throw new Error(`${out} exists — refusing to overwrite`)

let seed: Buffer
let expectedPub: Buffer | undefined
if (sol) {
  const raw = Buffer.from(bs58.decode(readFileSync(sol, 'utf8').trim().replace(/^ed25519:/, '')))
  if (raw.length !== 64) throw new Error(`a Solana secret key is 64 bytes; this file decodes to ${raw.length}`)
  seed = raw.subarray(0, 32)
  expectedPub = raw.subarray(32)
} else {
  seed = Buffer.from(readFileSync(seedHex!, 'utf8').trim(), 'hex')
  if (seed.length !== 32) throw new Error(`an Ed25519 seed is 32 bytes; got ${seed.length}`)
}
// PKCS#8 wrapper for an Ed25519 seed (RFC 8410).
const pkcs8 = Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed])
const priv = createPrivateKey({ key: pkcs8, format: 'der', type: 'pkcs8' })
const jwk: any = priv.export({ format: 'jwk' })
const pub = Buffer.from(createPublicKey(priv).export({ format: 'jwk' }).x as string, 'base64url')
if (expectedPub && !expectedPub.equals(pub)) throw new Error('the secret key does not match its embedded public key')
writeSecretFile(out, JSON.stringify({ ...jwk, alg: 'Ed25519' }))
console.log(JSON.stringify({ wrote: out, public_key_hex: pub.toString('hex'), public_key_base58: bs58.encode(pub) }))
