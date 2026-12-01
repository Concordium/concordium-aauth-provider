// Build the values for the two registrations an EXISTING badge holder makes once, so the
// AAuth provider will accept their agent's key. Runs locally; sends nothing.
//
//   npx tsx examples/cis8-proof.ts --key my-agent.jwk --account <badge owner account> --token-id <badge id> [--network mainnet|testnet]
//
// Prints (1) the CIS-8 registerExternalKey parameter, including the proof (an Ed25519
// signature by the agent key over the CIS-8 canonical message), and (2) the CIS-8004
// setExternalReference parameter. Submit both from the badge owner's account, in that
// order, with your wallet. The agent's private key is only read to sign; it is never printed.
import { readFileSync } from 'node:fs'
import { createPrivateKey, createPublicKey, sign, verify } from 'node:crypto'
import { AccountAddress } from '@concordium/web-sdk'

const NETWORKS = {
  mainnet: { genesis: '9dd9ca4d19e9393877d2c44b70f89acbfc0883c2243e5eeaecc0d1cd0503f478', cis8: [10081n, 0n], cis8004: [10082n, 0n] },
  testnet: { genesis: '4221332d34e1694168c2a0c0b3fd0f273809612cb13d000d5c2e00e85f50f796', cis8: [12801n, 0n], cis8004: [12802n, 0n] },
} as const
const NAMESPACE = 'aauth:agent'
const KEY_TYPE = 'ed25519'
const SCHEME = 'solana-ed25519' // a plain Ed25519 signature; nothing Solana-specific

const arg = (n: string) => {
  const i = process.argv.indexOf(`--${n}`)
  return i > 0 ? process.argv[i + 1] : undefined
}
const keyFile = arg('key')
const account = arg('account')
const tokenId = arg('token-id')
const net = NETWORKS[(arg('network') ?? 'mainnet') as keyof typeof NETWORKS]
if (!keyFile || !account || !net) {
  console.error('usage: npx tsx examples/cis8-proof.ts --key <agent.jwk> --account <owner account> [--token-id <badge id>] [--network mainnet|testnet]')
  process.exit(2)
}

/** "CIS-8/v1/canonical" ‖ owner(32) ‖ cis8 index u64 LE ‖ subindex u64 LE ‖ genesis(32) ‖ namespace ‖ {namespace, key_type, public_key} ‖ scheme */
export function canonicalBytes(owner: string, pk: Buffer, n = net): Buffer {
  const str = (s: string) => {
    const b = Buffer.from(s, 'utf8')
    const l = Buffer.alloc(4)
    l.writeUInt32LE(b.length)
    return Buffer.concat([l, b])
  }
  const u64 = (v: bigint) => {
    const b = Buffer.alloc(8)
    b.writeBigUInt64LE(v)
    return b
  }
  return Buffer.concat([
    Buffer.from('CIS-8/v1/canonical', 'utf8'),
    Buffer.from(AccountAddress.fromBase58(owner).decodedAddress),
    u64(n.cis8[0]),
    u64(n.cis8[1]),
    Buffer.from(n.genesis, 'hex'),
    str(NAMESPACE),
    str(NAMESPACE),
    str(KEY_TYPE),
    Buffer.concat([(() => { const l = Buffer.alloc(4); l.writeUInt32LE(pk.length); return l })(), pk]),
    str(SCHEME),
  ])
}

const jwk = JSON.parse(readFileSync(keyFile, 'utf8'))
if (jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519' || !jwk.d) throw new Error('--key must be an Ed25519 private JWK')
const pk = Buffer.from(jwk.x, 'base64url')
const msg = canonicalBytes(account, pk)
const sig = sign(null, msg, createPrivateKey({ key: jwk, format: 'jwk' }))
if (!verify(null, msg, createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: jwk.x }, format: 'jwk' }), sig)) throw new Error('self-check failed')
const externalKey = { namespace: NAMESPACE, key_type: KEY_TYPE, public_key: [...pk] }

console.log(
  JSON.stringify(
    {
      public_key_hex: pk.toString('hex'),
      canonical_bytes_hex: msg.toString('hex'),
      step_1: {
        contract: `<${net.cis8[0]},${net.cis8[1]}>`,
        entrypoint: 'CIS-8.registerExternalKey',
        sender: account,
        parameter: { external_key: externalKey, proof: { scheme: SCHEME, signature: [...sig] }, metadata: [] },
      },
      step_2: {
        contract: `<${net.cis8004[0]},${net.cis8004[1]}>`,
        entrypoint: 'CIS-8004.setExternalReference',
        sender: account,
        parameter_values: {
          token_id: tokenId ?? '<your badge id>',
          external_reference: { Some: [{ contract_address: { index: Number(net.cis8[0]), subindex: Number(net.cis8[1]) }, kind: { Cis8: [externalKey] } }] },
        },
        note: 'Replaces the badge’s current external reference, if it has one.',
      },
    },
    null,
    2,
  ),
)
