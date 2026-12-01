// Generate an Ed25519 provider signing key as a private JWK and write it to a
// file with owner-only permissions. Prints only the public thumbprint (kid).
//
//   npm run gen-key -- ./keys/current.jwk

import { mkdirSync, existsSync } from 'node:fs'
import { dirname } from 'node:path'
import { generateKeyPair, exportJWK, calculateJwkThumbprint } from 'jose'
// @ts-ignore — plain JS helper
import { writeSecretFile, restrictToOwner } from './lib/secure-file.mjs'

const out = process.argv[2]
if (!out) {
  console.error('usage: npm run gen-key -- <output-file>')
  process.exit(2)
}
const { privateKey } = await generateKeyPair('Ed25519', { extractable: true })
const jwk = await exportJWK(privateKey)
// Only lock down the folder if we create it — never an existing folder (it could be the repo root).
if (!existsSync(dirname(out))) {
  mkdirSync(dirname(out), { recursive: true })
  restrictToOwner(dirname(out), { dir: true })
}
writeSecretFile(out, JSON.stringify(jwk))
const kid = await calculateJwkThumbprint({ kty: 'OKP', crv: 'Ed25519', x: jwk.x! }, 'sha256')
console.log(JSON.stringify({ wrote: out, kid }))
