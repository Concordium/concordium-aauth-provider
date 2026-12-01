// Confirm every file and folder under keys/ (or the given path) is owner-only.
//   node scripts/check-key-perms.mjs [keys]
// Exit 0 = all owner-only; 1 = a problem (each listed); 2 = path missing.
import { existsSync } from 'node:fs'
import { auditOwnerOnly } from './lib/secure-file.mjs'

const root = process.argv[2] ?? 'keys'
if (!existsSync(root)) {
  console.log(`${root}: not present — nothing to check`)
  process.exit(2)
}
const problems = auditOwnerOnly(root)
if (problems.length) {
  for (const p of problems) console.error(`NOT OWNER-ONLY: ${p}`)
  process.exit(1)
}
console.log(`${root}: every file and folder is owner-only`)
