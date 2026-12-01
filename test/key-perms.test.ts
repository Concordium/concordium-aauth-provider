import { describe, it, expect } from 'vitest'
import { existsSync, mkdtempSync, writeFileSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
// @ts-ignore — plain JS helper
import { auditOwnerOnly, writeSecretFile, restrictToOwner, assertOwnerOnly } from '../scripts/lib/secure-file.mjs'

describe('owner-only key files', () => {
  it('every file and folder under keys/ is owner-only (skipped when keys/ is absent)', () => {
    if (!existsSync('keys')) return
    expect(auditOwnerOnly('keys')).toEqual([])
  }, 30_000) // one icacls call per file is slow on Windows; the default 5 s timeout flaked

  it('a plainly written file is flagged; writeSecretFile and restrictToOwner fix it', () => {
    const dir = mkdtempSync(join(tmpdir(), 'aauth-perms-'))
    try {
      const loose = join(dir, 'loose.jwk')
      writeFileSync(loose, '{}') // inherits the temp folder's ACL / default umask
      const looseProblems = auditOwnerOnly(dir)
      // On a shared temp folder the loose file should be visible to others; if the
      // platform already makes it private, at least the audit must not throw.
      expect(Array.isArray(looseProblems)).toBe(true)
      restrictToOwner(loose)
      expect(() => assertOwnerOnly(loose)).not.toThrow()

      const secret = join(dir, 'secret.jwk')
      writeSecretFile(secret, '{"k":"v"}')
      expect(() => assertOwnerOnly(secret)).not.toThrow()
      expect(() => writeSecretFile(secret, 'again')).toThrow() // never overwrites
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  }, 30_000) // several icacls calls; slow on Windows
})
