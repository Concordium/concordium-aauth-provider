// Owner-only secret files, on POSIX and on Windows.
//
// POSIX: mode 0600, then stat-check. Windows ignores the mode, so there we strip
// inherited ACEs and grant only the current user, then read the ACL back with
// icacls and fail loudly if anyone else can see the file.
import { writeFileSync, chmodSync, statSync, readdirSync } from 'node:fs'
import { execFileSync } from 'node:child_process'
import { join } from 'node:path'
import { userInfo } from 'node:os'

const isWin = process.platform === 'win32'

/** "DOMAIN\user" for icacls, e.g. CONTOSO\alice. */
export function currentPrincipal() {
  const user = process.env.USERNAME || userInfo().username
  const domain = process.env.USERDOMAIN
  return domain ? `${domain}\\${user}` : user
}

function icacls(args) {
  return execFileSync('icacls', args, { encoding: 'utf8', windowsHide: true })
}

/** Principals listed in a path's ACL (Windows). */
export function aclPrincipals(path) {
  const out = icacls([path])
  // First line starts with the path; each ACE is "PRINCIPAL:(flags)…".
  const body = out.split(/\r?\n/).filter((l) => l.trim() && !/^Successfully processed/i.test(l))
  const principals = []
  for (const [i, line] of body.entries()) {
    const ace = i === 0 ? line.slice(path.length).trim() : line.trim()
    const m = /^(.+?):\(/.exec(ace)
    if (m) principals.push(m[1])
  }
  return principals
}

/** Throws unless only the owner can access `path`. */
export function assertOwnerOnly(path) {
  if (isWin) {
    const me = currentPrincipal().toLowerCase()
    const ps = aclPrincipals(path)
    const others = ps.filter((p) => p.toLowerCase() !== me)
    if (ps.length === 0) throw new Error(`${path}: ACL is empty — not even the owner can read it`)
    if (others.length) throw new Error(`${path}: readable by others: ${others.join(', ')}`)
    return
  }
  const mode = statSync(path).mode & 0o777
  if (mode & 0o077) throw new Error(`${path}: mode ${mode.toString(8)} is not owner-only`)
}

/** Restrict an existing file or folder to the owner, then verify. */
export function restrictToOwner(path, { dir = false } = {}) {
  if (isWin) {
    const grant = dir ? `${currentPrincipal()}:(OI)(CI)F` : `${currentPrincipal()}:F`
    icacls([path, '/inheritance:r', '/grant:r', grant, '/Q'])
    // Drop any explicit ACEs for other principals that /inheritance:r copied in.
    for (const p of aclPrincipals(path)) {
      if (p.toLowerCase() !== currentPrincipal().toLowerCase()) icacls([path, '/remove:g', p, '/Q'])
    }
  } else {
    chmodSync(path, dir ? 0o700 : 0o600)
  }
  assertOwnerOnly(path)
}

/** Write a new secret file (never overwrites) and make it owner-only. */
export function writeSecretFile(path, data) {
  writeFileSync(path, data, { mode: 0o600, flag: 'wx' })
  restrictToOwner(path)
}

/** Every file and folder under `root`; returns a list of problems (empty = all owner-only). */
export function auditOwnerOnly(root) {
  const problems = []
  const walk = (p, isDir) => {
    try {
      assertOwnerOnly(p)
    } catch (e) {
      problems.push(e.message)
    }
    if (isDir) for (const d of readdirSync(p, { withFileTypes: true })) walk(join(p, d.name), d.isDirectory())
  }
  walk(root, true)
  return problems
}
