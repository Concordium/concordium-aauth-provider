// LIVE (opt-in): LIVE_TESTNET=1 npx vitest run test/live-networks.test.ts
// Read-only against the public testnet AND mainnet nodes. No transactions.
import { describe, it, expect } from 'vitest'
import { spawn } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { generateKeyPair, exportJWK } from 'jose'
import { loadConfig, CCD_MAINNET_CAIP2 } from '../src/config.js'
import { lookupFromConfig } from '../src/chain/index.js'

const enabled = process.env.LIVE_TESTNET === '1'
const liveIt = enabled ? it : it.skip
const TESTNET = 'ccd:4221332d34e1694168c2a0c0b3fd0f27'
const MAINNET_ENV = {
  CCD_NETWORK: CCD_MAINNET_CAIP2,
  CCD_ALLOW_MAINNET: 'yes',
  CCD_GRPC_ENDPOINT: 'grpc.mainnet.concordium.software:20000',
  CCD_CIS8_CONTRACT: '10081,0',
  CCD_CIS8004_CONTRACT: '10082,0',
}

/** Start the real server with `env`; resolve with its exit code (or 'running' + first log lines after `ms`). */
async function runServer(env: Record<string, string>, ms = 15_000): Promise<{ code: number | 'running'; out: string }> {
  const dir = mkdtempSync(join(tmpdir(), 'aauth-netguard-'))
  const keyFile = join(dir, 'k.jwk')
  const { privateKey } = await generateKeyPair('Ed25519', { extractable: true })
  writeFileSync(keyFile, JSON.stringify(await exportJWK(privateKey)), { mode: 0o600 }) // throwaway test key, deleted below
  const child = spawn(process.execPath, ['--import', 'tsx', 'src/server.ts'], {
    env: { ...process.env, AAUTH_ISSUER: 'https://aauth.provider.example', AAUTH_SIGNING_KEY_FILE: keyFile, HOST: '127.0.0.1', PORT: '0', ...env },
  })
  let out = ''
  child.stdout.on('data', (d) => (out += d))
  child.stderr.on('data', (d) => (out += d))
  try {
    return await new Promise((resolve) => {
      const t = setTimeout(() => {
        child.kill()
        resolve({ code: 'running', out })
      }, ms)
      child.on('exit', (code) => {
        clearTimeout(t)
        resolve({ code: code ?? -1, out })
      })
    })
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

describe('LIVE — network guard against real nodes', () => {
  liveIt('mainnet configuration + a TESTNET node → the server refuses to start', async () => {
    const r = await runServer({ ...MAINNET_ENV, CCD_GRPC_ENDPOINT: 'grpc.testnet.concordium.com:20000' })
    expect(r.code).toBe(1)
    expect(r.out).toContain('refusing to start: chain network mismatch')
    expect(r.out).toContain(`"found":"${TESTNET}"`)
  }, 40_000)

  liveIt('testnet configuration + a MAINNET node → the server refuses to start', async () => {
    const r = await runServer({ CCD_NETWORK: TESTNET, CCD_GRPC_ENDPOINT: 'grpc.mainnet.concordium.software:20000', CCD_CIS8_CONTRACT: '12801,0', CCD_CIS8004_CONTRACT: '12802,0' })
    expect(r.code).toBe(1)
    expect(r.out).toContain(`"found":"${CCD_MAINNET_CAIP2}"`)
  }, 40_000)

  liveIt('mainnet configuration + the mainnet node → starts, and reports the network it found', async () => {
    const r = await runServer(MAINNET_ENV, 12_000)
    expect(r.code).toBe('running')
    expect(r.out).toContain(`"msg":"chain network check","status":"ok","network":"${CCD_MAINNET_CAIP2}"`)
  }, 40_000)

  liveIt("Agent 1's testnet key is not bound on mainnet (a mainnet-configured provider would refuse it)", async () => {
    const agents = 'keys/test-agents/agent-1.jwk'
    if (!existsSync(agents)) return
    const { privateKey } = await generateKeyPair('Ed25519', { extractable: true })
    const cfg = loadConfig({ AAUTH_ISSUER: 'https://aauth.provider.example', AAUTH_SIGNING_KEY: JSON.stringify(await exportJWK(privateKey)), ...MAINNET_ENV })
    const lookup = lookupFromConfig(cfg)
    expect(await lookup.checkNetwork()).toEqual({ status: 'ok', network: CCD_MAINNET_CAIP2 })
    const jwk = JSON.parse(readFileSync(agents, 'utf8'))
    const r: any = await lookup.lookup({ kty: 'OKP', crv: 'Ed25519', x: jwk.x })
    expect(r).toMatchObject({ ok: true, allowed: false, reason: 'not_bound' })
  }, 40_000)
})
