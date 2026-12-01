// Runs the UNMODIFIED reference AAuth resource `aauth-dev/whoami` (checked out in demo/whoami,
// commit 85ec1e7) inside Node instead of Cloudflare workerd. Nothing in whoami's code is changed;
// this file only supplies what the Workers runtime would: its env (ORIGIN, its own signing key,
// a no-op events queue) and an execution context.
//
// It also notes every outbound fetch whoami makes (URL and status only) on stdout, so the demo
// can show that the resource fetched the provider's metadata and keys itself.
//
// Started by demo/server.ts as a child process. Listens on 127.0.0.1 only.
import { serve } from '@hono/node-server'
import { generateKeyPair, exportJWK } from 'jose'
// @ts-ignore: whoami is plain source outside this project's tsconfig
import * as whoamiModule from './whoami/src/index.ts'
// whoami's package.json has no "type": "module", so the Hono app can arrive as default or default.default.
const mod: any = whoamiModule
const app = typeof mod.default?.fetch === 'function' ? mod.default : mod.default?.default
if (typeof app?.fetch !== 'function') throw new Error('could not load the whoami app from demo/whoami/src/index.ts')

const port = Number(process.env.WHOAMI_PORT ?? 4811)
const origin = `http://127.0.0.1:${port}`

const realFetch = globalThis.fetch
globalThis.fetch = (async (input: any, init?: any) => {
  const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url
  const t = Date.now()
  try {
    const r = await realFetch(input, init)
    console.log('WHOAMI-FETCH ' + JSON.stringify({ t, url, status: r.status }))
    return r
  } catch (e) {
    console.log('WHOAMI-FETCH ' + JSON.stringify({ t, url, error: (e as Error).message }))
    throw e
  }
}) as typeof fetch

// whoami's own resource signing key (only used for resource tokens, which this demo never asks for).
const { privateKey } = await generateKeyPair('EdDSA', { crv: 'Ed25519', extractable: true })
const env = {
  ORIGIN: origin,
  SIGNING_KEY: JSON.stringify(await exportJWK(privateKey)),
  EVENTS_QUEUE: { send: async () => {} },
}
const ctx = { waitUntil: (p: Promise<unknown>) => void p.catch(() => {}), passThroughOnException: () => {}, props: {} }

// Exit when the demo server that started us is gone (so a stop never leaves this port busy).
const parent = process.ppid
setInterval(() => {
  try {
    process.kill(parent, 0)
  } catch {
    process.exit(0)
  }
}, 2000).unref()

serve({ fetch: (req: Request) => app.fetch(req, env, ctx), hostname: '127.0.0.1', port }, () => {
  console.log(`WHOAMI-READY ${origin}`)
})
