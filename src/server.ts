import { readFileSync } from 'node:fs'
import { createServer as createHttpsServer } from 'node:https'
import { serve } from '@hono/node-server'
import { loadConfig } from './config.js'
import { loadKeySet } from './keys.js'
import { createApp } from './app.js'
import { lookupFromConfig } from './chain/index.js'

const cfg = loadConfig()
const keys = await loadKeySet(cfg.signingKeys)
const chainReady = Boolean(cfg.concordium.network && cfg.concordium.grpcEndpoint && cfg.concordium.cis8Contract && cfg.concordium.cis8004Contract)
const lookup = chainReady ? lookupFromConfig(cfg) : undefined
if (!lookup) console.log(JSON.stringify({ msg: 'chain lookup not configured — enrolment will refuse (503)' }))

// Network guard: refuse to start if the node is on a different chain than configured.
// If the node can't be reached now, start anyway: enrolment refuses (503) until the
// check passes, and metadata/JWKS keep serving so issued tokens stay verifiable.
if (lookup) {
  const nc = await lookup.checkNetwork()
  if (nc.status === 'mismatch') {
    console.error(JSON.stringify({ msg: 'refusing to start: chain network mismatch', configured: nc.configured, found: nc.found }))
    process.exit(1)
  }
  console.log(JSON.stringify({ msg: 'chain network check', ...nc }))
}
const accessLog = process.env.AAUTH_ACCESS_LOG === '1' ? (e: Record<string, unknown>) => console.log(JSON.stringify({ msg: 'access', ...e })) : undefined
const app = createApp(cfg, keys, { lookup, accessLog })

// Optional built-in TLS (local testing; in production terminate TLS in front of the service).
const certFile = process.env.AAUTH_TLS_CERT_FILE
const keyFile = process.env.AAUTH_TLS_KEY_FILE
const tls = certFile && keyFile ? { cert: readFileSync(certFile), key: readFileSync(keyFile) } : undefined

serve(
  { fetch: app.fetch, port: cfg.port, hostname: cfg.host, ...(tls ? { createServer: createHttpsServer, serverOptions: tls } : {}) },
  (info) => {
    // Never log key material or tokens — only public identifiers.
    console.log(
      JSON.stringify({
        msg: 'concordium-aauth-provider listening',
        issuer: cfg.issuer,
        port: info.port,
        tls: Boolean(tls),
        kids: keys.all.map((k) => k.kid),
      }),
    )
  },
)
