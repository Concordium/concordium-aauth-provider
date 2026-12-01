// HTTP surface. Phase 1: the two well-known documents only.

import { Hono } from 'hono'
import type { ProviderConfig } from './config.js'
import { publicJwks, type KeySet } from './keys.js'
import { enrollHandler, type EnrollOptions } from './enroll.js'

export const METADATA_PATH = '/.well-known/aauth-agent.json'
const CACHE_CONTROL = 'public, max-age=300'

/** Provider metadata (AAuth Protocol §11.2, §11.2.1). issuer comes from config, never the request. */
export function providerMetadata(cfg: ProviderConfig): Record<string, unknown> {
  const doc: Record<string, unknown> = {
    issuer: cfg.issuer,
    jwks_uri: `${cfg.issuer}${cfg.jwksPath}`,
  }
  for (const [k, v] of Object.entries(cfg.metadata)) if (v) doc[k] = v
  return doc
}

export function createApp(cfg: ProviderConfig, keys: KeySet, enroll: EnrollOptions = {}): Hono {
  const app = new Hono()
  if (enroll.accessLog) {
    const log = enroll.accessLog
    // Method, path, status, user agent only — never headers, bodies or tokens.
    app.use('*', async (c, next) => {
      const t = Date.now()
      await next()
      log({ ts: new Date(t).toISOString(), method: c.req.method, path: new URL(c.req.url).pathname, status: c.res.status, ua: c.req.header('user-agent') ?? '', ms: Date.now() - t })
    })
  }
  const metadataBody = JSON.stringify(providerMetadata(cfg))
  const jwksBody = JSON.stringify(publicJwks(keys))

  const json = (body: string) =>
    new Response(body, {
      status: 200,
      headers: { 'content-type': 'application/json', 'cache-control': CACHE_CONTROL },
    })

  app.get(METADATA_PATH, () => json(metadataBody))
  app.get(cfg.jwksPath, () => json(jwksBody))
  app.post(cfg.enrollPath, enrollHandler(cfg, keys, enroll))
  app.get('/healthz', (c) => c.json({ ok: true }))
  app.notFound((c) => c.json({ error: 'not_found' }, 404))
  return app
}
