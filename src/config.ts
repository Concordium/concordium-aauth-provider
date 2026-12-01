// All deployment-specific values come from here. Nothing about any particular
// host site is hard-coded in this repository: a deployment is a set of env
// vars (see config/*.env.example).

import { readFileSync } from 'node:fs'

export interface ProviderConfig {
  /** Server identifier: lowercase https, host only, no port/path/trailing slash. */
  issuer: string
  /** Host part of the issuer, used as the domain of agent identifiers. */
  domain: string
  /** Path the JWKS is served on (relative to the issuer). */
  jwksPath: string
  /** Path the enrolment endpoint will be served on (Phase 3). */
  enrollPath: string
  /** Agent token lifetime in seconds. */
  tokenTtlSeconds: number
  /** Optional metadata fields (AAuth Protocol §11.2). */
  metadata: {
    name?: string
    description?: string
    documentation_uri?: string
    logo_uri?: string
    tos_uri?: string
    policy_uri?: string
  }
  /** Concordium settings — used from Phase 2 on; carried in config now. */
  concordium: {
    /** CAIP-2 id, e.g. ccd:4221332d34e1694168c2a0c0b3fd0f27 (testnet). */
    network: string
    /** Node gRPC endpoint host:port. */
    grpcEndpoint?: string
    grpcTls: boolean
    cis8004Contract?: { index: bigint; subindex: bigint }
    cis8Contract?: { index: bigint; subindex: bigint }
    /** First namespace tried when an agent sends no hint (compatibility: aauth:agent). */
    cis8Namespace: string
    /** Further namespaces tried, in order, when an agent sends no hint. Default: the network's CAIP-2 id. */
    cis8ProbeNamespaces: string[]
    /** Operator allow-list of CIS-8 namespaces; '*' (default) accepts any. */
    cis8AllowedNamespaces: '*' | string[]
    cis8KeyType: string
    cis8ProofScheme: string
    verifyUrlBase?: string
    cacheTtlSeconds: number
  }
  /** Private signing keys as JWK JSON: first = current signer, rest = published only. */
  signingKeys: string[]
  port: number
  host: string
}

export class ConfigError extends Error {}

const MAX_TTL = 24 * 3600 // AAuth Protocol §5.3.1: SHOULD NOT exceed 24 h

/** AAuth Protocol §11.1.1 server identifier check. */
export function isServerIdentifier(value: string): boolean {
  if (!value || value !== value.toLowerCase()) return false
  let url: URL
  try {
    url = new URL(value)
  } catch {
    return false
  }
  return (
    url.protocol === 'https:' &&
    url.port === '' &&
    url.pathname === '/' &&
    !value.endsWith('/') &&
    url.search === '' &&
    url.hash === '' &&
    url.username === '' &&
    url.password === '' &&
    value === `https://${url.hostname}`
  )
}

function readKeySource(env: NodeJS.ProcessEnv, inlineVar: string, fileVar: string): string | undefined {
  const inline = env[inlineVar]
  if (inline && inline.trim()) return inline.trim()
  const file = env[fileVar]
  if (file && file.trim()) return readFileSync(file.trim(), 'utf8').trim()
  return undefined
}

function optional(env: NodeJS.ProcessEnv, name: string): string | undefined {
  const v = env[name]
  return v && v.trim() ? v.trim() : undefined
}

function pathValue(env: NodeJS.ProcessEnv, name: string, fallback: string): string {
  const v = optional(env, name) ?? fallback
  if (!v.startsWith('/') || v.includes('?') || v.includes('#')) {
    throw new ConfigError(`${name} must be an absolute path without query or fragment, got ${JSON.stringify(v)}`)
  }
  return v
}

/** CAIP-2 id of Concordium mainnet. Refused unless explicitly allowed. */
export const CCD_MAINNET_CAIP2 = 'ccd:9dd9ca4d19e9393877d2c44b70f89acb'

function contractValue(env: NodeJS.ProcessEnv, name: string): { index: bigint; subindex: bigint } | undefined {
  const v = optional(env, name)
  if (!v) return undefined
  const m = /^<?\s*(\d+)\s*,\s*(\d+)\s*>?$/.exec(v)
  if (!m) throw new ConfigError(`${name} must be "index,subindex", got ${JSON.stringify(v)}`)
  return { index: BigInt(m[1]), subindex: BigInt(m[2]) }
}

function listValue(v: string | undefined): string[] | undefined {
  if (v === undefined) return undefined
  return v.split(',').map((x) => x.trim()).filter(Boolean)
}

function allowList(v: string | undefined): '*' | string[] {
  if (v === undefined || v.trim() === '' || v.trim() === '*') return '*'
  return listValue(v)!
}

/** Only Ed25519 keys can sign AAuth requests (RFC 9421 has no secp256k1 algorithm; CIS-8 has no P-256). */
function keyTypeValue(v: string): string {
  if (v !== 'ed25519') throw new ConfigError(`CCD_CIS8_KEY_TYPE must be ed25519 (the only CIS-8 key type that can sign AAuth requests), got ${JSON.stringify(v)}`)
  return v
}

function concordiumConfig(env: NodeJS.ProcessEnv): ProviderConfig['concordium'] {
  const network = optional(env, 'CCD_NETWORK') ?? ''
  if (network && !/^ccd:[0-9a-f]{32}$/.test(network)) {
    throw new ConfigError(`CCD_NETWORK must be a Concordium CAIP-2 id (ccd:<first 32 hex of genesis>), got ${JSON.stringify(network)}`)
  }
  if (network === CCD_MAINNET_CAIP2 && optional(env, 'CCD_ALLOW_MAINNET') !== 'yes') {
    throw new ConfigError('CCD_NETWORK is mainnet; this build is testnet-only unless CCD_ALLOW_MAINNET=yes is set deliberately')
  }
  const ttl = Number(optional(env, 'CCD_CACHE_TTL_SECONDS') ?? '60')
  if (!Number.isFinite(ttl) || ttl < 0 || ttl > 3600) throw new ConfigError('CCD_CACHE_TTL_SECONDS must be 0..3600')
  return {
    network,
    grpcEndpoint: optional(env, 'CCD_GRPC_ENDPOINT'),
    grpcTls: (optional(env, 'CCD_GRPC_TLS') ?? 'true') !== 'false',
    cis8004Contract: contractValue(env, 'CCD_CIS8004_CONTRACT'),
    cis8Contract: contractValue(env, 'CCD_CIS8_CONTRACT'),
    cis8Namespace: optional(env, 'CCD_CIS8_NAMESPACE') ?? 'aauth:agent',
    cis8ProbeNamespaces: listValue(optional(env, 'CCD_CIS8_PROBE_NAMESPACES')) ?? (network ? [network] : []),
    cis8AllowedNamespaces: allowList(optional(env, 'CCD_CIS8_NAMESPACES')),
    cis8KeyType: keyTypeValue(optional(env, 'CCD_CIS8_KEY_TYPE') ?? 'ed25519'),
    cis8ProofScheme: optional(env, 'CCD_CIS8_PROOF_SCHEME') ?? 'solana-ed25519',
    verifyUrlBase: optional(env, 'CCD_VERIFY_URL_BASE'),
    cacheTtlSeconds: ttl,
  }
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): ProviderConfig {
  const issuer = optional(env, 'AAUTH_ISSUER')
  if (!issuer) throw new ConfigError('AAUTH_ISSUER is required (e.g. https://aauth.example.com)')
  if (!isServerIdentifier(issuer)) {
    throw new ConfigError(
      `AAUTH_ISSUER must be a server identifier: lowercase https://host, no port, path or trailing slash. Got ${JSON.stringify(issuer)}`,
    )
  }

  const ttlRaw = optional(env, 'AAUTH_TOKEN_TTL_SECONDS') ?? '3600'
  const tokenTtlSeconds = Number(ttlRaw)
  if (!Number.isInteger(tokenTtlSeconds) || tokenTtlSeconds <= 0 || tokenTtlSeconds > MAX_TTL) {
    throw new ConfigError(`AAUTH_TOKEN_TTL_SECONDS must be an integer in 1..${MAX_TTL}, got ${ttlRaw}`)
  }

  const current = readKeySource(env, 'AAUTH_SIGNING_KEY', 'AAUTH_SIGNING_KEY_FILE')
  if (!current) {
    throw new ConfigError('A signing key is required: set AAUTH_SIGNING_KEY (JWK JSON) or AAUTH_SIGNING_KEY_FILE (path)')
  }
  const next = readKeySource(env, 'AAUTH_NEXT_SIGNING_KEY', 'AAUTH_NEXT_SIGNING_KEY_FILE')

  return {
    issuer,
    domain: new URL(issuer).hostname,
    jwksPath: pathValue(env, 'AAUTH_JWKS_PATH', '/.well-known/aauth/jwks.json'),
    enrollPath: pathValue(env, 'AAUTH_ENROLL_PATH', '/.well-known/aauth/enroll'),
    tokenTtlSeconds,
    metadata: {
      name: optional(env, 'AAUTH_META_NAME'),
      description: optional(env, 'AAUTH_META_DESCRIPTION'),
      documentation_uri: optional(env, 'AAUTH_META_DOCUMENTATION_URI'),
      logo_uri: optional(env, 'AAUTH_META_LOGO_URI'),
      tos_uri: optional(env, 'AAUTH_META_TOS_URI'),
      policy_uri: optional(env, 'AAUTH_META_POLICY_URI'),
    },
    concordium: concordiumConfig(env),
    signingKeys: next ? [current, next] : [current],
    port: Number(optional(env, 'PORT') ?? '8080'),
    host: optional(env, 'HOST') ?? '0.0.0.0',
  }
}
