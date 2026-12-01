import type { ProviderConfig } from '../config.js'
import { GrpcRegistryBackend } from './grpc-backend.js'
import { AgentKeyLookup } from './lookup.js'

export * from './types.js'
export { AgentKeyLookup, ed25519PublicKeyBytes, DEFAULT_CACHE_TTL_MS, type NetworkCheck, type LookupHint } from './lookup.js'
export { GrpcRegistryBackend } from './grpc-backend.js'
export { FixtureRegistryBackend } from './fixture-backend.js'
export { badgeShortAddress, badgeCaip19 } from './token-address.js'

/** Build the lookup from configuration (gRPC backend). Throws if the chain config is incomplete. */
export function lookupFromConfig(cfg: ProviderConfig): AgentKeyLookup {
  const c = cfg.concordium
  if (!c.network || !c.grpcEndpoint || !c.cis8Contract || !c.cis8004Contract) {
    throw new Error('chain lookup needs CCD_NETWORK, CCD_GRPC_ENDPOINT, CCD_CIS8_CONTRACT and CCD_CIS8004_CONTRACT')
  }
  const backend = new GrpcRegistryBackend({ endpoint: c.grpcEndpoint, tls: c.grpcTls, cis8: c.cis8Contract, cis8004: c.cis8004Contract })
  return new AgentKeyLookup({
    backend,
    network: c.network,
    cis8004: c.cis8004Contract,
    cis8: c.cis8Contract,
    namespace: c.cis8Namespace,
    probeNamespaces: c.cis8ProbeNamespaces,
    allowedNamespaces: c.cis8AllowedNamespaces,
    keyType: c.cis8KeyType,
    cacheTtlMs: c.cacheTtlSeconds * 1000,
  })
}
