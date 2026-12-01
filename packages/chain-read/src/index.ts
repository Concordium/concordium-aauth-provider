// Shared, read-only access to the Concordium Agent Registry contracts
// (CIS-8 External Key Registry + CIS-8004 Agent Registry). Used by the provider
// service and by @concordium-aauth/verify-concordium. Never sends transactions.
export * from './types.js'
export { GrpcRegistryBackend, decodeAgent, decodeBinding, type GrpcBackendOptions } from './grpc-backend.js'
export { FixtureRegistryBackend, type FixtureFile, type FixtureEntry } from './fixture-backend.js'
export { badgeShortAddress, badgeCaip19, tokenIdU64Bytes, parseBadgeShortAddress } from './token-address.js'
