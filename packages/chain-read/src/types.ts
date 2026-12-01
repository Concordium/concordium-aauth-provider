// Types shared by the chain lookup module.

/** CIS-8 ExternalKeyId. */
export interface ExternalKey {
  namespace: string
  key_type: string
  /** Raw public key bytes. */
  public_key: Uint8Array
}

export type BindingStatus = 'Active' | 'Revoked'

/** CIS-8 ownerOfKey result (the parts we use). */
export interface Cis8Binding {
  owner: string
  proofScheme: string
  status: BindingStatus
}

/** CIS-8004 AgentView (the parts we use). */
export interface AgentRecord {
  tokenId: bigint
  ownerAccount: string
  agentUri: string | null
  metadataHashHex: string | null
  status: BindingStatus
  /** The badge's external reference, when the view returns it (agentOf does). */
  externalReference?: ExternalReference | null
}

/** CIS-8004 external reference: a CIS-8 key (or another kind we don't use). */
export type ExternalReference =
  | { contract: { index: bigint; subindex: bigint }; kind: 'Cis8'; key: ExternalKey }
  | { contract: { index: bigint; subindex: bigint }; kind: 'other' }

/** Swappable read backend: node gRPC today; an indexer or MCP backend can implement the same two reads. */
export interface RegistryBackend {
  readonly name: string
  /** CIS-8 ownerOfKey. null = no binding. Throws ChainError on any failure. */
  ownerOfKey(key: ExternalKey): Promise<Cis8Binding | null>
  /** CIS-8004 agentByExternalReference (Cis8 kind). null = no agent. Throws ChainError on any failure. */
  agentByExternalReference(key: ExternalKey): Promise<AgentRecord | null>
  /** CIS-8004 agentOf, including the external reference. Needed for badge hints. Throws ChainError. */
  agentOf?(tokenId: bigint): Promise<AgentRecord | null>
  /**
   * CAIP-2 id of the network the backend is actually connected to, read from the
   * chain (genesis block). Optional: backends that can't tell (e.g. some fixtures)
   * leave it out, and the network guard is then skipped. Throws ChainError.
   */
  networkId?(): Promise<string>
}

export type ChainErrorCode = 'chain_unavailable' | 'chain_invoke_failed' | 'chain_decode_failed' | 'invalid_key' | 'network_mismatch'

export class ChainError extends Error {
  constructor(
    readonly code: ChainErrorCode,
    message: string,
  ) {
    super(message)
    this.name = 'ChainError'
  }
}

/** Why a key was or wasn't accepted. Only 'ok' issues a token. */
export type LookupReason =
  | 'ok'
  | 'not_bound' // no CIS-8 binding for this key
  | 'cis8_revoked' // binding exists but is revoked
  | 'no_badge' // binding exists but no CIS-8004 agent references it
  | 'owner_mismatch' // binding owner != agent owner (e.g. badge transferred)
  | 'badge_revoked' // agent exists but is revoked
  | 'hint_mismatch' // the agent's hint (badge / namespace) does not match the chain
  | 'namespace_not_allowed' // the key's CIS-8 namespace is outside this operator's allow-list
  | 'unsupported_key_type' // the linked key type cannot sign AAuth requests (only Ed25519 can)
  | 'ambiguous' // the key is linked from more than one badge; the agent must name one

export interface LookupOk {
  ok: true
  /** CIS-8 binding Active AND an agent references it AND owners match. */
  registered: boolean
  /** The CIS-8004 agent is Active. */
  badgeActive: boolean
  /** registered && badgeActive — the only state that may be issued a token. */
  allowed: boolean
  reason: LookupReason
  ownerAccount: string | null
  badgeTokenId: string | null
  /** CAIP-19: ccd:<genesis32>/cis-2:<short>. */
  badgeTokenAddress: string | null
  agentUri: string | null
  metadataHash: string | null
  /** CIS-8 namespace / key type the accepted (or examined) binding is registered under. */
  cis8Namespace: string | null
  cis8KeyType: string | null
  /** Human-readable reason detail for refusals. Never contains secrets. */
  detail?: string
  /** 'chain' or 'cache'. */
  source: 'chain' | 'cache'
}

export interface LookupDenied {
  ok: false
  allowed: false
  error: { code: ChainErrorCode; message: string }
}

export type LookupResult = LookupOk | LookupDenied
