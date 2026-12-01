// Replays recorded chain responses (the decoded JSON the contracts' schemas
// produce) keyed by public-key hex. Used by the default test suite; no network.

import { decodeAgent, decodeBinding } from './grpc-backend.js'
import { ChainError, type AgentRecord, type Cis8Binding, type ExternalKey, type RegistryBackend } from './types.js'

export interface FixtureEntry {
  /** Decoded ownerOfKey return value, e.g. {"None":[]} or {"Some":[{...}]} */
  ownerOfKey: unknown
  /** Decoded agentByExternalReference return value. */
  agentByExternalReference: unknown
}

export interface FixtureFile {
  /** Namespace/key_type the fixtures were recorded under. */
  namespace: string
  key_type: string
  keys: Record<string, FixtureEntry>
  /** Optional decoded agentOf return values, keyed by token id (decimal string). */
  agents?: Record<string, unknown>
  /** Optional CAIP-2 id the fixture pretends to be connected to (enables the network guard). */
  network?: string
}

export class FixtureRegistryBackend implements RegistryBackend {
  readonly name = 'fixture'
  calls = 0
  /** Set to simulate an unreachable node. */
  unreachable = false

  /** Present only when the fixture declares a network. */
  networkId?: () => Promise<string>

  constructor(private file: FixtureFile) {
    if (file.network) {
      const network = file.network
      this.networkId = async () => {
        if (this.unreachable) throw new ChainError('chain_unavailable', 'fixture: node unreachable')
        return network
      }
    }
  }

  private entry(key: ExternalKey): FixtureEntry {
    this.calls++
    if (this.unreachable) throw new ChainError('chain_unavailable', 'fixture: node unreachable')
    const hex = Buffer.from(key.public_key).toString('hex')
    // Keys may be recorded as "<namespace>|<key_type>|<hex>" (any namespace) or plain "<hex>" (the file's namespace).
    const full = this.file.keys[`${key.namespace}|${key.key_type}|${hex}`]
    if (full) return full
    if (key.namespace !== this.file.namespace || key.key_type !== this.file.key_type) {
      return { ownerOfKey: { None: [] }, agentByExternalReference: { None: [] } }
    }
    return this.file.keys[hex] ?? { ownerOfKey: { None: [] }, agentByExternalReference: { None: [] } }
  }

  async ownerOfKey(key: ExternalKey): Promise<Cis8Binding | null> {
    return decodeBinding(this.entry(key).ownerOfKey)
  }

  async agentByExternalReference(key: ExternalKey): Promise<AgentRecord | null> {
    return decodeAgent(this.entry(key).agentByExternalReference)
  }

  async agentOf(tokenId: bigint): Promise<AgentRecord | null> {
    this.calls++
    if (this.unreachable) throw new ChainError('chain_unavailable', 'fixture: node unreachable')
    return decodeAgent(this.file.agents?.[tokenId.toString()] ?? { None: [] })
  }
}
