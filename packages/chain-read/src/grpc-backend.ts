// Node gRPC backend: CIS-8 ownerOfKey + CIS-8004 agentByExternalReference via
// invokeContract (read-only, no transaction). Parameters and return values are
// encoded with the schema embedded in each contract's on-chain module, so the
// chain is the source of truth for the wire format.

import { ConcordiumGRPCNodeClient, credentials } from '@concordium/web-sdk/nodejs'
import {
  AccountAddress,
  ContractAddress,
  ContractName,
  EntrypointName,
  ReceiveName,
  deserializeReceiveReturnValue,
  serializeUpdateContractParameters,
} from '@concordium/web-sdk'
import { ChainError, type AgentRecord, type Cis8Binding, type ExternalKey, type ExternalReference, type RegistryBackend, type BindingStatus } from './types.js'

export interface GrpcBackendOptions {
  /** host:port, e.g. grpc.testnet.concordium.com:20000 */
  endpoint: string
  tls: boolean
  cis8: { index: bigint; subindex: bigint }
  cis8004: { index: bigint; subindex: bigint }
  timeoutMs?: number
}

// Read-only views are invoked with no invoker. (A fixed account address would only
// work on the network where that account exists: a testnet address makes every
// mainnet view fail.) Nothing is signed or sent.

interface Contract {
  address: ContractAddress.Type
  name: string
  schema: ArrayBuffer
}

export class GrpcRegistryBackend implements RegistryBackend {
  readonly name = 'grpc'
  private client: ConcordiumGRPCNodeClient
  private contracts?: Promise<{ cis8: Contract; cis8004: Contract }>

  constructor(private opts: GrpcBackendOptions) {
    const [host, port] = splitEndpoint(opts.endpoint)
    this.client = new ConcordiumGRPCNodeClient(host, port, opts.tls ? credentials.createSsl() : credentials.createInsecure(), {
      timeout: opts.timeoutMs ?? 10_000,
    })
  }

  /** CAIP-2 id of the connected node's chain: `ccd:` + the first 32 hex chars of its genesis block hash. */
  async networkId(): Promise<string> {
    const cs = await this.client.getConsensusStatus().catch((e) => {
      throw new ChainError('chain_unavailable', `getConsensusStatus: ${msg(e)}`)
    })
    return `ccd:${cs.genesisBlock.toString().slice(0, 32)}`
  }

  private load(): Promise<{ cis8: Contract; cis8004: Contract }> {
    if (!this.contracts) {
      this.contracts = Promise.all([this.loadContract(this.opts.cis8), this.loadContract(this.opts.cis8004)]).then(([cis8, cis8004]) => ({ cis8, cis8004 }))
      // Don't keep a failed load around — retry on the next call.
      this.contracts.catch(() => (this.contracts = undefined))
    }
    return this.contracts
  }

  private async loadContract(addr: { index: bigint; subindex: bigint }): Promise<Contract> {
    const address = ContractAddress.create(addr.index, addr.subindex)
    const info = await this.client.getInstanceInfo(address).catch((e) => {
      throw new ChainError('chain_unavailable', `getInstanceInfo <${addr.index},${addr.subindex}>: ${msg(e)}`)
    })
    const raw = await this.client.getEmbeddedSchema(info.sourceModule).catch((e) => {
      throw new ChainError('chain_unavailable', `getEmbeddedSchema: ${msg(e)}`)
    })
    const schema = (raw as unknown as { buffer: ArrayBuffer }).buffer
    if (!schema) throw new ChainError('chain_decode_failed', 'contract module has no embedded schema')
    return { address, name: ContractName.fromInitName(info.name).value, schema }
  }

  private async view(c: Contract, entrypoint: string, param: unknown): Promise<any> {
    const ep = EntrypointName.fromString(entrypoint)
    const cname = ContractName.fromString(c.name)
    let parameter
    try {
      parameter = serializeUpdateContractParameters(cname, ep, param, c.schema)
    } catch (e) {
      throw new ChainError('chain_decode_failed', `encode ${entrypoint}: ${msg(e)}`)
    }
    const res = await this.client
      .invokeContract({
        contract: c.address,
        method: ReceiveName.fromString(`${c.name}.${entrypoint}`),
        parameter,
      })
      .catch((e) => {
        throw new ChainError('chain_unavailable', `invoke ${entrypoint}: ${msg(e)}`)
      })
    if (res.tag !== 'success' || !res.returnValue) {
      throw new ChainError('chain_invoke_failed', `${entrypoint} returned ${res.tag}`)
    }
    try {
      const rv = res.returnValue.buffer as Uint8Array
      const ab = rv.buffer.slice(rv.byteOffset, rv.byteOffset + rv.byteLength) as ArrayBuffer
      return deserializeReceiveReturnValue(ab, c.schema, cname, ep)
    } catch (e) {
      throw new ChainError('chain_decode_failed', `decode ${entrypoint}: ${msg(e)}`)
    }
  }

  async ownerOfKey(key: ExternalKey): Promise<Cis8Binding | null> {
    const { cis8 } = await this.load()
    const out = await this.view(cis8, 'ownerOfKey', { external_key: keyJson(key) })
    return decodeBinding(out)
  }

  async agentByExternalReference(key: ExternalKey): Promise<AgentRecord | null> {
    const { cis8004 } = await this.load()
    const out = await this.view(cis8004, 'agentByExternalReference', {
      contract_address: { index: Number(this.opts.cis8.index), subindex: Number(this.opts.cis8.subindex) },
      kind: { Cis8: [keyJson(key)] },
    })
    return decodeAgent(out)
  }

  /** Not used by the lookup; handy for probes and the live test. */
  async agentOf(tokenId: bigint): Promise<AgentRecord | null> {
    const { cis8004 } = await this.load()
    const hex = Buffer.from(new BigUint64Array([tokenId]).buffer).toString('hex')
    return decodeAgent(await this.view(cis8004, 'agentOf', hex))
  }

  close(): void {
    // ConcordiumGRPCNodeClient has no explicit close in v12; connections are dropped with the process.
  }
}

// ---- decoding (exported for fixture tests) ----

function keyJson(k: ExternalKey) {
  return { namespace: k.namespace, key_type: k.key_type, public_key: Array.from(k.public_key) }
}

function someOf(v: any): any | null {
  if (v && typeof v === 'object') {
    if ('None' in v) return null
    if ('Some' in v && Array.isArray(v.Some)) return v.Some[0]
  }
  throw new ChainError('chain_decode_failed', `expected Option, got ${JSON.stringify(v)?.slice(0, 120)}`)
}

function statusOf(v: any): BindingStatus {
  if (v && typeof v === 'object') {
    if ('Active' in v) return 'Active'
    if ('Revoked' in v) return 'Revoked'
  }
  throw new ChainError('chain_decode_failed', `unknown status ${JSON.stringify(v)}`)
}

function bytesHex(arr: unknown): string {
  if (!Array.isArray(arr)) throw new ChainError('chain_decode_failed', 'expected byte array')
  return Buffer.from(arr.map((x) => Number(x))).toString('hex')
}

function tokenIdOf(v: unknown): bigint {
  // TokenIdU64 decodes as a lowercase hex string of the 8 LE bytes.
  if (typeof v === 'string' && /^[0-9a-f]{16}$/.test(v)) return Buffer.from(v, 'hex').readBigUInt64LE(0)
  if (typeof v === 'number' || typeof v === 'bigint') return BigInt(v)
  throw new ChainError('chain_decode_failed', `unexpected token_id ${JSON.stringify(v)}`)
}

export function decodeBinding(out: any): Cis8Binding | null {
  const r = someOf(out)
  if (r === null) return null
  if (typeof r.owner !== 'string') throw new ChainError('chain_decode_failed', 'ownerOfKey: missing owner')
  return { owner: r.owner, proofScheme: String(r.proof_scheme ?? ''), status: statusOf(r.status) }
}

export function decodeAgent(out: any): AgentRecord | null {
  const a = someOf(out)
  if (a === null) return null
  if (typeof a.owner_account !== 'string') throw new ChainError('chain_decode_failed', 'agent: missing owner_account')
  const hash = a.metadata_hash === undefined ? null : someOf(a.metadata_hash)
  return {
    tokenId: tokenIdOf(a.token_id),
    ownerAccount: a.owner_account,
    agentUri: a.agent_uri === undefined ? null : someOf(a.agent_uri),
    metadataHashHex: hash === null ? null : bytesHex(hash),
    status: statusOf(a.status),
    ...(a.external_reference === undefined ? {} : { externalReference: decodeExternalReference(a.external_reference) }),
  }
}

/** Decode `Option<ExternalReference>` as the CIS-8004 schema returns it. */
export function decodeExternalReference(v: any): ExternalReference | null {
  const r = someOf(v)
  if (r === null) return null
  const ca = r.contract_address ?? {}
  const contract = { index: BigInt(ca.index ?? 0), subindex: BigInt(ca.subindex ?? 0) }
  const k = r.kind?.Cis8?.[0]
  if (!k) return { contract, kind: 'other' }
  return { contract, kind: 'Cis8', key: { namespace: String(k.namespace), key_type: String(k.key_type), public_key: new Uint8Array((k.public_key ?? []).map(Number)) } }
}

function splitEndpoint(ep: string): [string, number] {
  const m = /^([^:]+):(\d+)$/.exec(ep.replace(/^https?:\/\//, ''))
  if (!m) throw new Error(`CCD_GRPC_ENDPOINT must be host:port, got ${ep}`)
  return [m[1], Number(m[2])]
}

function msg(e: unknown): string {
  return e instanceof Error ? e.message : String(e)
}
