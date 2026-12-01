// CIS-2 token address short form (Concordium badge id) and CAIP-19.
//   short = Base58Check( 0x02 || ULEB128(index) || ULEB128(subindex) || token_id )
// For CIS-8004 the token id is a u64 serialised as 8 bytes little-endian.

import bs58check from 'bs58check'

function uleb128(n: bigint): number[] {
  const out: number[] = []
  do {
    let byte = Number(n & 0x7fn)
    n >>= 7n
    if (n !== 0n) byte |= 0x80
    out.push(byte)
  } while (n !== 0n)
  return out
}

export function tokenIdU64Bytes(tokenId: bigint): Uint8Array {
  const b = new Uint8Array(8)
  new DataView(b.buffer).setBigUint64(0, tokenId, true)
  return b
}

export function badgeShortAddress(index: bigint, subindex: bigint, tokenId: bigint): string {
  const payload = Uint8Array.from([0x02, ...uleb128(index), ...uleb128(subindex), ...tokenIdU64Bytes(tokenId)])
  return bs58check.encode(payload)
}

function readUleb128(b: Uint8Array, at: number): { value: bigint; next: number } {
  let value = 0n
  let shift = 0n
  for (let i = at; i < b.length && i < at + 10; i++) {
    value |= BigInt(b[i] & 0x7f) << shift
    if ((b[i] & 0x80) === 0) return { value, next: i + 1 }
    shift += 7n
  }
  throw new Error('bad ULEB128 in token address')
}

/**
 * Inverse of badgeShortAddress. Throws on a malformed address (bad checksum,
 * wrong version byte, or a token id that is not a u64).
 */
export function parseBadgeShortAddress(short: string): { index: bigint; subindex: bigint; tokenId: bigint } {
  const b = bs58check.decode(short)
  if (b[0] !== 0x02) throw new Error('token address: unexpected version byte')
  const i = readUleb128(b, 1)
  const s = readUleb128(b, i.next)
  const rest = b.slice(s.next)
  if (rest.length !== 8) throw new Error('token address: token id is not a u64 (8 bytes)')
  const tokenId = new DataView(rest.buffer, rest.byteOffset, 8).getBigUint64(0, true)
  return { index: i.value, subindex: s.value, tokenId }
}

/** network is the CAIP-2 id, e.g. ccd:4221332d34e1694168c2a0c0b3fd0f27. */
export function badgeCaip19(network: string, short: string): string {
  return `${network}/cis-2:${short}`
}
