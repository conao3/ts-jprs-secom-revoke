export type ShardLoader = (shardHexChar: string) => Promise<Uint8Array | null>

function hexTo32Bytes(sha256Hex: string): Uint8Array | null {
  const clean = sha256Hex.trim().toLowerCase().replace(/:/g, "")
  if (!/^[0-9a-f]{64}$/.test(clean)) return null
  const out = new Uint8Array(32)
  for (let i = 0; i < 32; i++) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16)
  }
  return out
}

export function containsSha256InShard(shardBytes: Uint8Array, sha256Hex: string): boolean {
  const target = hexTo32Bytes(sha256Hex)
  if (!target) return false
  if (shardBytes.length === 0 || shardBytes.length % 32 !== 0) {
    throw new Error("TLS.zip index shard is empty or truncated")
  }
  const count = shardBytes.length / 32
  let lo = 0
  let hi = count - 1

  while (lo <= hi) {
    const mid = (lo + hi) >>> 1
    const base = mid * 32
    let cmp = 0
    for (let i = 0; i < 32; i++) {
      const diff = shardBytes[base + i]! - target[i]!
      if (diff !== 0) {
        cmp = diff
        break
      }
    }
    if (cmp === 0) return true
    if (cmp < 0) lo = mid + 1
    else hi = mid - 1
  }

  return false
}

export async function lookupSha256InOfficialList(
  sha256Hex: string,
  loadShard: ShardLoader,
): Promise<boolean> {
  const clean = sha256Hex.trim().toLowerCase().replace(/:/g, "")
  if (!/^[0-9a-f]{64}$/.test(clean)) return false
  const shardChar = clean[0]!
  const shard = await loadShard(shardChar)
  if (!shard) throw new Error("TLS.zip index shard " + shardChar + " is unavailable")
  return containsSha256InShard(shard, clean)
}
