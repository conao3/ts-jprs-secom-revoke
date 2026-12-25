import { execFileSync } from "node:child_process"
import { createHash } from "node:crypto"
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"
import { fileURLToPath } from "node:url"

const BUGZILLA_TLS_ZIP_URL = "https://bugzilla.mozilla.org/attachment.cgi?id=9697840"
export const EXPECTED_TLS_ZIP_SHA256 =
  "c378d63e6299840e8baa2a1d44324a8ce57137f201e7f2566a8131b2ba98f84a"
const OUT_DIR = join(process.cwd(), "public", "data", "tls")

export const EXPECTED_TLS_FINGERPRINTS = 152_917
export const SHARD_HEX_CHARS = "0123456789abcdef"

export type BuiltTlsShards = {
  shards: Map<string, Uint8Array>
  shardCounts: Record<string, number>
  totalFingerprints: number
  totalBytes: number
}

export function parseTlsListFingerprints(rawText: string): Set<string> {
  const unique = new Set<string>()
  const lines = rawText.split(/\r?\n/)
  for (let idx = 0; idx < lines.length; idx++) {
    const line = lines[idx]!.trim()
    if (!line) continue
    const match = /sha256=([0-9a-fA-F]{64})(?![0-9a-fA-F])/.exec(line)
    if (!match?.[1]) {
      throw new Error(`Malformed fingerprint entry at line ${idx + 1} in TLS.txt`)
    }
    unique.add(match[1].toLowerCase())
  }
  return unique
}

function assertShardStrictlySorted(shard: string, buf: Uint8Array): void {
  if (buf.byteLength % 32 !== 0) {
    throw new Error(`Shard "${shard}" byte length ${buf.byteLength} is not a multiple of 32`)
  }
  const records = buf.byteLength / 32
  for (let i = 1; i < records; i++) {
    const prev = (i - 1) * 32
    const curr = i * 32
    let cmp = 0
    for (let b = 0; b < 32; b++) {
      const diff = buf[prev + b]! - buf[curr + b]!
      if (diff !== 0) {
        cmp = diff
        break
      }
    }
    if (cmp >= 0) {
      throw new Error(`Shard "${shard}" is not strictly sorted at record ${i}`)
    }
  }
}

export function buildTlsIndexShards(
  rawText: string,
  options?: {
    expectedTotal?: number | null
    requireAllShardsNonEmpty?: boolean
  },
): BuiltTlsShards {
  const expectedTotal =
    options?.expectedTotal === undefined ? EXPECTED_TLS_FINGERPRINTS : options.expectedTotal
  const requireAllShardsNonEmpty = options?.requireAllShardsNonEmpty ?? true

  const unique = parseTlsListFingerprints(rawText)
  if (expectedTotal !== null && unique.size !== expectedTotal) {
    throw new Error(
      `Expected ${expectedTotal} unique SHA-256 fingerprints in TLS.txt, got ${unique.size}`,
    )
  }

  const buckets = new Map<string, string[]>()
  for (const ch of SHARD_HEX_CHARS) {
    buckets.set(ch, [])
  }
  for (const hex of unique) {
    const prefix = hex[0]
    if (prefix) buckets.get(prefix)?.push(hex)
  }

  let totalBytes = 0
  const shards = new Map<string, Uint8Array>()
  const shardCounts: Record<string, number> = {}
  for (const [shard, list] of buckets.entries()) {
    if (requireAllShardsNonEmpty && list.length === 0) {
      throw new Error(`TLS.zip index shard "${shard}" is empty`)
    }
    list.sort()
    const buf = new Uint8Array(list.length * 32)
    for (let i = 0; i < list.length; i++) {
      const hex = list[i]!
      const offset = i * 32
      for (let b = 0; b < 32; b++) {
        buf[offset + b] = Number.parseInt(hex.slice(b * 2, b * 2 + 2), 16)
      }
    }
    assertShardStrictlySorted(shard, buf)
    shards.set(shard, buf)
    shardCounts[shard] = list.length
    totalBytes += buf.byteLength
  }

  return {
    shards,
    shardCounts,
    totalFingerprints: unique.size,
    totalBytes,
  }
}

export function assertTlsZipDigest(zipBytes: Uint8Array): void {
  const digest = createHash("sha256").update(zipBytes).digest("hex")
  if (digest !== EXPECTED_TLS_ZIP_SHA256) {
    throw new Error(`TLS.zip SHA-256 mismatch: expected ${EXPECTED_TLS_ZIP_SHA256}, got ${digest}`)
  }
}

async function downloadTlsZip(): Promise<Uint8Array> {
  const response = await fetch(BUGZILLA_TLS_ZIP_URL, {
    headers: { "User-Agent": "tls-zip-index-builder/1.0" },
  })
  if (!response.ok) {
    throw new Error(`Failed to fetch TLS.zip: ${response.status} ${response.statusText}`)
  }
  return new Uint8Array(await response.arrayBuffer())
}

async function main() {
  const localZip = process.argv[2]
  const zipBytes = localZip ? new Uint8Array(readFileSync(localZip)) : await downloadTlsZip()
  assertTlsZipDigest(zipBytes)

  const tmpDir = mkdtempSync(join(tmpdir(), "jprs-secom-tls-index-"))
  let rawText: string
  try {
    const tmpZip = join(tmpDir, "tls.zip")
    writeFileSync(tmpZip, zipBytes)
    rawText = execFileSync("unzip", ["-p", tmpZip, "TLS.txt"], {
      encoding: "utf8",
      maxBuffer: 64 * 1024 * 1024,
    })
  } finally {
    rmSync(tmpDir, { recursive: true, force: true })
  }

  const built = buildTlsIndexShards(rawText)

  mkdirSync(OUT_DIR, { recursive: true })
  for (const [shard, buf] of built.shards.entries()) {
    writeFileSync(join(OUT_DIR, `${shard}.bin`), buf)
  }

  const manifest = {
    sourceUrl: BUGZILLA_TLS_ZIP_URL,
    bugUrl: "https://bugzilla.mozilla.org/show_bug.cgi?id=2096366",
    totalFingerprints: built.totalFingerprints,
    shards: 16,
    totalBytes: built.totalBytes,
    shardCounts: built.shardCounts,
  }
  writeFileSync(join(OUT_DIR, "manifest.json"), JSON.stringify(manifest, null, 2) + "\n")
  console.log(
    `Built ${built.totalFingerprints} SHA-256 fingerprints across 16 shards (${(built.totalBytes / 1024 / 1024).toFixed(2)} MiB).`,
  )
}

function isExecutedDirectly(): boolean {
  const argv1 = process.argv[1]
  if (!argv1) return false
  try {
    return realpathSync(resolve(argv1)) === realpathSync(fileURLToPath(import.meta.url))
  } catch {
    return resolve(argv1) === fileURLToPath(import.meta.url)
  }
}

if (isExecutedDirectly()) {
  await main()
}
