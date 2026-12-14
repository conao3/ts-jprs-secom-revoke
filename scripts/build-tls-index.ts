import { mkdirSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import { execFileSync } from "node:child_process"

const BUGZILLA_TLS_ZIP_URL = "https://bugzilla.mozilla.org/attachment.cgi?id=9697840"
const OUT_DIR = join(process.cwd(), "public", "data", "tls")

async function main() {
  mkdirSync(OUT_DIR, { recursive: true })
  const response = await fetch(BUGZILLA_TLS_ZIP_URL, {
    headers: {
      "User-Agent":
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/130.0.0.0 Safari/537.36",
    },
  })
  if (!response.ok) {
    throw new Error(`Failed to fetch TLS.zip: ${response.status} ${response.statusText}`)
  }
  const zipBytes = new Uint8Array(await response.arrayBuffer())
  const tmpZip = join(OUT_DIR, ".tls.zip")
  writeFileSync(tmpZip, zipBytes)
  const rawText = execFileSync("unzip", ["-p", tmpZip, "TLS.txt"], {
    encoding: "utf8",
    maxBuffer: 64 * 1024 * 1024,
  })
  execFileSync("rm", ["-f", tmpZip])

  const unique = new Set<string>()
  for (const line of rawText.split(/\r?\n/)) {
    const match = /sha256=([0-9a-fA-F]{64})/.exec(line)
    if (match?.[1]) {
      unique.add(match[1].toLowerCase())
    }
  }

  const buckets = new Map<string, string[]>()
  for (const ch of "0123456789abcdef") {
    buckets.set(ch, [])
  }
  for (const hex of unique) {
    const prefix = hex[0]
    if (prefix) buckets.get(prefix)?.push(hex)
  }

  let totalBytes = 0
  const shardCounts: Record<string, number> = {}
  for (const [shard, list] of buckets.entries()) {
    list.sort()
    const buf = new Uint8Array(list.length * 32)
    for (let i = 0; i < list.length; i++) {
      const hex = list[i]!
      const offset = i * 32
      for (let b = 0; b < 32; b++) {
        buf[offset + b] = Number.parseInt(hex.slice(b * 2, b * 2 + 2), 16)
      }
    }
    writeFileSync(join(OUT_DIR, `${shard}.bin`), buf)
    shardCounts[shard] = list.length
    totalBytes += buf.byteLength
  }

  const manifest = {
    sourceUrl: BUGZILLA_TLS_ZIP_URL,
    bugUrl: "https://bugzilla.mozilla.org/show_bug.cgi?id=2096366",
    totalFingerprints: unique.size,
    shards: 16,
    totalBytes,
    shardCounts,
  }
  writeFileSync(join(OUT_DIR, "manifest.json"), JSON.stringify(manifest, null, 2) + "\n")
  console.log(
    `Built ${unique.size} SHA-256 fingerprints across 16 shards (${(totalBytes / 1024 / 1024).toFixed(2)} MiB).`,
  )
}

await main()
