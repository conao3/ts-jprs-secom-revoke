#!/usr/bin/env node
import { readFileSync } from "node:fs"
import { dirname, join } from "node:path"
import { fileURLToPath } from "node:url"
import { checkSingleTarget, runWithConcurrency } from "./core/checker.ts"
import { createFsShardLoader, nodeTcpConnector } from "./core/node-transport.ts"

const ROOT_DIR = join(dirname(fileURLToPath(import.meta.url)), "..")
const SHARD_DIR = join(ROOT_DIR, "public", "data", "tls")

function usage(): void {
  console.log(`jprs-secom-revoke — SECOM / JPRS / NII UPKI 2026-12-19 Revocation Checker

Usage:
  jprs-secom-revoke check --targets <host1> [host2 ...] [--include-ct] [--output json|text|table]
  jprs-secom-revoke check --targets-file <path|file:///dev/stdin> [--include-ct] [--output json|text|table]
`)
}

async function main(): Promise<void> {
  const args = process.argv.slice(2)
  if (
    args.length === 0 ||
    args.includes("help") ||
    args.includes("--help") ||
    args.includes("-h")
  ) {
    usage()
    process.exit(0)
  }

  let output: "json" | "text" | "table" = "json"
  let includeCt = false
  const targets: string[] = []

  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!
    if (arg === "check") continue
    if (arg === "--include-ct") {
      includeCt = true
      continue
    }
    if (arg === "--output") {
      const next = args[i + 1]
      if (next === "json" || next === "text" || next === "table") {
        output = next
        i += 1
        continue
      }
      console.error("Invalid --output value. Use json, text, or table.")
      process.exit(252)
    }
    if (arg === "--targets-file") {
      const fileArg = args[i + 1]
      if (!fileArg) {
        console.error("--targets-file requires a path")
        process.exit(252)
      }
      i += 1
      const content =
        fileArg === "file:///dev/stdin" || fileArg === "-"
          ? readFileSync(0, "utf8")
          : readFileSync(fileArg.replace(/^file:\/\//, ""), "utf8")
      for (const line of content.split(/\r?\n/)) {
        const clean = line.trim()
        if (clean && !clean.startsWith("#")) targets.push(clean)
      }
      continue
    }
    if (arg === "--targets") {
      while (i + 1 < args.length && !args[i + 1]!.startsWith("--")) {
        i += 1
        targets.push(args[i]!)
      }
      continue
    }
    if (!arg.startsWith("--")) {
      targets.push(arg)
    }
  }

  if (targets.length === 0) {
    console.error("No targets provided.")
    process.exit(252)
  }

  const loadShard = createFsShardLoader(SHARD_DIR)
  const results = await runWithConcurrency(targets, 8, (t) =>
    checkSingleTarget(t, {
      connector: nodeTcpConnector,
      loadShard,
      includeCt,
      allowPrivateHosts: true,
      timeoutMs: 8000,
    }),
  )

  if (output === "json") {
    console.log(JSON.stringify({ Results: results }, null, 2))
  } else {
    for (const r of results) {
      const issuer = r.certificate?.issuerCn ?? "-"
      const nb = r.certificate?.notBefore ?? "-"
      const detail = r.errorMessage ?? r.reason
      console.log(
        `${r.status.toUpperCase().padEnd(8)} ${r.input.padEnd(32)} ${issuer.padEnd(44)} ${nb} (${detail})`,
      )
    }
  }
}

await main()
