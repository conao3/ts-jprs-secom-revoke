#!/usr/bin/env node
import { readFileSync } from "node:fs"
import { dirname, join } from "node:path"
import { fileURLToPath } from "node:url"
import {
  checkPemCertificatesLocally,
  checkSingleTarget,
  runWithConcurrency,
} from "./core/checker.ts"
import { createFsShardLoader, nodeTcpConnector } from "./core/node-transport.ts"

const ROOT_DIR = join(dirname(fileURLToPath(import.meta.url)), "..")
const SHARD_DIR = join(ROOT_DIR, "public", "data", "tls")

function usage(): void {
  console.log(`jprs-secom-revoke: SECOM / JPRS / NII UPKI Revocation Checker

Usage:
  jprs-secom-revoke check [--targets] <target> [target ...]
  jprs-secom-revoke check --targets-file <path|->
  jprs-secom-revoke check --pem-file <path|->

Options:
  --targets-file <path|->  Read one host or SHA-256 fingerprint per line; ignore # comments.
  --pem-file <path|->      Check all certificates in a local PEM bundle without a TLS or CT request.
  --include-ct             Also check Certificate Transparency for host targets.
  --output json|text|table
  --ci                     Exit 1 for affected results or 2 if any check fails.
  -h, --help               Show this help.

File options can be combined and repeated. Use - (or file:///dev/stdin) once to read stdin.
Without --ci, a completed batch exits 0. Invalid arguments or unreadable input files exit 252.`)
}

type BatchInput = { kind: "target"; text: string } | { kind: "pem"; text: string }
type OutputFormat = "json" | "text" | "table"

function parseArgs(args: string[]) {
  let output: OutputFormat = "json"
  let includeCt = false
  let ci = false
  let usedStdin = false
  const inputs: BatchInput[] = []
  const pushTarget = (text: string) => inputs.push({ kind: "target", text })

  function readInput(path: string): string {
    if (path === "file:///dev/stdin" || path === "-") {
      if (usedStdin) throw new Error("Standard input can only be read once")
      usedStdin = true
      return readFileSync(0, "utf8")
    }
    return readFileSync(path.startsWith("file:") ? fileURLToPath(path) : path, "utf8")
  }

  for (let i = args[0] === "check" ? 1 : 0; i < args.length; i++) {
    const arg = args[i]!
    if (arg === "--include-ct") {
      includeCt = true
    } else if (arg === "--ci") {
      ci = true
    } else if (arg === "--output") {
      const next = args[++i]
      if (next !== "json" && next !== "text" && next !== "table") {
        throw new Error("Invalid --output value. Use json, text, or table.")
      }
      output = next
    } else if (arg === "--targets-file" || arg === "--pem-file") {
      const path = args[++i]
      if (!path || (path !== "-" && path.startsWith("-"))) throw new Error(arg + " requires a path")
      const text = readInput(path)
      if (arg === "--pem-file") {
        inputs.push({ kind: "pem", text })
      } else {
        for (const line of text.split(/\r?\n/)) {
          const target = line.trim()
          if (target && !target.startsWith("#")) pushTarget(target)
        }
      }
    } else if (arg === "--targets") {
      if (!args[i + 1] || args[i + 1]!.startsWith("-")) {
        throw new Error("--targets requires at least one target")
      }
      while (args[i + 1] && !args[i + 1]!.startsWith("-")) pushTarget(args[++i]!)
    } else if (arg === "--") {
      args.slice(i + 1).forEach(pushTarget)
      break
    } else if (arg.startsWith("-")) {
      throw new Error("Unknown option: " + arg)
    } else {
      pushTarget(arg)
    }
  }

  if (inputs.length === 0) throw new Error("No targets or PEM files provided.")
  return { output, includeCt, ci, inputs }
}

async function main(): Promise<number> {
  const args = process.argv.slice(2)
  if (args.length === 0 || args[0] === "help" || args.includes("--help") || args.includes("-h")) {
    usage()
    return 0
  }

  let options: ReturnType<typeof parseArgs>
  try {
    options = parseArgs(args)
  } catch (err) {
    console.error(err instanceof Error ? err.message : "Could not read CLI input")
    return 252
  }

  const loadShard = createFsShardLoader(SHARD_DIR)
  const groups = await runWithConcurrency(options.inputs, 8, async ({ kind, text }) => {
    if (kind === "pem") return checkPemCertificatesLocally(text, loadShard)
    return [
      await checkSingleTarget(text, {
        connector: nodeTcpConnector,
        loadShard,
        includeCt: options.includeCt,
        allowPrivateHosts: true,
        timeoutMs: 8000,
      }),
    ]
  })
  const results = groups.flat()

  if (options.output === "json") {
    console.log(JSON.stringify({ Results: results }, null, 2))
  } else {
    for (const r of results) {
      const issuer = r.certificate?.issuerCn ?? "-"
      const nb = r.certificate?.notBefore ?? "-"
      const baseDetail = r.errorMessage ?? r.reason
      const detail =
        r.ctError && !r.errorMessage ? `${baseDetail}; CT unverified: ${r.ctError}` : baseDetail
      console.log(
        `${r.status.toUpperCase().padEnd(8)} ${r.input.padEnd(32)} ${issuer.padEnd(44)} ${nb} (${detail})`,
      )
    }
  }

  if (!options.ci) return 0
  if (results.some((r) => r.status === "error")) return 2
  return results.some((r) => r.status === "affected") ? 1 : 0
}

process.exitCode = await main()
