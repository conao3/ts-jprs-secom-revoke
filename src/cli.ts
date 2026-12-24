#!/usr/bin/env node
import { realpathSync } from "node:fs"
import { readdir, readFile } from "node:fs/promises"
import { dirname, join, resolve } from "node:path"
import { fileURLToPath } from "node:url"
import {
  checkPemCertificatesLocally,
  checkSingleTarget,
  createCtLookup,
  runWithConcurrency,
  type CheckResultItem,
} from "./core/checker.ts"
import { createFsShardLoader, nodeTcpConnector } from "./core/node-transport.ts"

const ROOT_DIR = join(dirname(fileURLToPath(import.meta.url)), "..")
const SHARD_DIR = join(ROOT_DIR, "public", "data", "tls")

const DEFAULT_TIMEOUT_MS = 8000
const MAX_TIMEOUT_MS = 600_000
const DEFAULT_CONCURRENCY = 8
const MAX_CONCURRENCY = 256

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
  --output json|text|table Output format (default: json).
  --timeout <ms>           TLS probe timeout per host (default: ${DEFAULT_TIMEOUT_MS}).
  --concurrency <n>        Number of inputs checked at once (default: ${DEFAULT_CONCURRENCY}).
  --fail-on affected|warning
                           Exit 1 if any result is at least this severe, or 2 if any check fails.
  --ci                     Same as --fail-on affected.
  -h, --help               Show this help.

File options can be combined and repeated. Use - (or file:///dev/stdin) once to read stdin.
Without --ci or --fail-on, a completed batch exits 0. Invalid arguments or unreadable input files exit 252.`)
}

type BatchInput = { kind: "target"; text: string } | { kind: "pem"; text: string }
type OutputFormat = "json" | "text" | "table"
type FailOn = "affected" | "warning"
export type ParsedCliArgs =
  | { kind: "help" }
  | {
      kind: "run"
      output: OutputFormat
      includeCt: boolean
      failOn: FailOn | null
      timeoutMs: number
      concurrency: number
      inputs: BatchInput[]
    }

function parseIntegerOption(flag: string, raw: string | undefined, max: number): number {
  const value = raw !== undefined && /^\d+$/.test(raw) ? Number(raw) : Number.NaN
  if (!(value >= 1 && value <= max)) {
    throw new Error(`${flag} must be an integer between 1 and ${max}`)
  }
  return value
}

async function readStdinStream(): Promise<string> {
  const chunks: Buffer[] = []
  for await (const chunk of process.stdin) {
    if (Buffer.isBuffer(chunk)) {
      chunks.push(chunk)
    } else if (typeof chunk === "string") {
      chunks.push(Buffer.from(chunk))
    } else {
      chunks.push(Buffer.from(chunk))
    }
  }
  return Buffer.concat(chunks).toString("utf8")
}

export async function parseArgs(
  args: string[],
  readStdin: () => Promise<string> = readStdinStream,
): Promise<ParsedCliArgs> {
  if (args.length === 0 || args[0] === "help") {
    return { kind: "help" }
  }

  let output: OutputFormat = "json"
  let includeCt = false
  let ci = false
  let failOn: FailOn | null = null
  let timeoutMs = DEFAULT_TIMEOUT_MS
  let concurrency = DEFAULT_CONCURRENCY
  let usedStdin = false
  const inputs: BatchInput[] = []
  const pushTarget = (text: string) => inputs.push({ kind: "target", text })

  async function readInput(path: string): Promise<string> {
    if (path === "file:///dev/stdin" || path === "-") {
      if (usedStdin) throw new Error("Standard input can only be read once")
      usedStdin = true
      return readStdin()
    }
    return readFile(path.startsWith("file:") ? fileURLToPath(path) : path, "utf8")
  }

  for (let i = args[0] === "check" ? 1 : 0; i < args.length; i++) {
    const arg = args[i]!
    if (arg === "-h" || arg === "--help") {
      return { kind: "help" }
    } else if (arg === "--include-ct") {
      includeCt = true
    } else if (arg === "--ci") {
      ci = true
    } else if (arg === "--fail-on" || arg.startsWith("--fail-on=")) {
      const next = arg.startsWith("--fail-on=") ? arg.slice("--fail-on=".length) : args[++i]
      if (next !== "affected" && next !== "warning") {
        throw new Error("Invalid --fail-on value. Use affected or warning.")
      }
      failOn = next
    } else if (arg === "--timeout" || arg.startsWith("--timeout=")) {
      const next = arg.startsWith("--timeout=") ? arg.slice("--timeout=".length) : args[++i]
      timeoutMs = parseIntegerOption("--timeout", next, MAX_TIMEOUT_MS)
    } else if (arg === "--concurrency" || arg.startsWith("--concurrency=")) {
      const next = arg.startsWith("--concurrency=") ? arg.slice("--concurrency=".length) : args[++i]
      concurrency = parseIntegerOption("--concurrency", next, MAX_CONCURRENCY)
    } else if (arg === "--output" || arg.startsWith("--output=")) {
      const next = arg.startsWith("--output=") ? arg.slice("--output=".length) : args[++i]
      if (next !== "json" && next !== "text" && next !== "table") {
        throw new Error("Invalid --output value. Use json, text, or table.")
      }
      output = next
    } else if (
      arg === "--targets-file" ||
      arg === "--pem-file" ||
      arg.startsWith("--targets-file=") ||
      arg.startsWith("--pem-file=")
    ) {
      const eqIdx = arg.indexOf("=")
      const flag = eqIdx === -1 ? arg : arg.slice(0, eqIdx)
      const inlinePath = eqIdx === -1 ? undefined : arg.slice(eqIdx + 1)
      const path = inlinePath ?? args[++i]
      if (!path || (inlinePath === undefined && path !== "-" && path.startsWith("-"))) {
        throw new Error(flag + " requires a path")
      }
      const text = await readInput(path)
      if (flag === "--pem-file") {
        inputs.push({ kind: "pem", text })
      } else {
        for (const line of text.split(/\r?\n/)) {
          const target = line.trim()
          if (target && !target.startsWith("#")) pushTarget(target)
        }
      }
    } else if (arg === "--targets") {
      if (i + 1 >= args.length || args[i + 1]!.startsWith("-")) {
        throw new Error("--targets requires at least one target")
      }
      while (i + 1 < args.length && !args[i + 1]!.startsWith("-")) {
        pushTarget(args[++i]!)
      }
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
  return {
    kind: "run",
    output,
    includeCt,
    failOn: failOn ?? (ci ? "affected" : null),
    timeoutMs,
    concurrency,
    inputs,
  }
}

export function exitCodeFor(
  results: readonly Pick<CheckResultItem, "status">[],
  failOn: FailOn | null,
): number {
  if (failOn === null) return 0
  if (results.some((r) => r.status === "error")) return 2
  const failing = results.some(
    (r) => r.status === "affected" || (failOn === "warning" && r.status === "warning"),
  )
  return failing ? 1 : 0
}

function formatDetail(item: CheckResultItem): string {
  const base = item.errorMessage ?? item.reason
  return item.ctError && !item.errorMessage ? `${base}; CT unverified: ${item.ctError}` : base
}

export function formatTableOutput(results: readonly CheckResultItem[]): string {
  const headers = ["STATUS", "TARGET", "ISSUER", "NOT BEFORE", "DETAIL"] as const
  const rows = results.map(
    (r) =>
      [
        r.status.toUpperCase(),
        r.input,
        r.certificate?.issuerCn ?? "-",
        r.certificate?.notBefore ?? "-",
        formatDetail(r),
      ] as const,
  )
  const widths = headers.map((h, col) => Math.max(h.length, ...rows.map((row) => row[col]!.length)))
  const formatRow = (cells: readonly string[]) =>
    cells
      .map((cell, col) => (col < headers.length - 1 ? cell.padEnd(widths[col]!) : cell))
      .join("  ")
  const separator = widths.map((w) => "-".repeat(w)).join("  ")
  return [formatRow(headers), separator, ...rows.map(formatRow)].join("\n")
}

async function hasAnyIndexShard(dir: string): Promise<boolean> {
  try {
    const entries = await readdir(dir)
    return entries.some((name) => /^[0-9a-f]\.bin$/i.test(name))
  } catch {
    return false
  }
}

async function main(): Promise<number> {
  const args = process.argv.slice(2)

  let parsed: ParsedCliArgs
  try {
    parsed = await parseArgs(args)
  } catch (err) {
    console.error(err instanceof Error ? err.message : "Could not read CLI input")
    return 252
  }

  if (parsed.kind === "help") {
    usage()
    return 0
  }

  if (!(await hasAnyIndexShard(SHARD_DIR))) {
    console.error(
      `TLS.zip index shards were not found in ${SHARD_DIR}. Run "pnpm run build:index" to build the local SHA-256 index first.`,
    )
    return 252
  }

  const options = parsed
  const loadShard = createFsShardLoader(SHARD_DIR)
  const ctLookup = createCtLookup()
  const groups = await runWithConcurrency(
    options.inputs,
    options.concurrency,
    async ({ kind, text }) => {
      if (kind === "pem") return checkPemCertificatesLocally(text, loadShard)
      return [
        await checkSingleTarget(text, {
          connector: nodeTcpConnector,
          loadShard,
          includeCt: options.includeCt,
          ctLookup,
          allowPrivateHosts: true,
          timeoutMs: options.timeoutMs,
        }),
      ]
    },
  )
  const results = groups.flat()

  if (options.output === "json") {
    console.log(JSON.stringify({ results, checkedAt: new Date().toISOString() }, null, 2))
  } else if (options.output === "table") {
    console.log(formatTableOutput(results))
  } else {
    for (const r of results) {
      const issuer = r.certificate?.issuerCn ?? "-"
      const nb = r.certificate?.notBefore ?? "-"
      const detail = formatDetail(r)
      console.log(
        `${r.status.toUpperCase().padEnd(8)} ${r.input.padEnd(32)} ${issuer.padEnd(44)} ${nb} (${detail})`,
      )
    }
  }

  return exitCodeFor(results, options.failOn)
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
  process.exitCode = await main()
}
