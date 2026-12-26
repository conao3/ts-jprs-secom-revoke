#!/usr/bin/env node
import { existsSync, readFileSync, realpathSync, writeFileSync } from "node:fs"
import { Resolver } from "node:dns/promises"
import { dirname, join, resolve } from "node:path"
import tls from "node:tls"
import { fileURLToPath } from "node:url"
import { gunzipSync, gzipSync } from "node:zlib"
import { runWithConcurrency } from "../src/core/checker.ts"
import { createFsShardLoader } from "../src/core/node-transport.ts"
import { evaluateCertificate, type AffectedBrand } from "../src/core/revocation-rules.ts"
import { lookupSha256InOfficialList, type ShardLoader } from "../src/core/sha256-index.ts"
import type {
  BrandKey,
  CombinedCategoryKey,
  ForwardGroupKey,
  SurveyDataset,
  SurveySnapshot,
} from "../src/core/survey.ts"
import { parseX509Der } from "../src/core/x509.ts"

const ROOT_DIR = join(dirname(fileURLToPath(import.meta.url)), "..")
const ROSTER_PATH = join(ROOT_DIR, "data", "survey-roster.json.gz")
const SNAPSHOTS_PATH = join(ROOT_DIR, "src", "data", "survey-snapshots.json")
const SHARD_DIR = join(ROOT_DIR, "public", "data", "tls")

// hostState codes: 0 = active (scan daily), 1 = resolved (skip), 2 = unaffected CA at baseline (skip),
// 3 = resolved by migrating to an unaffected CA (skip). Code 1 does not record how the host was
// resolved, so it may include migrations; only code 3 counts toward totals.migratedToOtherCa.
// hostBrand codes: 0 = none, 1 = JPRS, 2 = SECOM, 3 = NII UPKI
const CODE_TO_BRAND: Record<number, BrandKey | null> = {
  0: null,
  1: "JPRS",
  2: "SECOM",
  3: "NII UPKI",
}
const BRAND_TO_CODE: Record<BrandKey, number> = {
  JPRS: 1,
  SECOM: 2,
  "NII UPKI": 3,
}

export type Roster = {
  version: number
  generatedAt: string
  ctUniqueCerts: number
  ctOfficialListMatched: number
  categories: CombinedCategoryKey[]
  hosts: string[]
  hostState: number[]
  hostBrand: number[]
  hostCat: number[]
  hostOrg: number[]
  forwardGroups: Record<ForwardGroupKey, number[][]>
  listedAllEntities: [number[], number[]][]
}

export type ProbeOutcome = {
  status: "affected" | "warning" | "safe" | "error"
  reason: string
  matchedBrand: AffectedBrand | null
  issuerCn: string | null
  errorCause?: string
}

type JsonlRecord = {
  input: string
  status: ProbeOutcome["status"]
  reason: string
  matchedBrand: AffectedBrand | null
  cert: { issuerCn: string } | null
}

const primaryResolver = new Resolver({ timeout: 3500, tries: 2 })
const retryResolver = new Resolver({ timeout: 5000, tries: 3 })

const HELP_TEXT = `Usage: node scripts/run-daily-survey.ts [options]

Options:
  --concurrency <n>        Pass 1 concurrency (default 180)
  --timeout <ms>           Pass 1 TLS timeout (default 4000)
  --retries <n>            Retry passes for hosts that returned "error" (default 1)
  --retry-concurrency <n>  Retry pass concurrency, clamped to <= --concurrency (default 40)
  --retry-timeout <ms>     Retry pass TLS timeout (default 10000)
  --from-jsonl-dir <dir>   Load outcomes from existing JSONL scan results instead of probing
  --date-jst <YYYY-MM-DD>  Override the snapshot date (JST)
  --no-update-roster       Do not persist newly resolved hosts to the roster
  -h, --help               Show this help
`

function parsePositiveInt(name: string, raw: string | undefined, min: number): number {
  const n = Number(raw)
  if (!Number.isInteger(n) || n < min) {
    throw new Error(`${name} must be an integer >= ${min} (got ${String(raw)})`)
  }
  return n
}

/** An empty string selects the current JST date. */
function parseDateJst(name: string, raw: string | undefined): string {
  if (raw === "") return raw
  const ms = /^\d{4}-\d{2}-\d{2}$/.test(raw ?? "") ? Date.parse(`${raw}T00:00:00Z`) : Number.NaN
  if (raw === undefined || Number.isNaN(ms) || new Date(ms).toISOString().slice(0, 10) !== raw) {
    throw new Error(`${name} must be a valid YYYY-MM-DD date (got ${String(raw)})`)
  }
  return raw
}

function parseArgs(argv: string[]) {
  let concurrency = 180
  let timeoutMs = 4000
  let retries = 1
  let retryConcurrency = 40
  let retryTimeoutMs = 10000
  let fromJsonlDir = ""
  let dateJstOverride = ""
  let updateRoster = true
  let help = false
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!
    if (a === "--concurrency") concurrency = parsePositiveInt(a, argv[++i], 1)
    else if (a === "--timeout") timeoutMs = parsePositiveInt(a, argv[++i], 1)
    else if (a === "--retries") retries = parsePositiveInt(a, argv[++i], 0)
    else if (a === "--retry-concurrency") retryConcurrency = parsePositiveInt(a, argv[++i], 1)
    else if (a === "--retry-timeout") retryTimeoutMs = parsePositiveInt(a, argv[++i], 1)
    else if (a === "--from-jsonl-dir") fromJsonlDir = resolve(argv[++i]!)
    else if (a === "--date-jst") dateJstOverride = parseDateJst(a, argv[++i])
    else if (a === "--no-update-roster") updateRoster = false
    else if (a === "-h" || a === "--help") help = true
    else throw new Error(`Unknown option: ${a}`)
  }
  retryConcurrency = Math.min(retryConcurrency, concurrency)
  return {
    concurrency,
    timeoutMs,
    retries,
    retryConcurrency,
    retryTimeoutMs,
    fromJsonlDir,
    dateJstOverride,
    updateRoster,
    help,
  }
}

function currentDateJst(now: Date): string {
  const jst = new Date(now.getTime() + 9 * 60 * 60 * 1000)
  return jst.toISOString().slice(0, 10)
}

type AddressResolver = {
  resolve4(hostname: string): Promise<string[]>
  resolve6(hostname: string): Promise<string[]>
}

const MAX_IPV4_ATTEMPTS = 2
const MAX_IPV6_ATTEMPTS = 1

/**
 * Tries up to two IPv4 addresses, then one IPv6 address, and returns the first success.
 * Connection attempts share a budget of twice `timeoutMs`; the first failure is reported.
 */
export async function connectWithFallback<T>(
  hostname: string,
  resolver: AddressResolver,
  timeoutMs: number,
  connect: (ip: string, timeoutMs: number) => Promise<T>,
): Promise<T> {
  let firstError: unknown = null
  let remainingMs = timeoutMs * 2
  const families = [
    { resolve: () => resolver.resolve4(hostname), limit: MAX_IPV4_ATTEMPTS },
    { resolve: () => resolver.resolve6(hostname), limit: MAX_IPV6_ATTEMPTS },
  ]
  for (const { resolve: resolveIps, limit } of families) {
    if (remainingMs <= 0) break
    let ips: string[] = []
    try {
      ips = await resolveIps()
    } catch (err) {
      firstError ??= err
    }
    for (const ip of ips.slice(0, limit)) {
      if (remainingMs <= 0) break
      const startedAt = Date.now()
      try {
        return await connect(ip, Math.min(timeoutMs, remainingMs))
      } catch (err) {
        firstError ??= err
        remainingMs -= Date.now() - startedAt
      }
    }
  }
  throw firstError ?? new Error(`ENOTFOUND ${hostname}`)
}

function fetchPeerDer(ip: string, hostname: string, timeoutMs: number): Promise<Uint8Array> {
  return new Promise((resolvePromise, reject) => {
    let settled = false
    const finish = (err: Error | null, value?: Uint8Array) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      socket.destroy()
      if (err) reject(err)
      else resolvePromise(value!)
    }
    const socket = tls.connect(
      {
        host: ip,
        port: 443,
        servername: hostname,
        rejectUnauthorized: false,
        ALPNProtocols: ["http/1.1"],
      },
      () => {
        try {
          const peer = socket.getPeerCertificate(true)
          if (!peer || !peer.raw || peer.raw.length === 0) {
            finish(new Error("No peer certificate"))
            return
          }
          finish(
            null,
            new Uint8Array(peer.raw.buffer, peer.raw.byteOffset, peer.raw.byteLength).slice(),
          )
        } catch (err) {
          finish(err instanceof Error ? err : new Error(String(err)))
        }
      },
    )
    const timer = setTimeout(() => finish(new Error("TLS timeout")), timeoutMs)
    socket.once("error", (err) => finish(err))
  })
}

function describeProbeError(err: unknown): string {
  if (err && typeof err === "object") {
    const code = (err as { code?: unknown }).code
    if (typeof code === "string" && code) return code
  }
  const message = err instanceof Error ? err.message : String(err)
  if (message.startsWith("ENOTFOUND")) return "ENOTFOUND"
  return message.slice(0, 80) || "unknown"
}

async function probeHost(
  hostname: string,
  loadShard: ShardLoader,
  timeoutMs: number,
  resolver: Resolver,
): Promise<ProbeOutcome> {
  try {
    const der = await connectWithFallback(hostname, resolver, timeoutMs, (ip, attemptMs) =>
      fetchPeerDer(ip, hostname, attemptMs),
    )
    const cert = await parseX509Der(der)
    const inOfficialList = await lookupSha256InOfficialList(cert.sha256, loadShard)
    const ev = evaluateCertificate({ cert, inOfficialList })
    return {
      status: ev.status,
      reason: ev.reason,
      matchedBrand: ev.matchedBrand,
      issuerCn: cert.issuerCn,
    }
  } catch (err) {
    return {
      status: "error",
      reason: "probe_error",
      matchedBrand: null,
      issuerCn: null,
      errorCause: describeProbeError(err),
    }
  }
}

export function frozenOutcome(state: number, brandCode: number): ProbeOutcome {
  if (state === 1 || state === 3) {
    return {
      status: "safe",
      reason: state === 3 ? "migrated_to_other_ca" : "reissued_after_remediation",
      matchedBrand: CODE_TO_BRAND[brandCode] ?? null,
      issuerCn: null,
    }
  }
  return {
    status: "safe",
    reason: "unaffected_ca",
    matchedBrand: null,
    issuerCn: null,
  }
}

/** The brand totals only add up when every host still being scanned has a known brand. */
export function assertActiveHostsHaveBrand(roster: Roster): void {
  const missing = roster.hostState.filter(
    (state, idx) => state === 0 && !CODE_TO_BRAND[roster.hostBrand[idx]!],
  ).length
  if (missing > 0) {
    throw new Error(`${missing} active hosts in the survey roster have no brand (hostBrand = 0)`)
  }
}

/** Attributes a probe result of an active host to the brand it was enrolled with. */
export function attributeOutcome(roster: Roster, idx: number, out: ProbeOutcome): ProbeOutcome {
  const enrolledBrand = CODE_TO_BRAND[roster.hostBrand[idx]!] ?? null
  if (out.status === "safe") {
    return {
      ...out,
      reason: out.reason === "unaffected_ca" ? "migrated_to_other_ca" : out.reason,
      matchedBrand: enrolledBrand ?? out.matchedBrand,
    }
  }
  return { ...out, matchedBrand: out.matchedBrand ?? enrolledBrand }
}

/** Excludes a resolved host from later scans. */
export function freezeHost(roster: Roster, idx: number, out: ProbeOutcome): void {
  roster.hostState[idx] = out.reason === "migrated_to_other_ca" ? 3 : 1
  if (out.matchedBrand) roster.hostBrand[idx] = BRAND_TO_CODE[out.matchedBrand]
}

function loadJsonlMap(dir: string): Map<string, ProbeOutcome> {
  const map = new Map<string, ProbeOutcome>()
  const files = [
    "forward_all_scan.jsonl",
    "ct_tier1_scan.jsonl",
    "ct_ov_other_scan.jsonl",
    "ct_tier2_scan.jsonl",
    "activetk_scan.jsonl",
  ]
  for (const name of files) {
    const fp = join(dir, name)
    if (!existsSync(fp)) continue
    for (const line of readFileSync(fp, "utf8").split(/\r?\n/)) {
      if (!line.trim()) continue
      const o: JsonlRecord = JSON.parse(line)
      const key = o.input.toLowerCase()
      const existing = map.get(key)
      if (!existing || (existing.status === "error" && o.status !== "error")) {
        map.set(key, {
          status: o.status,
          reason: o.reason,
          matchedBrand: o.matchedBrand,
          issuerCn: o.cert?.issuerCn ?? null,
        })
      }
    }
  }
  return map
}

export function aggregateSnapshot(
  roster: Roster,
  outcomes: readonly ProbeOutcome[],
  dateJst: string,
  scannedAt: string,
): SurveySnapshot {
  const statusCounts = { affected: 0, warning: 0, safe: 0, error: 0 }
  const brands: Record<BrandKey, { affected: number; reissued: number; error: number }> = {
    JPRS: { affected: 0, reissued: 0, error: 0 },
    SECOM: { affected: 0, reissued: 0, error: 0 },
    "NII UPKI": { affected: 0, reissued: 0, error: 0 },
  }
  const caCounts = new Map<string, number>()
  const combinedHosts: Record<CombinedCategoryKey, number> = {
    listed: 0,
    group: 0,
    public_gov: 0,
    public_local: 0,
    public_univ: 0,
    ov_other: 0,
  }
  const combinedOrgs: Record<CombinedCategoryKey, Set<number>> = {
    listed: new Set(),
    group: new Set(),
    public_gov: new Set(),
    public_local: new Set(),
    public_univ: new Set(),
    ov_other: new Set(),
  }

  let activeQueue = 0
  let resolvedSkipped = 0
  let migratedToOtherCa = 0

  for (let i = 0; i < outcomes.length; i++) {
    const out = outcomes[i]!
    const state = roster.hostState[i]!
    if (state === 0) activeQueue += 1
    else resolvedSkipped += 1

    statusCounts[out.status] += 1
    if (out.status === "affected") {
      if (out.matchedBrand && out.matchedBrand in brands) {
        brands[out.matchedBrand].affected += 1
      }
      if (out.issuerCn) {
        caCounts.set(out.issuerCn, (caCounts.get(out.issuerCn) ?? 0) + 1)
      }
      const cat = roster.categories[roster.hostCat[i]!]!
      combinedHosts[cat] += 1
      combinedOrgs[cat].add(roster.hostOrg[i]!)
    } else if (
      out.status === "safe" &&
      (out.reason === "reissued_after_remediation" || out.reason === "migrated_to_other_ca")
    ) {
      if (out.reason === "migrated_to_other_ca") migratedToOtherCa += 1
      if (out.matchedBrand && out.matchedBrand in brands) {
        brands[out.matchedBrand].reissued += 1
      }
    } else if (out.status === "error") {
      const origBrand = CODE_TO_BRAND[roster.hostBrand[i]!]
      if (origBrand) brands[origBrand].error += 1
    }
  }

  const evalEntity = (idxs: readonly number[]): "affected" | "warning" | "safe" | "error" => {
    let hasWarning = false
    let hasSafe = false
    for (const idx of idxs) {
      const st = outcomes[idx]?.status
      if (st === "affected") return "affected"
      if (st === "warning") hasWarning = true
      else if (st === "safe") hasSafe = true
    }
    if (hasWarning) return "warning"
    if (hasSafe) return "safe"
    return "error"
  }

  const summarizeGroup = (key: ForwardGroupKey) => {
    const entities = roster.forwardGroups[key]
    const c = { affected: 0, warning: 0, safe: 0, error: 0 }
    for (const idxs of entities) {
      c[evalEntity(idxs)] += 1
    }
    return {
      total: entities.length,
      reachable: c.affected + c.warning + c.safe,
      affected: c.affected,
      warning: c.warning,
      safe: c.safe,
      error: c.error,
    }
  }

  const forward: SurveySnapshot["forward"] = {
    tse_prime: summarizeGroup("tse_prime"),
    tse_standard: summarizeGroup("tse_standard"),
    tse_growth: summarizeGroup("tse_growth"),
    prefecture: summarizeGroup("prefecture"),
    municipality: summarizeGroup("municipality"),
    central_gov: summarizeGroup("central_gov"),
    university: summarizeGroup("university"),
    municipality_other: summarizeGroup("municipality_other"),
    activetk_gov: summarizeGroup("activetk_gov"),
    activetk_pref: summarizeGroup("activetk_pref"),
    activetk_muni: summarizeGroup("activetk_muni"),
    activetk_other: summarizeGroup("activetk_other"),
  }

  let mainAffected = 0
  let subOrOvOnlyAffected = 0
  for (const [mainIdxs, subIdxs] of roster.listedAllEntities) {
    const ms = evalEntity(mainIdxs)
    const ss = evalEntity(subIdxs)
    if (ms === "affected") mainAffected += 1
    else if (ss === "affected") subOrOvOnlyAffected += 1
  }

  const combined: SurveySnapshot["combined"] = {
    listed: { affectedOrgs: combinedOrgs.listed.size, affectedHosts: combinedHosts.listed },
    group: { affectedOrgs: combinedOrgs.group.size, affectedHosts: combinedHosts.group },
    public_gov: {
      affectedOrgs: combinedOrgs.public_gov.size,
      affectedHosts: combinedHosts.public_gov,
    },
    public_local: {
      affectedOrgs: combinedOrgs.public_local.size,
      affectedHosts: combinedHosts.public_local,
    },
    public_univ: {
      affectedOrgs: combinedOrgs.public_univ.size,
      affectedHosts: combinedHosts.public_univ,
    },
    ov_other: {
      affectedOrgs: combinedOrgs.ov_other.size,
      affectedHosts: combinedHosts.ov_other,
    },
  }

  const affectedByCa = [...caCounts.entries()]
    .map(([ca, count]) => ({ ca, count }))
    .toSorted((a, b) => b.count - a.count || a.ca.localeCompare(b.ca))

  return {
    dateJst,
    scannedAt,
    totals: {
      monitored: roster.hosts.length,
      reachable: statusCounts.affected + statusCounts.warning + statusCounts.safe,
      affected: statusCounts.affected,
      warning: statusCounts.warning,
      safe: statusCounts.safe,
      error: statusCounts.error,
      reissuedAfterRemediation:
        brands.JPRS.reissued + brands.SECOM.reissued + brands["NII UPKI"].reissued,
      migratedToOtherCa,
      activeQueue,
      resolvedSkipped,
    },
    brands,
    affectedByCa,
    forward,
    listedImpact: {
      totalDomestic: roster.listedAllEntities.length,
      mainAffected,
      subOrOvOnlyAffected,
      totalAffected: mainAffected + subOrOvOnlyAffected,
    },
    combined,
  }
}

async function main() {
  const opts = parseArgs(process.argv.slice(2))
  if (opts.help) {
    process.stdout.write(HELP_TEXT)
    return
  }
  const roster: Roster = JSON.parse(gunzipSync(readFileSync(ROSTER_PATH)).toString("utf8"))
  assertActiveHostsHaveBrand(roster)
  const now = new Date()
  const dateJst = opts.dateJstOverride || currentDateJst(now)
  const scannedAt = now.toISOString().replace(/\.\d{3}Z$/, "Z")

  const activeIndices: number[] = []
  const outcomes: ProbeOutcome[] = Array.from({ length: roster.hosts.length })
  for (let i = 0; i < roster.hosts.length; i++) {
    const state = roster.hostState[i]!
    if (state === 0) {
      activeIndices.push(i)
    } else {
      outcomes[i] = frozenOutcome(state, roster.hostBrand[i]!)
    }
  }

  let newlyResolved = 0
  if (opts.fromJsonlDir) {
    console.error(
      `Loading outcomes from ${opts.fromJsonlDir} for ${activeIndices.length} active hosts (skipping ${roster.hosts.length - activeIndices.length} resolved hosts)...`,
    )
    const map = loadJsonlMap(opts.fromJsonlDir)
    for (const idx of activeIndices) {
      const host = roster.hosts[idx]!
      const out: ProbeOutcome = map.get(host) ?? {
        status: "error",
        reason: "probe_error",
        matchedBrand: null,
        issuerCn: null,
      }
      outcomes[idx] = attributeOutcome(roster, idx, out)
    }
  } else {
    const loadShard = createFsShardLoader(SHARD_DIR)
    const recordOutcome = (idx: number, probed: ProbeOutcome): void => {
      const out = attributeOutcome(roster, idx, probed)
      outcomes[idx] = out
      if (out.status === "safe") {
        freezeHost(roster, idx, out)
        newlyResolved += 1
      }
    }
    const countStatuses = () => {
      let affected = 0
      let error = 0
      for (const idx of activeIndices) {
        const st = outcomes[idx]?.status
        if (st === "affected") affected += 1
        else if (st === "error") error += 1
      }
      return { affected, error }
    }

    const startedAt = Date.now()
    let completed = 0
    console.error(
      `Pass 1: scanning ${activeIndices.length} active hosts (skipping ${roster.hosts.length - activeIndices.length} green hosts; concurrency=${opts.concurrency}, timeout=${opts.timeoutMs}ms)...`,
    )
    await runWithConcurrency(activeIndices, opts.concurrency, async (idx) => {
      recordOutcome(
        idx,
        await probeHost(roster.hosts[idx]!, loadShard, opts.timeoutMs, primaryResolver),
      )
      completed += 1
      if (completed % 2000 === 0 || completed === activeIndices.length) {
        const sec = ((Date.now() - startedAt) / 1000).toFixed(1)
        const c = countStatuses()
        console.error(
          `[${completed}/${activeIndices.length}] (${sec}s) affected=${c.affected} newly_resolved=${newlyResolved} error=${c.error}`,
        )
      }
      return null
    })

    for (let pass = 1; pass <= opts.retries; pass++) {
      const retryIndices = activeIndices.filter((idx) => outcomes[idx]?.status === "error")
      if (retryIndices.length === 0) break
      const passStartedAt = Date.now()
      const resolvedBefore = newlyResolved
      console.error(
        `Retry pass ${pass}/${opts.retries}: re-probing ${retryIndices.length} error hosts (concurrency=${opts.retryConcurrency}, timeout=${opts.retryTimeoutMs}ms)...`,
      )
      await runWithConcurrency(retryIndices, opts.retryConcurrency, async (idx) => {
        const out = await probeHost(
          roster.hosts[idx]!,
          loadShard,
          opts.retryTimeoutMs,
          retryResolver,
        )
        // Keep the latest error cause when a retry still fails; otherwise record the recovered outcome.
        recordOutcome(idx, out)
        return null
      })
      const stillError = retryIndices.filter((idx) => outcomes[idx]?.status === "error").length
      const sec = ((Date.now() - passStartedAt) / 1000).toFixed(1)
      console.error(
        `Retry pass ${pass} done (${sec}s): recovered=${retryIndices.length - stillError} (newly_resolved=${newlyResolved - resolvedBefore}) still_error=${stillError}`,
      )
    }

    const causes = new Map<string, number>()
    for (const idx of activeIndices) {
      const out = outcomes[idx]
      if (out?.status !== "error") continue
      const cause = out.errorCause ?? "unknown"
      causes.set(cause, (causes.get(cause) ?? 0) + 1)
    }
    const final = countStatuses()
    console.error(
      `Scan finished: affected=${final.affected} newly_resolved=${newlyResolved} error=${final.error}`,
    )
    if (causes.size > 0) {
      const top = [...causes.entries()].toSorted((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
      console.error("Remaining error causes:")
      for (const [cause, count] of top.slice(0, 10)) {
        console.error(`  ${String(count).padStart(6)}  ${cause}`)
      }
      if (top.length > 10) {
        const rest = top.slice(10).reduce((acc, [, count]) => acc + count, 0)
        console.error(`  ${String(rest).padStart(6)}  (${top.length - 10} other causes)`)
      }
    }
  }

  if (opts.updateRoster && newlyResolved > 0) {
    const gz = gzipSync(Buffer.from(JSON.stringify(roster), "utf8"), { level: 9 })
    writeFileSync(ROSTER_PATH, gz)
    console.error(
      `Froze ${newlyResolved} newly resolved green hosts in ${ROSTER_PATH} (next scan queue: ${activeIndices.length - newlyResolved})`,
    )
  }

  const snapshot = aggregateSnapshot(roster, outcomes, dateJst, scannedAt)
  const dataset: SurveyDataset = JSON.parse(readFileSync(SNAPSHOTS_PATH, "utf8"))
  const existingIdx = dataset.snapshots.findIndex((s) => s.dateJst === dateJst)
  if (existingIdx >= 0) {
    dataset.snapshots[existingIdx] = snapshot
  } else {
    dataset.snapshots.push(snapshot)
    dataset.snapshots.sort((a, b) => a.dateJst.localeCompare(b.dateJst))
  }

  writeFileSync(SNAPSHOTS_PATH, `${JSON.stringify(dataset, null, 2)}\n`, "utf8")
  console.error(
    `Updated ${SNAPSHOTS_PATH} for ${dateJst}: baseline=${snapshot.totals.monitored}, affected=${snapshot.totals.affected}, reissued=${snapshot.totals.reissuedAfterRemediation}, next_queue=${snapshot.totals.activeQueue}, skipped_green=${snapshot.totals.resolvedSkipped}`,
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
