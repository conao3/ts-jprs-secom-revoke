#!/usr/bin/env node
import { existsSync, readFileSync, writeFileSync } from "node:fs"
import { Resolver } from "node:dns/promises"
import { dirname, join, resolve } from "node:path"
import tls from "node:tls"
import { fileURLToPath } from "node:url"
import { gunzipSync } from "node:zlib"
import { runWithConcurrency } from "../src/core/checker.ts"
import { createFsShardLoader } from "../src/core/node-transport.ts"
import { evaluateCertificate, type AffectedBrand } from "../src/core/revocation-rules.ts"
import { lookupSha256InOfficialList, type ShardLoader } from "../src/core/sha256-index.ts"
import type {
  BrandKey,
  CombinedCategoryKey,
  CombinedCategoryStats,
  ForwardGroupKey,
  ForwardGroupStats,
  SurveyDataset,
  SurveySnapshot,
} from "../src/core/survey.ts"
import { parseX509Der } from "../src/core/x509.ts"

const ROOT_DIR = join(dirname(fileURLToPath(import.meta.url)), "..")
const ROSTER_PATH = join(ROOT_DIR, "data", "survey-roster.json.gz")
const SNAPSHOTS_PATH = join(ROOT_DIR, "src", "data", "survey-snapshots.json")
const SHARD_DIR = join(ROOT_DIR, "public", "data", "tls")

type Roster = {
  version: number
  generatedAt: string
  ctUniqueCerts: number
  ctOfficialListMatched: number
  categories: CombinedCategoryKey[]
  hosts: string[]
  hostCat: number[]
  hostOrg: number[]
  forwardGroups: Record<ForwardGroupKey, number[][]>
  listedAllEntities: [number[], number[]][]
}

type ProbeOutcome = {
  status: "affected" | "warning" | "safe" | "error"
  reason: string
  matchedBrand: AffectedBrand | null
  issuerCn: string | null
}

const resolver = new Resolver({ timeout: 3500, tries: 2 })

function parseArgs(argv: string[]) {
  let concurrency = 180
  let timeoutMs = 4000
  let fromJsonlDir = ""
  let dateJstOverride = ""
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!
    if (a === "--concurrency") concurrency = Number(argv[++i]!)
    else if (a === "--timeout") timeoutMs = Number(argv[++i]!)
    else if (a === "--from-jsonl-dir") fromJsonlDir = resolve(argv[++i]!)
    else if (a === "--date-jst") dateJstOverride = argv[++i]!
  }
  return { concurrency, timeoutMs, fromJsonlDir, dateJstOverride }
}

function currentDateJst(now: Date): string {
  const jst = new Date(now.getTime() + 9 * 60 * 60 * 1000)
  return jst.toISOString().slice(0, 10)
}

async function resolveHost(hostname: string): Promise<string> {
  try {
    const ips = await resolver.resolve4(hostname)
    if (ips.length > 0) return ips[0]!
  } catch (e4) {
    try {
      const ips6 = await resolver.resolve6(hostname)
      if (ips6.length > 0) return ips6[0]!
    } catch {
      throw e4
    }
  }
  throw new Error(`ENOTFOUND ${hostname}`)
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

async function probeHost(
  hostname: string,
  loadShard: ShardLoader,
  timeoutMs: number,
): Promise<ProbeOutcome> {
  try {
    const ip = await resolveHost(hostname)
    const der = await fetchPeerDer(ip, hostname, timeoutMs)
    const cert = await parseX509Der(der)
    const inOfficialList = await lookupSha256InOfficialList(cert.sha256, loadShard)
    const ev = evaluateCertificate({ cert, inOfficialList })
    return {
      status: ev.status,
      reason: ev.reason,
      matchedBrand: ev.matchedBrand,
      issuerCn: cert.issuerCn,
    }
  } catch {
    return {
      status: "error",
      reason: "probe_error",
      matchedBrand: null,
      issuerCn: null,
    }
  }
}

function loadOutcomesFromJsonlDir(dir: string, hosts: readonly string[]): ProbeOutcome[] {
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
      const o: {
        input: string
        status: ProbeOutcome["status"]
        reason: string
        matchedBrand: AffectedBrand | null
        cert: { issuerCn: string } | null
      } = JSON.parse(line)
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
  return hosts.map(
    (h) =>
      map.get(h) ?? {
        status: "error",
        reason: "probe_error",
        matchedBrand: null,
        issuerCn: null,
      },
  )
}

function aggregateSnapshot(
  roster: Roster,
  outcomes: readonly ProbeOutcome[],
  dateJst: string,
  scannedAt: string,
): SurveySnapshot {
  const statusCounts = { affected: 0, warning: 0, safe: 0, error: 0 }
  const brands: Record<BrandKey, { affected: number; reissued: number }> = {
    JPRS: { affected: 0, reissued: 0 },
    SECOM: { affected: 0, reissued: 0 },
    "NII UPKI": { affected: 0, reissued: 0 },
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

  for (let i = 0; i < outcomes.length; i++) {
    const out = outcomes[i]!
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
    } else if (out.status === "safe" && out.reason === "reissued_after_remediation") {
      if (out.matchedBrand && out.matchedBrand in brands) {
        brands[out.matchedBrand].reissued += 1
      }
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

  const forwardGroup = (key: ForwardGroupKey): ForwardGroupStats => {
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
    tse_prime: forwardGroup("tse_prime"),
    tse_standard: forwardGroup("tse_standard"),
    tse_growth: forwardGroup("tse_growth"),
    prefecture: forwardGroup("prefecture"),
    municipality: forwardGroup("municipality"),
    central_gov: forwardGroup("central_gov"),
    university: forwardGroup("university"),
    municipality_other: forwardGroup("municipality_other"),
    activetk_gov: forwardGroup("activetk_gov"),
    activetk_pref: forwardGroup("activetk_pref"),
    activetk_muni: forwardGroup("activetk_muni"),
    activetk_other: forwardGroup("activetk_other"),
  }

  let mainAffected = 0
  let subOrOvOnlyAffected = 0
  for (const [mainIdxs, subIdxs] of roster.listedAllEntities) {
    const ms = evalEntity(mainIdxs)
    const ss = evalEntity(subIdxs)
    if (ms === "affected") mainAffected += 1
    else if (ss === "affected") subOrOvOnlyAffected += 1
  }

  const combinedStats = (cat: CombinedCategoryKey): CombinedCategoryStats => ({
    affectedOrgs: combinedOrgs[cat].size,
    affectedHosts: combinedHosts[cat],
  })
  const combined: SurveySnapshot["combined"] = {
    listed: combinedStats("listed"),
    group: combinedStats("group"),
    public_gov: combinedStats("public_gov"),
    public_local: combinedStats("public_local"),
    public_univ: combinedStats("public_univ"),
    ov_other: combinedStats("ov_other"),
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
  const roster: Roster = JSON.parse(gunzipSync(readFileSync(ROSTER_PATH)).toString("utf8"))
  const now = new Date()
  const dateJst = opts.dateJstOverride || currentDateJst(now)
  const scannedAt = now.toISOString().replace(/\.\d{3}Z$/, "Z")

  let outcomes: ProbeOutcome[]
  if (opts.fromJsonlDir) {
    console.error(`Loading outcomes from ${opts.fromJsonlDir} for ${roster.hosts.length} hosts...`)
    outcomes = loadOutcomesFromJsonlDir(opts.fromJsonlDir, roster.hosts)
  } else {
    const loadShard = createFsShardLoader(SHARD_DIR)
    const startedAt = Date.now()
    let completed = 0
    let affected = 0
    let safe = 0
    let error = 0
    console.error(
      `Scanning ${roster.hosts.length} hosts (concurrency=${opts.concurrency}, timeout=${opts.timeoutMs}ms)...`,
    )
    outcomes = await runWithConcurrency(roster.hosts, opts.concurrency, async (host) => {
      const out = await probeHost(host, loadShard, opts.timeoutMs)
      completed += 1
      if (out.status === "affected") affected += 1
      else if (out.status === "safe") safe += 1
      else if (out.status === "error") error += 1
      if (completed % 2000 === 0 || completed === roster.hosts.length) {
        const sec = ((Date.now() - startedAt) / 1000).toFixed(1)
        console.error(
          `[${completed}/${roster.hosts.length}] (${sec}s) affected=${affected} safe=${safe} error=${error}`,
        )
      }
      return out
    })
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
    `Updated ${SNAPSHOTS_PATH} for ${dateJst}: monitored=${snapshot.totals.monitored}, reachable=${snapshot.totals.reachable}, affected=${snapshot.totals.affected}, reissued=${snapshot.totals.reissuedAfterRemediation}`,
  )
}

await main()
