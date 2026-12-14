#!/usr/bin/env node
import { existsSync, readFileSync, writeFileSync } from "node:fs"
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

// hostState codes: 0 = active (scan daily), 1 = reissued/resolved (skip), 2 = unaffected CA (skip)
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

type Roster = {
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

type ProbeOutcome = {
  status: "affected" | "warning" | "safe" | "error"
  reason: string
  matchedBrand: AffectedBrand | null
  issuerCn: string | null
}

type JsonlRecord = {
  input: string
  status: ProbeOutcome["status"]
  reason: string
  matchedBrand: AffectedBrand | null
  cert: { issuerCn: string } | null
}

const resolver = new Resolver({ timeout: 3500, tries: 2 })

function parseArgs(argv: string[]) {
  let concurrency = 180
  let timeoutMs = 4000
  let fromJsonlDir = ""
  let dateJstOverride = ""
  let updateRoster = true
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!
    if (a === "--concurrency") concurrency = Number(argv[++i]!)
    else if (a === "--timeout") timeoutMs = Number(argv[++i]!)
    else if (a === "--from-jsonl-dir") fromJsonlDir = resolve(argv[++i]!)
    else if (a === "--date-jst") dateJstOverride = argv[++i]!
    else if (a === "--no-update-roster") updateRoster = false
  }
  return { concurrency, timeoutMs, fromJsonlDir, dateJstOverride, updateRoster }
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

function frozenOutcome(state: number, brandCode: number): ProbeOutcome {
  if (state === 1) {
    return {
      status: "safe",
      reason: "reissued_after_remediation",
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

  let activeQueue = 0
  let resolvedSkipped = 0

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
  const roster: Roster = JSON.parse(gunzipSync(readFileSync(ROSTER_PATH)).toString("utf8"))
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
      const out = map.get(host) ?? {
        status: "error",
        reason: "probe_error",
        matchedBrand: null,
        issuerCn: null,
      }
      outcomes[idx] = out
    }
  } else {
    const loadShard = createFsShardLoader(SHARD_DIR)
    const startedAt = Date.now()
    let completed = 0
    let affected = 0
    let resolved = 0
    let error = 0
    console.error(
      `Scanning ${activeIndices.length} active hosts (skipping ${roster.hosts.length - activeIndices.length} green hosts; concurrency=${opts.concurrency}, timeout=${opts.timeoutMs}ms)...`,
    )
    await runWithConcurrency(activeIndices, opts.concurrency, async (idx) => {
      const host = roster.hosts[idx]!
      const out = await probeHost(host, loadShard, opts.timeoutMs)
      completed += 1
      if (out.status === "safe") {
        // Once green (reissued after remediation or migrated to an unaffected CA), freeze and remove from future scans!
        const origBrand = CODE_TO_BRAND[roster.hostBrand[idx]!] ?? out.matchedBrand
        roster.hostState[idx] = 1
        if (origBrand) roster.hostBrand[idx] = BRAND_TO_CODE[origBrand]
        outcomes[idx] = {
          status: "safe",
          reason: "reissued_after_remediation",
          matchedBrand: origBrand,
          issuerCn: out.issuerCn,
        }
        resolved += 1
        newlyResolved += 1
      } else {
        if (out.status === "affected") affected += 1
        else if (out.status === "error") error += 1
        outcomes[idx] = out
      }
      if (completed % 2000 === 0 || completed === activeIndices.length) {
        const sec = ((Date.now() - startedAt) / 1000).toFixed(1)
        console.error(
          `[${completed}/${activeIndices.length}] (${sec}s) affected=${affected} newly_resolved=${resolved} error=${error}`,
        )
      }
      return null
    })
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

await main()
