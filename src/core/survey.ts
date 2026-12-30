export type BrandKey = "JPRS" | "SECOM" | "NII UPKI"

export type ForwardGroupKey =
  | "tse_prime"
  | "tse_standard"
  | "tse_growth"
  | "prefecture"
  | "municipality"
  | "central_gov"
  | "university"
  | "municipality_other"
  | "activetk_gov"
  | "activetk_pref"
  | "activetk_muni"
  | "activetk_other"

export type CombinedCategoryKey =
  | "listed"
  | "group"
  | "public_gov"
  | "public_local"
  | "public_univ"
  | "ov_other"

export type ForwardGroupStats = {
  total: number
  reachable: number
  affected: number
  warning: number
  safe: number
  error: number
}

export type CombinedCategoryStats = {
  affectedOrgs: number
  affectedHosts: number
}

export type BrandSnapshot = {
  affected: number
  /** Reissued or migrated to another CA. */
  reissued: number
  error: number
}

export type CaCountEntry = {
  ca: string
  count: number
}

export type SurveySnapshot = {
  dateJst: string
  scannedAt: string
  /** JST date of the snapshot whose values fill this day; absent if the day was scanned. */
  filledFrom?: string
  totals: {
    monitored: number
    reachable: number
    affected: number
    warning: number
    safe: number
    error: number
    /** Hosts resolved since they were enrolled, by reissuance or by migration to another CA. */
    reissuedAfterRemediation: number
    /** Subset of `reissuedAfterRemediation` known to have migrated; absent if not recorded. */
    migratedToOtherCa?: number
    activeQueue: number
    resolvedSkipped: number
  }
  brands: Record<BrandKey, BrandSnapshot>
  affectedByCa: CaCountEntry[]
  forward: Record<ForwardGroupKey, ForwardGroupStats>
  listedImpact: {
    totalDomestic: number
    mainAffected: number
    subOrOvOnlyAffected: number
    totalAffected: number
  }
  combined: Record<CombinedCategoryKey, CombinedCategoryStats>
}

export type SurveyDataset = {
  version: number
  revocationStartUtc: string
  ctUniqueCerts: number
  ctOfficialListTotal: number
  ctOfficialListMatched: number
  snapshots: SurveySnapshot[]
}

export function affectedRate(stats: { reachable: number; affected: number }): number {
  if (stats.reachable <= 0) return 0
  return (stats.affected / stats.reachable) * 100
}

export function sumForwardGroups(
  forward: Record<ForwardGroupKey, ForwardGroupStats>,
  keys: readonly ForwardGroupKey[],
): ForwardGroupStats {
  const out: ForwardGroupStats = {
    total: 0,
    reachable: 0,
    affected: 0,
    warning: 0,
    safe: 0,
    error: 0,
  }
  for (const key of keys) {
    const g = forward[key]
    out.total += g.total
    out.reachable += g.reachable
    out.affected += g.affected
    out.warning += g.warning
    out.safe += g.safe
    out.error += g.error
  }
  return out
}

export function formatDelta(current: number, previous: number | null): string | null {
  if (previous === null) return null
  const diff = current - previous
  if (diff === 0) return "0"
  return diff > 0 ? `+${diff.toLocaleString("en-US")}` : diff.toLocaleString("en-US")
}

export const SURVEY_FIRST_DATE = "2026-12-14"
export const SURVEY_MIN_END_DATE = "2026-12-27"
export const REVOCATION_DATE_JST = "2026-12-19"

export function addDaysIso(date: string, days: number): string {
  const ms = Date.parse(`${date}T00:00:00Z`) + days * 86_400_000
  return new Date(ms).toISOString().slice(0, 10)
}

export function buildDateSlots(start: string, minEnd: string, latest: string | null): string[] {
  const end = latest !== null && latest > minEnd ? latest : minEnd
  const slots: string[] = []
  for (let date = start; date <= end; date = addDaysIso(date, 1)) {
    slots.push(date)
  }
  return slots
}
