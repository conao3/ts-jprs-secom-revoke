import { describe, expect, it } from "vite-plus/test"
import dataset from "../data/survey-snapshots.json"
import {
  addDaysIso,
  affectedRate,
  buildDateSlots,
  formatDelta,
  sumForwardGroups,
  SURVEY_FIRST_DATE,
  SURVEY_MIN_END_DATE,
  type BrandKey,
  type BrandSnapshot,
  type CombinedCategoryKey,
  type ForwardGroupKey,
  type SurveyDataset,
  type SurveySnapshot,
} from "./survey.ts"

const DATASET: SurveyDataset = dataset

const FORWARD_KEYS: readonly ForwardGroupKey[] = [
  "tse_prime",
  "tse_standard",
  "tse_growth",
  "prefecture",
  "municipality",
  "central_gov",
  "university",
  "municipality_other",
  "activetk_gov",
  "activetk_pref",
  "activetk_muni",
  "activetk_other",
]

const COMBINED_KEYS: readonly CombinedCategoryKey[] = [
  "listed",
  "group",
  "public_gov",
  "public_local",
  "public_univ",
  "ov_other",
]

const BRANDS: readonly BrandKey[] = ["JPRS", "SECOM", "NII UPKI"]

function unaffectedHosts(t: SurveySnapshot["totals"]): number {
  return t.safe - t.reissuedAfterRemediation
}

function affectedCaHosts(t: SurveySnapshot["totals"]): number {
  return t.affected + t.warning + t.reissuedAfterRemediation + t.error
}

function brandTotal(b: BrandSnapshot): number {
  return b.affected + b.reissued + b.error
}

describe("affectedRate", () => {
  it("returns a percentage of reachable entries", () => {
    expect(affectedRate({ reachable: 1061, affected: 263 })).toBeCloseTo(24.788, 3)
  })

  it("returns 0 when nothing is reachable", () => {
    expect(affectedRate({ reachable: 0, affected: 5 })).toBe(0)
  })
})

describe("sumForwardGroups", () => {
  it("sums every counter of the selected groups", () => {
    const latest = DATASET.snapshots.at(-1)
    expect(latest).toBeDefined()
    if (!latest) return
    const total = sumForwardGroups(latest.forward, ["tse_prime", "tse_standard", "tse_growth"])
    expect(total.total).toBe(3696)
    expect(total.affected + total.warning + total.safe).toBe(total.reachable)
    expect(total.reachable + total.error).toBe(total.total)
  })

  it("returns zeros for an empty selection", () => {
    const latest = DATASET.snapshots[0]
    if (!latest) return
    expect(sumForwardGroups(latest.forward, [])).toEqual({
      total: 0,
      reachable: 0,
      affected: 0,
      warning: 0,
      safe: 0,
      error: 0,
    })
  })
})

describe("formatDelta", () => {
  it("returns null without a previous value", () => {
    expect(formatDelta(18248, null)).toBeNull()
  })

  it("formats signed, grouped differences", () => {
    expect(formatDelta(17836, 18248)).toBe("-412")
    expect(formatDelta(19248, 18248)).toBe("+1,000")
    expect(formatDelta(18248, 18248)).toBe("0")
  })
})

describe("buildDateSlots", () => {
  it("covers the first two weeks before any later snapshot", () => {
    const slots = buildDateSlots(SURVEY_FIRST_DATE, SURVEY_MIN_END_DATE, "2026-12-14")
    expect(slots).toHaveLength(14)
    expect(slots[0]).toBe("2026-12-14")
    expect(slots.at(-1)).toBe("2026-12-27")
  })

  it("expands past the minimum end date and across months", () => {
    const slots = buildDateSlots(SURVEY_FIRST_DATE, SURVEY_MIN_END_DATE, "2027-01-02")
    expect(slots).toHaveLength(20)
    expect(slots.at(-1)).toBe("2027-01-02")
    expect(addDaysIso("2026-12-31", 1)).toBe("2027-01-01")
  })
})

describe("survey-snapshots.json", () => {
  it("has a valid header", () => {
    expect(DATASET.version).toBe(1)
    expect(DATASET.revocationStartUtc).toBe("2026-12-18T15:00:00Z")
    expect(DATASET.ctOfficialListMatched).toBeLessThanOrEqual(DATASET.ctOfficialListTotal)
    expect(DATASET.snapshots.length).toBeGreaterThan(0)
  })

  it("keeps snapshots unique and sorted by JST date", () => {
    const dates = DATASET.snapshots.map((snapshot) => snapshot.dateJst)
    for (const date of dates) expect(date).toMatch(/^\d{4}-\d{2}-\d{2}$/)
    expect(dates).toEqual(dates.toSorted())
    expect(new Set(dates).size).toBe(dates.length)
    expect(dates[0]).toBe(SURVEY_FIRST_DATE)
  })

  it("fills a missed day with the values of a scanned day", () => {
    for (const { dateJst, filledFrom, ...values } of DATASET.snapshots) {
      if (filledFrom === undefined) continue
      const source = DATASET.snapshots.find((snapshot) => snapshot.dateJst === filledFrom)
      expect(source, dateJst).toBeDefined()
      expect(source?.filledFrom, dateJst).toBeUndefined()
      expect({ ...values, dateJst: filledFrom }, dateJst).toEqual(source)
    }
  })

  for (const snapshot of DATASET.snapshots) {
    describe(snapshot.dateJst, () => {
      const { totals } = snapshot

      it("has consistent totals", () => {
        expect(Number.isNaN(Date.parse(snapshot.scannedAt))).toBe(false)
        expect(totals.affected + totals.warning + totals.safe + totals.error).toBe(totals.monitored)
        expect(totals.affected + totals.warning + totals.safe).toBe(totals.reachable)
        expect(totals.reissuedAfterRemediation).toBeLessThanOrEqual(totals.safe)
        expect(totals.migratedToOtherCa ?? 0).toBeLessThanOrEqual(totals.reissuedAfterRemediation)
        expect(totals.activeQueue + totals.resolvedSkipped).toBe(totals.monitored)
      })

      it("splits affected and reissued hosts by brand", () => {
        expect(Object.keys(snapshot.brands).toSorted()).toEqual([...BRANDS].toSorted())
        const affected = BRANDS.reduce((acc, brand) => acc + snapshot.brands[brand].affected, 0)
        const reissued = BRANDS.reduce((acc, brand) => acc + snapshot.brands[brand].reissued, 0)
        const error = BRANDS.reduce((acc, brand) => acc + snapshot.brands[brand].error, 0)
        expect(affected).toBe(totals.affected)
        expect(reissued).toBe(totals.reissuedAfterRemediation)
        expect(error).toBe(totals.error)
      })

      it("counts affected hosts by issuing CA", () => {
        const sum = snapshot.affectedByCa.reduce((acc, entry) => acc + entry.count, 0)
        expect(sum).toBeLessThanOrEqual(totals.affected)
        for (const entry of snapshot.affectedByCa) {
          expect(entry.ca).not.toBe("")
          expect(entry.count).toBeGreaterThan(0)
        }
      })

      it("has every forward group with consistent counters", () => {
        expect(Object.keys(snapshot.forward).toSorted()).toEqual([...FORWARD_KEYS].toSorted())
        for (const key of FORWARD_KEYS) {
          const g = snapshot.forward[key]
          expect(g.affected + g.warning + g.safe, key).toBe(g.reachable)
          expect(g.reachable + g.error, key).toBe(g.total)
        }
      })

      it("has every combined category and listed impact", () => {
        expect(Object.keys(snapshot.combined).toSorted()).toEqual([...COMBINED_KEYS].toSorted())
        for (const key of COMBINED_KEYS) {
          const c = snapshot.combined[key]
          expect(c.affectedOrgs, key).toBeLessThanOrEqual(c.affectedHosts)
        }
        const impact = snapshot.listedImpact
        expect(impact.mainAffected + impact.subOrOvOnlyAffected).toBe(impact.totalAffected)
        expect(impact.totalAffected).toBeLessThanOrEqual(impact.totalDomestic)
      })
    })
  }

  describe("across snapshots", () => {
    const snapshots = DATASET.snapshots
    const first = snapshots[0]!

    it("keeps the monitored population fixed", () => {
      for (const snapshot of snapshots) {
        expect(snapshot.totals.monitored, snapshot.dateJst).toBe(first.totals.monitored)
      }
    })

    it("keeps the initially unaffected CA hosts fixed", () => {
      for (const snapshot of snapshots) {
        expect(unaffectedHosts(snapshot.totals), snapshot.dateJst).toBe(
          unaffectedHosts(first.totals),
        )
      }
    })

    it("keeps the affected-CA denominator fixed", () => {
      for (const snapshot of snapshots) {
        expect(affectedCaHosts(snapshot.totals), snapshot.dateJst).toBe(
          affectedCaHosts(first.totals),
        )
      }
    })

    it("keeps the combined brand and warning denominator fixed", () => {
      const firstBrandSum =
        BRANDS.reduce((acc, brand) => acc + brandTotal(first.brands[brand]), 0) +
        first.totals.warning
      for (const snapshot of snapshots) {
        const currentBrandSum =
          BRANDS.reduce((acc, brand) => acc + brandTotal(snapshot.brands[brand]), 0) +
          snapshot.totals.warning
        expect(currentBrandSum, snapshot.dateJst).toBe(firstBrandSum)
      }
    })

    it("never decreases the reissued count", () => {
      for (let i = 1; i < snapshots.length; i++) {
        expect(
          snapshots[i]!.totals.reissuedAfterRemediation,
          snapshots[i]!.dateJst,
        ).toBeGreaterThanOrEqual(snapshots[i - 1]!.totals.reissuedAfterRemediation)
      }
    })
  })
})
