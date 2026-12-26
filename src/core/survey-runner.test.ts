import { spawnSync } from "node:child_process"
import { readFileSync } from "node:fs"
import { join } from "node:path"
import { gunzipSync } from "node:zlib"
import { describe, expect, it, vi } from "vite-plus/test"
import {
  aggregateSnapshot,
  assertActiveHostsHaveBrand,
  attributeOutcome,
  connectWithFallback,
  freezeHost,
  frozenOutcome,
  type ProbeOutcome,
  type Roster,
} from "../../scripts/run-daily-survey.ts"

function makeRoster(hostState: number[], hostBrand: number[]): Roster {
  return {
    version: 2,
    generatedAt: "2026-12-14T06:10:00Z",
    ctUniqueCerts: 0,
    ctOfficialListMatched: 0,
    categories: ["listed", "group", "public_gov", "public_local", "public_univ", "ov_other"],
    hosts: hostState.map((_, idx) => `host-${idx}.test`),
    hostState,
    hostBrand,
    hostCat: hostState.map(() => 0),
    hostOrg: hostState.map((_, idx) => idx),
    forwardGroups: {
      tse_prime: [],
      tse_standard: [],
      tse_growth: [],
      prefecture: [],
      municipality: [],
      central_gov: [],
      university: [],
      municipality_other: [],
      activetk_gov: [],
      activetk_pref: [],
      activetk_muni: [],
      activetk_other: [],
    },
    listedAllEntities: [],
  }
}

function outcome(status: ProbeOutcome["status"], reason: string): ProbeOutcome {
  return { status, reason, matchedBrand: null, issuerCn: null }
}

function resolver(v4: string[] | Error, v6: string[] | Error) {
  return {
    resolve4: vi.fn(() => (v4 instanceof Error ? Promise.reject(v4) : Promise.resolve(v4))),
    resolve6: vi.fn(() => (v6 instanceof Error ? Promise.reject(v6) : Promise.resolve(v6))),
  }
}

describe("daily survey host states", () => {
  it("counts reissued and migrated hosts as resolved on the scan day and on later days", () => {
    // active -> reissued, active -> migrated, active -> error, active -> affected, frozen 1, frozen 2
    const roster = makeRoster([0, 0, 0, 0, 1, 2], [1, 2, 3, 1, 3, 0])
    assertActiveHostsHaveBrand(roster)
    const probed = [
      outcome("safe", "reissued_after_remediation"),
      outcome("safe", "unaffected_ca"),
      outcome("error", "probe_error"),
      outcome("affected", "official_list_match"),
    ].map((out, idx) => attributeOutcome(roster, idx, out))
    probed.forEach((out, idx) => {
      if (out.status === "safe") freezeHost(roster, idx, out)
    })
    expect(roster.hostState).toEqual([1, 3, 0, 0, 1, 2])
    expect(roster.hostBrand).toEqual([1, 2, 3, 1, 3, 0])

    const frozen = roster.hostState.map((state, idx) =>
      frozenOutcome(state, roster.hostBrand[idx]!),
    )
    const scanDay = [...probed, ...frozen.slice(4)]
    const nextDay = [frozen[0]!, frozen[1]!, probed[2]!, probed[3]!, ...frozen.slice(4)]
    for (const outcomes of [scanDay, nextDay]) {
      const { totals, brands } = aggregateSnapshot(roster, outcomes, "2026-12-26", "")
      expect(totals).toEqual({
        monitored: 6,
        reachable: 5,
        affected: 1,
        warning: 0,
        safe: 4,
        error: 1,
        reissuedAfterRemediation: 3,
        migratedToOtherCa: 1,
        activeQueue: 2,
        resolvedSkipped: 4,
      })
      expect(brands).toEqual({
        JPRS: { affected: 1, reissued: 1, error: 0 },
        SECOM: { affected: 0, reissued: 1, error: 0 },
        "NII UPKI": { affected: 0, reissued: 1, error: 1 },
      })
    }
  })

  it("rejects a roster with an active host that has no brand", () => {
    expect(() => assertActiveHostsHaveBrand(makeRoster([0, 2], [0, 0]))).toThrow("1 active hosts")
    const path = join(process.cwd(), "data", "survey-roster.json.gz")
    const roster: Roster = JSON.parse(gunzipSync(readFileSync(path)).toString("utf8"))
    expect(() => assertActiveHostsHaveBrand(roster)).not.toThrow()
  })
})

// --help keeps every case from starting a scan: options are parsed before the help text is printed.
function runSurveyHelp(...args: string[]) {
  return spawnSync(process.execPath, ["scripts/run-daily-survey.ts", "--help", ...args], {
    encoding: "utf8",
  })
}

describe("--date-jst", () => {
  it("rejects malformed, impossible, and missing dates", () => {
    for (const args of [["nonsense"], ["2026-02-30"], ["2026-99-99"], []]) {
      const result = runSurveyHelp("--date-jst", ...args)
      expect(result.status, args[0]).toBe(1)
      expect(result.stderr, args[0]).toContain("--date-jst must be a valid YYYY-MM-DD date")
    }
  })

  it("accepts a calendar date and an empty string", () => {
    for (const date of ["2026-12-27", "2028-02-29", ""]) {
      expect(runSurveyHelp("--date-jst", date).status, date).toBe(0)
    }
  })
})

describe("connectWithFallback", () => {
  it("tries two IPv4 addresses, then one IPv6 address, and reports the first failure", async () => {
    const dns = resolver(["192.0.2.1", "192.0.2.2", "192.0.2.3"], ["2001:db8::1", "2001:db8::2"])
    const connect = vi.fn((ip: string) => Promise.reject(new Error(`refused ${ip}`)))
    await expect(connectWithFallback("a.test", dns, 1000, connect)).rejects.toThrow(
      "refused 192.0.2.1",
    )
    expect(connect.mock.calls.map(([ip]) => ip)).toEqual(["192.0.2.1", "192.0.2.2", "2001:db8::1"])
  })

  it("skips IPv6 resolution when IPv4 succeeds and falls back when IPv4 has no records", async () => {
    const connect = vi.fn((ip: string) => Promise.resolve(ip))
    const v4 = resolver(["192.0.2.1"], ["2001:db8::1"])
    await expect(connectWithFallback("a.test", v4, 1000, connect)).resolves.toBe("192.0.2.1")
    expect(v4.resolve6).not.toHaveBeenCalled()
    const v6 = resolver(new Error("ENODATA"), ["2001:db8::1"])
    await expect(connectWithFallback("a.test", v6, 1000, connect)).resolves.toBe("2001:db8::1")
  })

  it("limits all attempts together to twice the timeout", async () => {
    vi.useFakeTimers()
    try {
      const dns = resolver(["192.0.2.1", "192.0.2.2"], ["2001:db8::1"])
      const connect = vi.fn(
        (_ip: string, ms: number) =>
          new Promise<never>((_, reject) => setTimeout(() => reject(new Error("timeout")), ms)),
      )
      const settled = expect(connectWithFallback("a.test", dns, 1000, connect)).rejects.toThrow(
        "timeout",
      )
      await vi.advanceTimersByTimeAsync(2000)
      await settled
      expect(connect).toHaveBeenCalledTimes(2)
    } finally {
      vi.useRealTimers()
    }
  })
})
