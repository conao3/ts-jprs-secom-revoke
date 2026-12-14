import { describe, expect, it } from "vite-plus/test"
import { LAB_DEFAULTS, parseLabQuery, PRESET_EPOCH_MS, serializeLabQuery } from "./lab-query.ts"

describe("lab query", () => {
  it("uses the TLS remediation time as the preset epoch", () => {
    expect(PRESET_EPOCH_MS).toBe(1793876220000)
    expect(new Date(PRESET_EPOCH_MS).toISOString()).toBe("2026-11-05T10:57:00.000Z")
  })

  it("parses an empty query as defaults", () => {
    expect(parseLabQuery("")).toEqual(LAB_DEFAULTS)
    expect(parseLabQuery("?")).toEqual(LAB_DEFAULTS)
  })

  it("parses valid parameters", () => {
    expect(parseLabQuery("?epoch=1762339020000&count=20&offset=-1")).toEqual({
      epochText: "1762339020000",
      count: 20,
      offset: -1,
    })
  })

  it("falls back to defaults for invalid or out-of-range values", () => {
    expect(parseLabQuery("?epoch=abc&count=7&offset=2")).toEqual(LAB_DEFAULTS)
    expect(parseLabQuery("?epoch=-5&count=10.0&offset=1e0")).toEqual(LAB_DEFAULTS)
    expect(parseLabQuery("?epoch=1234567890123456&count=&offset=")).toEqual(LAB_DEFAULTS)
  })

  it("omits defaults when serializing", () => {
    expect(serializeLabQuery(LAB_DEFAULTS)).toBe("")
    expect(serializeLabQuery({ ...LAB_DEFAULTS, count: 10 })).toBe("?count=10")
    expect(serializeLabQuery({ epochText: "0", count: 5, offset: 1 })).toBe("?epoch=0&offset=1")
  })

  it("drops an invalid epoch when serializing", () => {
    expect(serializeLabQuery({ epochText: "12x", count: 5, offset: 0 })).toBe("")
  })

  it("round-trips non-default states", () => {
    const state = { epochText: "1700000000000", count: 20, offset: -1 }
    expect(parseLabQuery(serializeLabQuery(state))).toEqual(state)
  })
})
