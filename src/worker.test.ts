import * as z from "zod"
import { describe, expect, it, vi } from "vite-plus/test"

vi.mock("cloudflare:sockets", () => ({
  connect: vi.fn(),
}))

import worker, { rateLimitKey, type AssetsFetcher } from "./worker.ts"

function createMockAssets() {
  const shard = new Uint8Array(32).fill(0xaa)
  const fetchFn = vi.fn((input: RequestInfo | URL) => {
    const url = new URL(input instanceof Request ? input.url : String(input))
    if (url.pathname === "/data/tls/a.bin") {
      return Promise.resolve(
        new Response(shard, {
          status: 200,
          headers: { "Content-Type": "application/octet-stream" },
        }),
      )
    }
    return Promise.resolve(
      new Response("<html>Not Found</html>", {
        status: 404,
        headers: { "Content-Type": "text/html; charset=utf-8" },
      }),
    )
  })
  const assets: AssetsFetcher = { fetch: fetchFn }
  return { assets, fetchFn }
}

function keyOf(ip: string): string {
  return rateLimitKey(new Request("https://checker.test/", { headers: { "CF-Connecting-IP": ip } }))
}

describe("Cloudflare Worker routing and shard cache", () => {
  it("handles /api/health GET and rejects non-GET with 405 JSON", async () => {
    const { assets, fetchFn } = createMockAssets()
    const ok = await worker.fetch(new Request("https://checker.test/api/health"), {
      ASSETS: assets,
    })
    expect(ok.status).toBe(200)
    expect(ok.headers.get("Cache-Control")).toBe("no-store")
    await expect(ok.json()).resolves.toEqual({ ok: true })

    const post = await worker.fetch(
      new Request("https://checker.test/api/health", { method: "POST" }),
      { ASSETS: assets },
    )
    expect(post.status).toBe(405)
    expect(post.headers.get("Allow")).toBe("GET")
    expect(post.headers.get("Content-Type")).toContain("application/json")
    expect(fetchFn).not.toHaveBeenCalled()
  })

  it("returns JSON 404 for unknown /api/* paths and falls through to ASSETS for page routes", async () => {
    const { assets, fetchFn } = createMockAssets()
    const unknownApi = await worker.fetch(new Request("https://checker.test/api/unknown"), {
      ASSETS: assets,
    })
    expect(unknownApi.status).toBe(404)
    expect(unknownApi.headers.get("Content-Type")).toContain("application/json")
    expect(fetchFn).not.toHaveBeenCalled()

    const page = await worker.fetch(new Request("https://checker.test/stats/"), {
      ASSETS: assets,
    })
    expect(page.status).toBe(404)
    expect(fetchFn).toHaveBeenCalledOnce()
  })

  it("Enforces 405, 413, detailed 400 errors, and deduplicates shard fetches across requests", async () => {
    const { assets, fetchFn } = createMockAssets()
    const env = { ASSETS: assets }

    const getCheck = await worker.fetch(new Request("https://checker.test/api/check"), env)
    expect(getCheck.status).toBe(405)
    expect(getCheck.headers.get("Allow")).toBe("POST")

    const tooLarge = await worker.fetch(
      new Request("https://checker.test/api/check", {
        method: "POST",
        body: " ".repeat(65537),
      }),
      env,
    )
    expect(tooLarge.status).toBe(413)

    const badField = await worker.fetch(
      new Request("https://checker.test/api/check", {
        method: "POST",
        body: JSON.stringify({ targets: ["jprs.jp"], includeCt: "yes" }),
      }),
      env,
    )
    expect(badField.status).toBe(400)
    const badBody = z.object({ error: z.string() }).parse(await badField.json())
    expect(badBody.error).toContain("includeCt")

    const reqBody = JSON.stringify({
      targets: ["a".repeat(64), "a0" + "a".repeat(62)],
    })
    const first = await worker.fetch(
      new Request("https://checker.test/api/check", { method: "POST", body: reqBody }),
      env,
    )
    expect(first.status).toBe(200)
    const second = await worker.fetch(
      new Request("https://checker.test/api/check", { method: "POST", body: reqBody }),
      env,
    )
    expect(second.status).toBe(200)
    expect(fetchFn).toHaveBeenCalledTimes(1)
  })

  it("rate limits checks per client, groups IPv6 by /64, and stays available if the limiter fails", async () => {
    const { assets } = createMockAssets()
    const limit = vi
      .fn()
      .mockResolvedValueOnce({ success: true })
      .mockResolvedValueOnce({ success: false })
      .mockRejectedValueOnce(new Error("limiter down"))
    const env = { ASSETS: assets, CHECK_RATE_LIMITER: { limit } }
    const check = () =>
      worker.fetch(
        new Request("https://checker.test/api/check", {
          method: "POST",
          headers: { "CF-Connecting-IP": "192.0.2.7" },
          body: JSON.stringify({ targets: ["a".repeat(64)] }),
        }),
        env,
      )
    const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {})
    try {
      expect((await check()).status).toBe(200)
      expect((await check()).status).toBe(429)
      expect((await check()).status).toBe(200)
      expect(errorSpy).toHaveBeenCalledOnce()
    } finally {
      errorSpy.mockRestore()
    }
    expect(limit).toHaveBeenCalledWith({ key: "192.0.2.7" })

    expect(keyOf("2001:db8:1:2::1")).toBe(keyOf("2001:db8:1:2:ffff::9"))
    expect(keyOf("2001:db8:1:2::1")).not.toBe(keyOf("2001:db8:1:3::1"))
  })

  it("evicts failed shard fetches so transient asset errors do not poison subsequent checks", async () => {
    let shouldFail = true
    const shard = new Uint8Array(32).fill(0xbb)
    const fetchFn = vi.fn(() => {
      if (shouldFail) {
        return Promise.resolve(new Response("Service Unavailable", { status: 503 }))
      }
      return Promise.resolve(
        new Response(shard, {
          status: 200,
          headers: { "Content-Type": "application/octet-stream" },
        }),
      )
    })
    const env = { ASSETS: { fetch: fetchFn } }
    const body = JSON.stringify({ targets: ["b".repeat(64)] })

    const first = await worker.fetch(
      new Request("https://checker.test/api/check", { method: "POST", body }),
      env,
    )
    const firstJson = z
      .object({ results: z.array(z.object({ status: z.string() })) })
      .parse(await first.json())
    expect(firstJson.results[0]?.status).toBe("error")

    shouldFail = false
    const second = await worker.fetch(
      new Request("https://checker.test/api/check", { method: "POST", body }),
      env,
    )
    const secondJson = z
      .object({ results: z.array(z.object({ status: z.string() })) })
      .parse(await second.json())
    expect(secondJson.results[0]?.status).toBe("affected")
    expect(fetchFn).toHaveBeenCalledTimes(2)
  })
})
