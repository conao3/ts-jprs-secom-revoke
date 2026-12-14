import { connect } from "cloudflare:sockets"
import { CheckRequestSchema, checkSingleTarget, runWithConcurrency } from "./core/checker.ts"
import type { ShardLoader } from "./core/sha256-index.ts"
import type { TcpConnector } from "./core/tls-probe.ts"

interface Env {
  ASSETS: Fetcher
}

const workerTcpConnector: TcpConnector = async (hostname, port, timeoutMs) => {
  const socket = connect({ hostname, port }, { secureTransport: "off", allowHalfOpen: false })
  try {
    await Promise.race([
      socket.opened,
      new Promise<never>((_, reject) =>
        setTimeout(
          () => reject(new Error(`TCP connection timed out after ${timeoutMs}ms`)),
          timeoutMs,
        ),
      ),
    ])
  } catch (err) {
    await socket.close().catch(() => {})
    const msg = err instanceof Error ? err.message : String(err)
    if (
      msg.includes("cannot connect to the specified address") ||
      msg.includes("consider using fetch")
    ) {
      throw new Error(
        "Cloudflare-proxied or restricted host: raw TCP probe is blocked by Cloudflare Workers. Check your origin server with the openssl command or local CLI.",
      )
    }
    throw err
  }

  const writer = socket.writable.getWriter()
  const reader = socket.readable.getReader()

  return {
    write: async (data) => {
      await writer.write(data)
    },
    read: async () => {
      const { value, done } = await reader.read()
      if (done || !value) return null
      return value
    },
    close: async () => {
      try {
        reader.releaseLock()
      } catch {
        // Ignore lock release failures on closed streams.
      }
      try {
        writer.releaseLock()
      } catch {
        // Ignore lock release failures on closed streams.
      }
      await socket.close().catch(() => {})
    },
  }
}

function createAssetsShardLoader(assets: Fetcher): ShardLoader {
  const cache = new Map<string, Uint8Array>()
  return async (shardChar) => {
    const cached = cache.get(shardChar)
    if (cached) return cached
    const resp = await assets.fetch(new Request(`https://assets.local/data/tls/${shardChar}.bin`))
    if (!resp.ok) return null
    const bytes = new Uint8Array(await resp.arrayBuffer())
    cache.set(shardChar, bytes)
    return bytes
  }
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
    },
  })
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url)

    if (url.pathname === "/api/health" && request.method === "GET") {
      return jsonResponse({ ok: true })
    }

    if (url.pathname === "/api/check" && request.method === "POST") {
      let rawBody: unknown
      try {
        rawBody = await request.json()
      } catch {
        return jsonResponse({ error: "Invalid JSON body" }, 400)
      }

      const parsed = CheckRequestSchema.safeParse(rawBody)
      if (!parsed.success) {
        return jsonResponse({ error: "Provide between 1 and 30 valid targets" }, 400)
      }

      const loadShard = createAssetsShardLoader(env.ASSETS)
      const results = await runWithConcurrency(parsed.data.targets, 6, (target) =>
        checkSingleTarget(target, {
          connector: workerTcpConnector,
          loadShard,
          includeCt: parsed.data.includeCt ?? false,
          allowPrivateHosts: false,
          timeoutMs: 8000,
        }),
      )

      return jsonResponse({
        results,
        checkedAt: new Date().toISOString(),
      })
    }

    return env.ASSETS.fetch(request)
  },
}
