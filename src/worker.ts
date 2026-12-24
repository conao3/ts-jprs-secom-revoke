import "./zod-init.ts"
import { connect } from "cloudflare:sockets"
import { handleApiRequest } from "./core/check-api.ts"
import { parseIpv6Bytes } from "./core/ip.ts"
import type { ShardLoader } from "./core/sha256-index.ts"
import type { TcpConnector } from "./core/tls-probe.ts"

export interface AssetsFetcher {
  fetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response>
}

export interface RateLimiter {
  limit(options: { key: string }): Promise<{ success: boolean }>
}

export interface Env {
  ASSETS: AssetsFetcher
  CHECK_RATE_LIMITER?: RateLimiter
}

/** Groups IPv6 clients by /64, the smallest block normally assigned to one subscriber. */
export function rateLimitKey(request: Request): string {
  const ip = request.headers.get("CF-Connecting-IP") ?? "unknown"
  const bytes = ip.includes(":") ? parseIpv6Bytes(ip) : null
  if (!bytes) return ip
  return Array.from(bytes.slice(0, 8), (byte) => byte.toString(16).padStart(2, "0")).join("")
}

async function allowRequest(limiter: RateLimiter, request: Request): Promise<boolean> {
  try {
    return (await limiter.limit({ key: rateLimitKey(request) })).success
  } catch (err) {
    console.error("Rate limiter unavailable; allowing the request", err)
    return true
  }
}

const workerTcpConnector: TcpConnector = async (hostname, port, timeoutMs) => {
  const socket = connect({ hostname, port }, { secureTransport: "off", allowHalfOpen: false })
  let timer: ReturnType<typeof setTimeout> | undefined
  try {
    await Promise.race([
      socket.opened,
      new Promise<never>((_, reject) => {
        timer = setTimeout(
          () => reject(new Error(`TCP connection timed out after ${timeoutMs}ms`)),
          timeoutMs,
        )
      }),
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
        { cause: err },
      )
    }
    throw err
  } finally {
    clearTimeout(timer)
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

const shardCaches = new WeakMap<AssetsFetcher, Map<string, Promise<Uint8Array | null>>>()

export function getAssetsShardLoader(assets: AssetsFetcher): ShardLoader {
  let cache = shardCaches.get(assets)
  if (!cache) {
    cache = new Map<string, Promise<Uint8Array | null>>()
    shardCaches.set(assets, cache)
  }
  return (shardChar) => {
    let pending = cache.get(shardChar)
    if (!pending) {
      pending = (async () => {
        const resp = await assets.fetch(
          new Request(`https://assets.local/data/tls/${shardChar}.bin`),
        )
        if (!resp.ok || resp.headers.get("Content-Type")?.includes("text/html")) {
          cache.delete(shardChar)
          return null
        }
        return new Uint8Array(await resp.arrayBuffer())
      })()
      cache.set(shardChar, pending)
      pending.catch(() => cache.delete(shardChar))
    }
    return pending
  }
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const limiter = env.CHECK_RATE_LIMITER
    const apiResponse = await handleApiRequest(request, {
      connector: workerTcpConnector,
      loadShard: getAssetsShardLoader(env.ASSETS),
      ...(limiter ? { allowRequest: (req: Request) => allowRequest(limiter, req) } : {}),
    })
    if (apiResponse) return apiResponse
    return env.ASSETS.fetch(request)
  },
}
