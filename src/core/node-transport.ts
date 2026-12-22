import dns from "node:dns"
import net from "node:net"
import { readFile } from "node:fs/promises"
import { join } from "node:path"
import { isIpLiteral, isPrivateOrReservedIp } from "./ip.ts"
import type { ShardLoader } from "./sha256-index.ts"
import type { TcpConnection, TcpConnector } from "./tls-probe.ts"

export type SocketLike = {
  readonly destroyed: boolean
  write(data: Uint8Array, cb?: (err?: Error | null) => void): boolean
  destroy(error?: Error): unknown
  once(event: "connect", listener: () => void): unknown
  on(event: "data", listener: (buf: Buffer | string) => void): unknown
  on(event: "end" | "close", listener: () => void): unknown
  on(event: "error", listener: (err: Error) => void): unknown
}

export type NodeTcpConnectorOptions = {
  allowPrivateHosts?: boolean
  lookup?: net.LookupFunction
  createSocket?: (options: net.NetConnectOpts) => SocketLike
}

export function createNodeTcpConnector(options?: NodeTcpConnectorOptions): TcpConnector {
  const allowPrivateHosts = options?.allowPrivateHosts ?? true
  const baseLookup: net.LookupFunction = options?.lookup ?? dns.lookup
  const connectSocket: (options: net.NetConnectOpts) => SocketLike =
    options?.createSocket ?? net.createConnection

  return (hostname, port, timeoutMs) =>
    new Promise<TcpConnection>((resolve, reject) => {
      if (!allowPrivateHosts && isIpLiteral(hostname) && isPrivateOrReservedIp(hostname)) {
        reject(new Error("Private or reserved IP addresses cannot be probed in public mode"))
        return
      }

      const customLookup: net.LookupFunction | undefined = allowPrivateHosts
        ? options?.lookup
        : (host, lookupOpts, callback) => {
            baseLookup(host, lookupOpts, (err, address, family) => {
              if (err) {
                callback(err, "", 4)
                return
              }
              if (Array.isArray(address)) {
                if (
                  address.length === 0 ||
                  address.some((entry) => isPrivateOrReservedIp(entry.address))
                ) {
                  callback(new Error("Resolved IP address is private or reserved"), [], family)
                  return
                }
                callback(null, address)
                return
              }
              if (typeof address !== "string" || isPrivateOrReservedIp(address)) {
                callback(new Error("Resolved IP address is private or reserved"), "", family)
                return
              }
              callback(null, address, family)
            })
          }

      const socket = connectSocket({
        host: hostname,
        port,
        ...(customLookup ? { lookup: customLookup } : {}),
      })
      const chunks: Uint8Array[] = []
      let ended = false
      let connected = false
      let settled = false
      let socketError: Error | null = null
      let waitingResolve: ((value: Uint8Array | null) => void) | null = null
      let waitingReject: ((err: Error) => void) | null = null

      const flushPendingReadAsEof = () => {
        if (waitingResolve) {
          const res = waitingResolve
          waitingResolve = null
          waitingReject = null
          res(null)
        }
      }

      const timer = setTimeout(() => {
        socket.destroy(new Error(`TCP connection timed out after ${timeoutMs}ms`))
      }, timeoutMs)

      socket.once("connect", () => {
        clearTimeout(timer)
        if (settled) return
        connected = true
        settled = true
        resolve({
          write: (data) =>
            new Promise<void>((res, rej) => {
              if (ended || socket.destroyed) {
                rej(socketError ?? new Error("Socket is closed"))
                return
              }
              socket.write(data, (err) => (err ? rej(err) : res()))
            }),
          read: () => {
            if (chunks.length > 0) return Promise.resolve(chunks.shift()!)
            if (socketError) return Promise.reject(socketError)
            if (ended) return Promise.resolve(null)
            return new Promise<Uint8Array | null>((res, rej) => {
              waitingResolve = res
              waitingReject = rej
            })
          },
          close: () => {
            ended = true
            flushPendingReadAsEof()
            socket.destroy()
            return Promise.resolve()
          },
        })
      })

      socket.on("data", (buf) => {
        const raw = typeof buf === "string" ? Buffer.from(buf) : buf
        const copy = new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength).slice()
        if (waitingResolve) {
          const res = waitingResolve
          waitingResolve = null
          waitingReject = null
          res(copy)
        } else {
          chunks.push(copy)
        }
      })

      socket.on("end", () => {
        ended = true
        flushPendingReadAsEof()
      })

      socket.on("close", () => {
        ended = true
        flushPendingReadAsEof()
      })

      socket.on("error", (err) => {
        clearTimeout(timer)
        if (!socketError) {
          socketError = err
        }
        if (waitingReject) {
          const rej = waitingReject
          waitingResolve = null
          waitingReject = null
          rej(socketError)
        } else if (!connected && !settled) {
          settled = true
          reject(err)
        }
      })
    })
}

export const nodeTcpConnector: TcpConnector = createNodeTcpConnector({ allowPrivateHosts: true })
export const publicNodeTcpConnector: TcpConnector = createNodeTcpConnector({
  allowPrivateHosts: false,
})

export function createFsShardLoader(baseDir: string): ShardLoader {
  const cache = new Map<string, Promise<Uint8Array | null>>()
  return (shardChar) => {
    let pending = cache.get(shardChar)
    if (!pending) {
      pending = (async () => {
        try {
          const data = await readFile(join(baseDir, `${shardChar}.bin`))
          return new Uint8Array(data.buffer, data.byteOffset, data.byteLength)
        } catch (err) {
          if (typeof err === "object" && err !== null && "code" in err && err.code === "ENOENT") {
            cache.delete(shardChar)
            return null
          }
          throw err
        }
      })()
      cache.set(shardChar, pending)
      pending.catch(() => cache.delete(shardChar))
    }
    return pending
  }
}
