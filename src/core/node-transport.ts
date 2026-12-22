import dns from "node:dns"
import net from "node:net"
import { readFile } from "node:fs/promises"
import { join } from "node:path"
import { isIpLiteral, isPrivateOrReservedIp } from "./ip.ts"
import type { ShardLoader } from "./sha256-index.ts"
import type { TcpConnection, TcpConnector } from "./tls-probe.ts"

export type NodeTcpConnectorOptions = {
  allowPrivateHosts?: boolean
  lookup?: net.LookupFunction
}

export function createNodeTcpConnector(options?: NodeTcpConnectorOptions): TcpConnector {
  const allowPrivateHosts = options?.allowPrivateHosts ?? true
  const baseLookup: net.LookupFunction = options?.lookup ?? dns.lookup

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

      const socket = net.createConnection({
        host: hostname,
        port,
        ...(customLookup ? { lookup: customLookup } : {}),
      })
      const chunks: Uint8Array[] = []
      let ended = false
      let socketError: Error | null = null
      let waitingResolve: ((value: Uint8Array | null) => void) | null = null
      let waitingReject: ((err: Error) => void) | null = null

      const timer = setTimeout(() => {
        socket.destroy(new Error(`TCP connection timed out after ${timeoutMs}ms`))
      }, timeoutMs)

      socket.once("connect", () => {
        clearTimeout(timer)
        resolve({
          write: (data) =>
            new Promise<void>((res, rej) => {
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
        if (waitingResolve) {
          const res = waitingResolve
          waitingResolve = null
          waitingReject = null
          res(null)
        }
      })

      socket.on("close", () => {
        ended = true
        if (waitingResolve) {
          const res = waitingResolve
          waitingResolve = null
          waitingReject = null
          res(null)
        }
      })

      socket.once("error", (err) => {
        clearTimeout(timer)
        socketError = err
        if (waitingReject) {
          const rej = waitingReject
          waitingResolve = null
          waitingReject = null
          rej(err)
        } else {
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
  const cache = new Map<string, Uint8Array>()
  return async (shardChar) => {
    const cached = cache.get(shardChar)
    if (cached) return cached
    try {
      const data = await readFile(join(baseDir, `${shardChar}.bin`))
      const bytes = new Uint8Array(data.buffer, data.byteOffset, data.byteLength)
      cache.set(shardChar, bytes)
      return bytes
    } catch {
      return null
    }
  }
}
