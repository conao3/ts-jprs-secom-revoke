import { defineConfig, runnerImport, type Plugin } from "vite-plus"
import react from "@vitejs/plugin-react"
import tailwindcss from "@tailwindcss/vite"
import { mkdir, readFile, writeFile } from "node:fs/promises"
import type { IncomingMessage } from "node:http"
import { dirname, join, resolve } from "node:path"
import { handleApiRequest } from "./src/core/check-api.ts"
import { createFsShardLoader, publicNodeTcpConnector } from "./src/core/node-transport.ts"

const DEV_BODY_READ_CAP = 64 * 1024 + 1

async function toWebRequest(req: IncomingMessage): Promise<Request> {
  const method = req.method ?? "GET"
  const headers = new Headers()
  for (const [key, value] of Object.entries(req.headers)) {
    if (Array.isArray(value)) {
      for (const item of value) headers.append(key, item)
    } else if (typeof value === "string") {
      headers.set(key, value)
    }
  }
  const url = `http://${req.headers.host ?? "localhost"}${req.url ?? "/"}`
  if (method === "GET" || method === "HEAD") {
    return new Request(url, { method, headers })
  }

  const chunks: Buffer[] = []
  let total = 0
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)
    const take = Math.min(buf.length, Math.max(0, DEV_BODY_READ_CAP - total))
    if (take > 0) {
      chunks.push(buf.subarray(0, take))
      total += take
    }
    if (total >= DEV_BODY_READ_CAP) {
      req.resume()
      break
    }
  }
  return new Request(url, { method, headers, body: Buffer.concat(chunks) })
}

function prerenderPlugin(): Plugin {
  let root = ""
  let outDir = ""
  const assetUrls = new Map<string, string>()
  return {
    name: "jprs-secom-revoke-prerender",
    apply: "build",
    configResolved(config) {
      root = config.root
      outDir = resolve(config.root, config.build.outDir)
    },
    writeBundle(_options, bundle) {
      assetUrls.clear()
      for (const item of Object.values(bundle)) {
        if (item.type !== "asset") continue
        for (const orig of item.originalFileNames) {
          const key = orig.startsWith("/") ? orig : `/${orig}`
          assetUrls.set(key, `/${item.fileName}`)
        }
      }
    },
    closeBundle: {
      order: "post",
      sequential: true,
      async handler() {
        const { module } = await runnerImport<typeof import("./src/prerender.ts")>(
          "/src/prerender.ts",
          { root, configFile: false, mode: "production", logLevel: "error", plugins: [react()] },
        )
        const template = await readFile(join(outDir, "index.html"), "utf8")
        for (const page of module.prerenderRoutes(template)) {
          let html = page.html
          for (const [devUrl, builtUrl] of assetUrls) {
            html = html.replaceAll(devUrl, builtUrl)
          }
          const file = join(outDir, page.file)
          await mkdir(dirname(file), { recursive: true })
          await writeFile(file, html)
        }
        await writeFile(join(outDir, "sitemap.xml"), module.prerenderSitemap())
      },
    },
  }
}

export default defineConfig({
  plugins: [
    react(),
    tailwindcss(),
    prerenderPlugin(),
    {
      name: "jprs-secom-revoke-dev-api",
      configureServer(server) {
        const loadShard = createFsShardLoader(join(server.config.root, "public", "data", "tls"))
        server.middlewares.use((req, res, next) => {
          const path = req.url?.split("?")[0] ?? ""
          if (path !== "/api" && !path.startsWith("/api/")) {
            next()
            return
          }

          void (async () => {
            const webReq = await toWebRequest(req)
            const webRes = await handleApiRequest(webReq, {
              connector: publicNodeTcpConnector,
              loadShard,
            })
            if (!webRes) {
              next()
              return
            }
            res.statusCode = webRes.status
            webRes.headers.forEach((value, key) => {
              res.setHeader(key, value)
            })
            res.end(Buffer.from(await webRes.arrayBuffer()))
          })().catch(next)
        })
      },
    },
  ],
  fmt: {
    semi: false,
    singleQuote: false,
    trailingComma: "all",
    sortPackageJson: false,
    ignorePatterns: ["public/data/tls/**"],
  },
  lint: {
    ignorePatterns: ["dist/**", ".claude-dev/**", "public/data/tls/**"],
    categories: { correctness: "error", suspicious: "warn" },
    options: { typeAware: true, typeCheck: true },
  },
  test: { include: ["src/**/*.test.ts"] },
  run: {
    tasks: { check: { command: "vp check && vp test", cache: { untrackedEnv: ["TSRS_BINARY"] } } },
  },
})
