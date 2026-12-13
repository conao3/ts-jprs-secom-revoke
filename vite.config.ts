import { defineConfig } from "vite-plus"
import react from "@vitejs/plugin-react"
import tailwindcss from "@tailwindcss/vite"
import { join } from "node:path"
import { CheckRequestSchema, checkSingleTarget, runWithConcurrency } from "./src/core/checker.ts"
import { createFsShardLoader, nodeTcpConnector } from "./src/core/node-transport.ts"

export default defineConfig({
  plugins: [
    react(),
    tailwindcss(),
    {
      name: "jprs-secom-revoke-dev-api",
      configureServer(server) {
        const loadShard = createFsShardLoader(join(server.config.root, "public", "data", "tls"))
        server.middlewares.use((req, res, next) => {
          const path = req.url?.split("?")[0]
          if (path === "/api/health" && req.method === "GET") {
            res.setHeader("Content-Type", "application/json; charset=utf-8")
            res.end(JSON.stringify({ ok: true }))
            return
          }
          if (path !== "/api/check" || req.method !== "POST") return next()

          void (async () => {
            const chunks: Buffer[] = []
            for await (const chunk of req) {
              chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk))
            }
            try {
              const raw = JSON.parse(Buffer.concat(chunks).toString("utf8")) as unknown
              const parsed = CheckRequestSchema.safeParse(raw)
              if (!parsed.success) {
                res.statusCode = 400
                res.setHeader("Content-Type", "application/json; charset=utf-8")
                res.end(JSON.stringify({ error: "Provide between 1 and 30 valid targets" }))
                return
              }
              const results = await runWithConcurrency(parsed.data.targets, 6, (target) =>
                checkSingleTarget(target, {
                  connector: nodeTcpConnector,
                  loadShard,
                  includeCt: parsed.data.includeCt ?? false,
                  allowPrivateHosts: false,
                  timeoutMs: 8000,
                }),
              )
              res.setHeader("Content-Type", "application/json; charset=utf-8")
              res.end(JSON.stringify({ results, checkedAt: new Date().toISOString() }))
            } catch {
              res.statusCode = 400
              res.setHeader("Content-Type", "application/json; charset=utf-8")
              res.end(JSON.stringify({ error: "Invalid JSON body" }))
            }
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
    ignorePatterns: ["dist/**", ".claude-dev/**", "public/data/tls/**", "src/worker.ts"],
    categories: { correctness: "error", suspicious: "warn" },
    options: { typeAware: true, typeCheck: true },
  },
  test: { include: ["src/**/*.test.ts"] },
  run: { tasks: { check: { command: "vp check && vp test" } } },
})
