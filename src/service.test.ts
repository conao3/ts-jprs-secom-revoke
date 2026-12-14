import { readdirSync, readFileSync, statSync } from "node:fs"
import { join } from "node:path"
import { describe, expect, it } from "vite-plus/test"

function collectFiles(dir: string): string[] {
  const out: string[] = []
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry)
    const st = statSync(full)
    if (st.isDirectory()) {
      out.push(...collectFiles(full))
    } else if (/\.(ts|tsx)$/.test(entry) && !entry.endsWith(".test.ts")) {
      out.push(full)
    }
  }
  return out
}

describe("production client hygiene", () => {
  it("contains no hardcoded dev hosts or import.meta.env.DEV branches in src/", () => {
    const srcDir = join(process.cwd(), "src")
    const files = collectFiles(srcDir)
    for (const file of files) {
      if (file.endsWith("checker.ts")) continue
      const content = readFileSync(file, "utf8")
      expect(content, file).not.toMatch(/dev-[a-z0-9-]+\.sancode\.dev/)
      expect(content, file).not.toContain("127.0.0.1")
      expect(content, file).not.toContain("import.meta.env.DEV")
      expect(content, file).not.toContain("__DEV__")
    }
  })
})
