import { spawnSync } from "node:child_process"
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs"
import { join, resolve } from "node:path"
import { pathToFileURL } from "node:url"
import { describe, expect, it } from "vite-plus/test"
import { CheckResponseSchema } from "./core/checker.ts"
import { exitCodeFor, parseArgs } from "./cli.ts"

const affected = "a".repeat(64)
const safe = "a0" + "b".repeat(62)

function runCli(root: string, args: string[], input?: string) {
  return spawnSync(process.execPath, [join(root, "src", "cli.ts"), "check", ...args], {
    input,
    encoding: "utf8",
    timeout: 30_000,
  })
}

function withFixture(fn: (root: string, targets: string, pem: string) => void): void {
  const scratch = resolve(".claude-dev")
  mkdirSync(scratch, { recursive: true })
  const root = mkdtempSync(join(scratch, "cli-test-"))
  try {
    const src = join(root, "src")
    const shards = join(root, "public", "data", "tls")
    mkdirSync(src)
    mkdirSync(shards, { recursive: true })
    copyFileSync(resolve("src", "cli.ts"), join(src, "cli.ts"))
    symlinkSync(resolve("src", "core"), join(src, "core"), "junction")
    writeFileSync(join(shards, "a.bin"), Buffer.from(affected, "hex"))
    const targets = join(root, "targets list.txt")
    const pem = join(root, "invalid.pem")
    writeFileSync(targets, "# one mocked fingerprint\n" + affected + "\n")
    writeFileSync(pem, "-----BEGIN CERTIFICATE-----\n!\n-----END CERTIFICATE-----\n")
    fn(root, targets, pem)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
}

describe("offline CLI entry point", { timeout: 120_000 }, () => {
  it("keeps JSON output and opts into CI exit codes", () => {
    withFixture((root, targets) => {
      const defaultRun = runCli(root, ["--targets-file", pathToFileURL(targets).href])
      expect(defaultRun.stderr).toBe("")
      expect(defaultRun.status).toBe(0)
      expect(defaultRun.stdout).toContain('"status": "affected"')
      expect(runCli(root, [affected, "--ci"]).status).toBe(1)
      expect(runCli(root, [safe, "--ci"]).status).toBe(0)
      const incomplete = runCli(
        root,
        ["--targets-file", "-", "--ci"],
        affected + "\n" + "f".repeat(64),
      )
      expect(incomplete.status).toBe(2)
      expect(incomplete.stdout).toContain('"status": "error"')
      expect(incomplete.stdout).toContain('"status": "affected"')
    })
  })

  it("reports PEM errors from files or stdin without aborting a mixed batch", () => {
    withFixture((root, targets, pem) => {
      const batch = runCli(root, [
        "--pem-file",
        pem,
        "--targets-file",
        targets,
        "--ci",
        "--output",
        "text",
      ])
      expect(batch.status).toBe(2)
      expect(batch.stdout.split("\n")[0]).toContain("Malformed PEM certificate block")
      expect(batch.stdout.split("\n")[1]).toContain("AFFECTED")
      const piped = runCli(root, ["--pem-file", "-", "--ci"], "not a PEM bundle")
      expect(piped.status).toBe(2)
      expect(piped.stdout).toContain("No PEM certificate blocks found")
    })
  })

  it("parses --timeout, --concurrency, and --fail-on, and rejects out-of-range values", async () => {
    expect(await parseArgs(["check", "a.jp"])).toMatchObject({
      failOn: null,
      timeoutMs: 8000,
      concurrency: 8,
    })
    expect(
      await parseArgs(["check", "a.jp", "--ci", "--timeout", "500", "--concurrency=2"]),
    ).toMatchObject({ failOn: "affected", timeoutMs: 500, concurrency: 2 })
    expect(await parseArgs(["a.jp", "--fail-on=warning", "--ci"])).toMatchObject({
      failOn: "warning",
    })
    for (const args of [
      ["--timeout", "0"],
      ["--timeout=1.5"],
      ["--concurrency", "257"],
      ["--concurrency"],
      ["--fail-on", "error"],
    ]) {
      await expect(parseArgs(["a.jp", ...args]), args.join(" ")).rejects.toThrow(
        args[0]!.split("=")[0],
      )
    }
  })

  it("maps results to exit codes by --fail-on severity", () => {
    const warning = [{ status: "safe" }, { status: "warning" }] as const
    expect(exitCodeFor(warning, null)).toBe(0)
    expect(exitCodeFor(warning, "affected")).toBe(0)
    expect(exitCodeFor(warning, "warning")).toBe(1)
    expect(exitCodeFor([{ status: "affected" }], "warning")).toBe(1)
    expect(exitCodeFor([{ status: "affected" }, { status: "error" }], "affected")).toBe(2)
    expect(exitCodeFor([{ status: "error" }], null)).toBe(0)
  })

  it("rejects unknown options and file errors before a scan", () => {
    withFixture((root) => {
      const invalid = runCli(root, ["--not-an-option", affected])
      expect(invalid.status).toBe(252)
      expect(invalid.stderr).toContain("Unknown option")
      expect(invalid.stdout).toBe("")
      const missing = runCli(root, ["--pem-file", join(root, "missing.pem")])
      expect(missing.status).toBe(252)
      expect(missing.stderr).toContain("ENOENT")
    })
  })

  it("formats --output table distinctly from text, accepts --option=value, respects -- boundary, and guides when shards are missing", async () => {
    const parsed = await parseArgs(["check", "--targets", "a.jp", "", "b.jp"])
    expect(parsed.kind).toBe("run")
    if (parsed.kind === "run") {
      expect(parsed.inputs.map((item) => item.text)).toEqual(["a.jp", "", "b.jp"])
    }
    const dashBoundary = await parseArgs(["check", "--", "-h"])
    expect(dashBoundary.kind).toBe("run")

    withFixture((root, targets) => {
      const tableRun = runCli(root, [`--targets-file=${targets}`, "--output=table"])
      expect(tableRun.status).toBe(0)
      const tableLines = tableRun.stdout.trimEnd().split("\n")
      expect(tableLines[0]).toMatch(/^STATUS\s+TARGET\s+ISSUER\s+NOT BEFORE\s+DETAIL$/)
      expect(tableLines[1]).toMatch(/^-+\s+-+\s+-+\s+-+\s+-+$/)
      expect(tableLines[2]).toContain("AFFECTED")

      const textRun = runCli(root, [`--targets-file=${targets}`, "--output=text"])
      expect(textRun.status).toBe(0)
      expect(textRun.stdout).not.toBe(tableRun.stdout)
      expect(textRun.stdout).not.toContain("NOT BEFORE")

      const afterDoubleDash = runCli(root, ["--output=json", "--", "-h"])
      expect(afterDoubleDash.status).toBe(0)
      const document: unknown = JSON.parse(afterDoubleDash.stdout)
      expect(CheckResponseSchema.parse(document).results).toHaveLength(1)
      expect(Object.keys(Object(document))).toEqual(["results", "checkedAt"])
      expect(afterDoubleDash.stdout).toContain('"-h"')

      rmSync(join(root, "public", "data", "tls", "a.bin"))
      const noShards = runCli(root, [affected])
      expect(noShards.status).toBe(252)
      expect(noShards.stderr).toContain("pnpm run build:index")
    })
  })
})
