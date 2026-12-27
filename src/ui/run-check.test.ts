import { createHash } from "node:crypto"
import { describe, expect, it, vi } from "vite-plus/test"
import * as z from "zod"
import type { CheckResultItem } from "../core/checker.ts"
import { buildCsv, MAX_TARGETS, planInput, runCheck } from "./run-check.ts"

const encoder = new TextEncoder()

function asn(tag: number, ...values: (Uint8Array | number[])[]): Uint8Array {
  const bytes = values.flatMap((value) => Array.from(value))
  return new Uint8Array([
    tag,
    ...(bytes.length < 128 ? [bytes.length] : [0x81, bytes.length]),
    ...bytes,
  ])
}

function makeTestPem(subjectCn: string): { pem: string; sha256: string } {
  const name = asn(
    0x30,
    asn(0x31, asn(0x30, asn(6, [0x55, 4, 3]), asn(0x0c, encoder.encode(subjectCn)))),
  )
  const sigAlgorithm = asn(0x30, asn(6, [0x2b, 0x65, 0x70]))
  const validity = asn(
    0x30,
    asn(0x17, encoder.encode("261105105659Z")),
    asn(0x17, encoder.encode("271105105659Z")),
  )
  const spki = asn(0x30, sigAlgorithm, asn(3, [0, 1]))
  const tbs = asn(0x30, asn(2, [1]), sigAlgorithm, name, validity, name, spki)
  const der = asn(0x30, tbs, sigAlgorithm, asn(3, [0, 1]))
  const sha256 = createHash("sha256").update(der).digest("hex")
  const b64 = Buffer.from(der).toString("base64")
  return {
    pem: `-----BEGIN CERTIFICATE-----\n${b64}\n-----END CERTIFICATE-----`,
    sha256,
  }
}

function plannedLines(text: string): string[] {
  return planInput(text).segments.map((segment) => (segment.kind === "line" ? segment.raw : "pem"))
}

describe("browser check planner, CSV exporter, and batch runner", () => {
  it("plans mixed hosts, hashes, and PEM blocks while deduplicating and counting non-cert blocks", () => {
    const { pem } = makeTestPem("pem.example.jp")
    const input = [
      "# comment line",
      "jprs.jp, EXAMPLE.JP",
      "JPRS.JP",
      "-----BEGIN PRIVATE KEY-----\nsecret\n-----END PRIVATE KEY-----",
      pem,
      pem,
      "sub.example.jp:8443",
    ].join("\n")

    const plan = planInput(input)
    expect(plan.ignoredBlocks).toBe(1)
    expect(plan.segments).toEqual([
      { kind: "line", raw: "jprs.jp" },
      { kind: "line", raw: "EXAMPLE.JP" },
      { kind: "pem", text: `${pem}\n${pem}` },
      { kind: "line", raw: "sub.example.jp:8443" },
    ])
  })

  it("skips whole comment lines and comma pieces that start with #", () => {
    expect(plannedLines("# skip a.jp, secret.example.jp\nb.jp")).toEqual(["b.jp"])
    expect(plannedLines("  # a.jp, b.jp\r\nc.jp, # note, d.jp")).toEqual(["c.jp", "d.jp"])
  })

  it("prefixes formula-injection triggers and escapes quotes, commas, and newlines in CSV output", () => {
    const sample: CheckResultItem = {
      input: "=cmd|' /C calc'!A0",
      kind: "host",
      hostname: "jprs.jp",
      port: 443,
      status: "warning",
      reason: "ct_affected_behind_proxy",
      matchedBrand: "JPRS",
      matchedCertType: "TLS",
      inOfficialList: false,
      isCdnEdgeIssuer: true,
      certificate: {
        sha256: "a".repeat(64),
        serialNumberHex: "01",
        issuerCn: '+JPRS, "OV" CA',
        issuerO: "JPRS",
        issuerFull: "CN=JPRS",
        subjectCn: "@admin\nline2",
        sanDnsNames: [],
        notBefore: "2026-11-01T00:00:00Z",
        notAfter: "2027-11-01T00:00:00Z",
        signatureAlgorithm: "SHA256withRSA",
        ocspUrls: [],
        crlUrls: [],
      },
      ctAffectedHits: [
        {
          issuerName: "JPRS OV RSA CA 2024 G1",
          notBefore: "2026-10-01T00:00:00Z",
          notAfter: "2027-10-01T00:00:00Z",
          serialNumber: "AB",
          crtShId: 42,
        },
      ],
      ctError: "crt.sh returned HTTP 502",
      opensslCommand: null,
      errorMessage: null,
      checkedAt: "2026-12-23T00:00:00.000Z",
    }

    const csv = buildCsv([sample])
    expect(csv.startsWith("\uFEFFinput,kind,status,")).toBe(true)
    expect(csv.endsWith("\r\n")).toBe(true)
    expect(csv).toContain("'=cmd|' /C calc'!A0")
    expect(csv).toContain('"\'+JPRS, ""OV"" CA"')
    expect(csv).toContain('"\'@admin\nline2"')
    expect(csv).toContain("https://crt.sh/?id=42")
    expect(csv).toContain("CT unverified: crt.sh returned HTTP 502")
  })

  it("preserves input order across local PEM/SHA-256 and remote hosts while capping remote hosts at 30", async () => {
    const { pem, sha256: pemHash } = makeTestPem("local-pem.jp")
    const localSha = `${pemHash[0]}0${"b".repeat(62)}`
    const shardBytes = new Uint8Array(Buffer.from(pemHash, "hex"))

    const remoteHosts = Array.from({ length: MAX_TARGETS + 2 }, (_, idx) => `host-${idx}.jp`)
    const mixedInput = [localSha, remoteHosts[0]!, pem, ...remoteHosts.slice(1)].join("\n")

    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url
      if (url.startsWith("/data/tls/")) {
        return Promise.resolve(
          new Response(shardBytes, {
            status: 200,
            headers: { "Content-Type": "application/octet-stream" },
          }),
        )
      }
      if (url === "/api/check") {
        const rawBody = typeof init?.body === "string" ? init.body : "{}"
        const body = z.object({ targets: z.array(z.string()) }).parse(JSON.parse(rawBody))
        expect(body.targets).toHaveLength(MAX_TARGETS)
        const results: CheckResultItem[] = body.targets.map((target) => ({
          input: target,
          kind: "host",
          hostname: target,
          port: 443,
          status: "safe",
          reason: "unaffected_ca",
          matchedBrand: null,
          matchedCertType: null,
          inOfficialList: false,
          isCdnEdgeIssuer: false,
          certificate: null,
          ctAffectedHits: [],
          opensslCommand: null,
          errorMessage: null,
          checkedAt: "2026-12-23T00:00:00.000Z",
        }))
        return Promise.resolve(
          new Response(JSON.stringify({ results, checkedAt: "2026-12-23T00:00:00.000Z" }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        )
      }
      return Promise.reject(new Error(`Unexpected fetch URL: ${url}`))
    })

    try {
      const run = await runCheck(mixedInput, false)
      expect(run.dropped).toBe(2)
      expect(run.ignoredBlocks).toBe(0)
      expect(run.results).toHaveLength(MAX_TARGETS + 2)
      expect(run.results[0]?.input).toBe(localSha)
      expect(run.results[0]?.kind).toBe("sha256")
      expect(run.results[0]?.status).toBe("safe")
      expect(run.results[1]?.input).toBe("host-0.jp")
      expect(run.results[2]?.input).toBe("local-pem.jp")
      expect(run.results[2]?.kind).toBe("pem")
      expect(run.results[2]?.status).toBe("affected")
      expect(run.results.at(-1)?.input).toBe(`host-${MAX_TARGETS - 1}.jp`)
    } finally {
      fetchSpy.mockRestore()
    }
  })
})
