import { createHash } from "node:crypto"
import { EventEmitter } from "node:events"
import { mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { describe, expect, it, vi } from "vite-plus/test"
import { handleCheckRequest } from "./check-api.ts"
import {
  CheckResponseSchema,
  createCtLookup,
  checkPemCertificatesLocally,
  checkSingleTarget,
  extractIssuerCnFromDn,
  parentWildcardName,
  parseSingleTarget,
  queryCtAffectedCerts,
} from "./checker.ts"
import { createFsShardLoader, createNodeTcpConnector } from "./node-transport.ts"
import { evaluateCertificate, type CertificateSummary } from "./revocation-rules.ts"
import { probeTlsCertificates, type TcpConnection } from "./tls-probe.ts"
import { decodeOid, parseX509Der } from "./x509.ts"
import {
  buildTlsIndexShards,
  assertTlsZipDigest,
  EXPECTED_TLS_FINGERPRINTS,
  SHARD_HEX_CHARS,
} from "../../scripts/build-tls-index.ts"
import { containsSha256InShard } from "./sha256-index.ts"

const encoder = new TextEncoder()

function asn(tag: number, ...values: (Uint8Array | number[])[]): Uint8Array {
  const bytes = values.flatMap((value) => Array.from(value))
  const lenBytes =
    bytes.length < 128
      ? [bytes.length]
      : bytes.length < 256
        ? [0x81, bytes.length]
        : [0x82, (bytes.length >> 8) & 0xff, bytes.length & 0xff]
  return new Uint8Array([tag, ...lenBytes, ...bytes])
}

// A synthetic ASN.1 certificate used to check parsing, not signature validity.
function certDer(start = "261105105659Z", end = "271105105659Z") {
  const name = asn(
    0x30,
    asn(0x31, asn(0x30, asn(6, [0x55, 4, 3]), asn(0x0c, encoder.encode("example.test")))),
  )
  const sigAlgorithm = asn(0x30, asn(6, [0x2b, 0x65, 0x70]))
  const validity = asn(0x30, asn(0x17, encoder.encode(start)), asn(0x17, encoder.encode(end)))
  const spki = asn(0x30, sigAlgorithm, asn(3, [0, 1]))
  const tbs = asn(0x30, asn(2, [1]), sigAlgorithm, name, validity, name, spki)
  return asn(0x30, tbs, sigAlgorithm, asn(3, [0, 1]))
}

function pem(body: string): string {
  return "-----BEGIN CERTIFICATE-----\n" + body + "\n-----END CERTIFICATE-----"
}

function makeCertFrame(der: Uint8Array): Uint8Array {
  return new Uint8Array([
    0x16,
    3,
    3,
    ((der.length + 10) >> 8) & 0xff,
    (der.length + 10) & 0xff,
    0x0b,
    ((der.length + 6) >> 16) & 0xff,
    ((der.length + 6) >> 8) & 0xff,
    (der.length + 6) & 0xff,
    0,
    ((der.length + 3) >> 8) & 0xff,
    (der.length + 3) & 0xff,
    0,
    (der.length >> 8) & 0xff,
    der.length & 0xff,
    ...der,
  ])
}

function loadTestShard(shard: string) {
  if (shard === "a") return Promise.resolve(null)
  if (shard === "b") return Promise.resolve(new Uint8Array(31))
  return Promise.resolve(new Uint8Array(32).fill(0xcc))
}

function mockTransport(...chunks: Uint8Array[]) {
  const close = vi.fn().mockResolvedValue(undefined)
  const conn: TcpConnection = {
    write: vi.fn().mockResolvedValue(undefined),
    read: () => Promise.resolve(chunks.shift() ?? null),
    close,
  }
  return { conn, close }
}

describe("offline certificate checks", () => {
  it("extracts and hashes one DER certificate", async () => {
    const der = certDer()
    await expect(parseX509Der(der)).resolves.toMatchObject({
      subjectCn: "example.test",
      sha256: createHash("sha256").update(der).digest("hex"),
      notBefore: "2026-11-05T10:56:59Z",
    })
  })

  it("rejects trailing bytes, impossible dates, and reversed validity", async () => {
    await expect(parseX509Der(new Uint8Array([...certDer(), 0]))).rejects.toThrow("DER SEQUENCE")
    await expect(parseX509Der(certDer("260230000000Z"))).rejects.toThrow("validity time")
    await expect(parseX509Der(certDer("281105105659Z"))).rejects.toThrow("ends before")
  })

  it("isolates malformed PEM blocks and still reports the valid certificate", async () => {
    const der = certDer("261105105659Z", "491105105659Z")
    const bytes = createHash("sha256").update(der).digest()
    const bundle = [
      pem("!"),
      "-----BEGIN CERTIFICATE-----\nmissing footer",
      pem(Buffer.from(der).toString("base64")),
    ].join("\n")
    const items = await checkPemCertificatesLocally(bundle, () => Promise.resolve(bytes))
    expect(items.map((item) => item.status)).toEqual(["error", "error", "affected"])
    expect(items[2]?.reason).toBe("official_list_match")
  })
})

describe("check API boundary", () => {
  const url = "https://checker.test/api/check"

  it("rejects unsupported methods and malformed requests before opening any connection", async () => {
    const connector = vi.fn()
    const loadShard = vi.fn()
    const deps = { connector, loadShard }
    const method = await handleCheckRequest(new Request(url), deps)
    expect(method.status).toBe(405)
    expect(method.headers.get("Allow")).toBe("POST")
    for (const body of ["{", JSON.stringify({ targets: Array(31).fill("example.test") })]) {
      expect(
        (await handleCheckRequest(new Request(url, { method: "POST", body }), deps)).status,
      ).toBe(400)
    }
    expect(connector).not.toHaveBeenCalled()
    expect(loadShard).not.toHaveBeenCalled()
  })

  it("rejects a body over 64 KiB even without a Content-Length header", async () => {
    const connector = vi.fn()
    const loadShard = vi.fn()
    const request = new Request(url, { method: "POST", body: " ".repeat(65537) })
    expect(request.headers.get("content-length")).toBeNull()
    const response = await handleCheckRequest(request, { connector, loadShard })
    expect(response.status).toBe(413)
    expect(connector).not.toHaveBeenCalled()
    expect(loadShard).not.toHaveBeenCalled()
  })

  it("never connects to an IPv4 literal written with full-width digits", async () => {
    const connector = vi.fn().mockRejectedValue(new Error("unexpected"))
    const item = await checkSingleTarget("１２７.０.０.１", { connector, loadShard: loadTestShard })
    expect(item.status).toBe("error")
    expect(connector).not.toHaveBeenCalled()
  })

  it("keeps results ordered and never reports a missing or truncated shard as safe", async () => {
    const connector = vi.fn()
    const request = new Request(url, {
      method: "POST",
      body: JSON.stringify({
        targets: [
          "a".repeat(64),
          "b".repeat(64),
          "c".repeat(64),
          "C1" + "c".repeat(62),
          "host.local",
        ],
      }),
    })
    const response = await handleCheckRequest(request, { connector, loadShard: loadTestShard })
    expect(response.status).toBe(200)
    const { results } = CheckResponseSchema.parse(await response.json())
    expect(results.map((item) => item.status)).toEqual([
      "error",
      "error",
      "affected",
      "safe",
      "error",
    ])
    expect(results[0]?.errorMessage).toContain("unavailable")
    expect(results[1]?.errorMessage).toContain("truncated")
    expect(connector).not.toHaveBeenCalled()
  })
})

describe("check API abuse guards", () => {
  const url = "https://checker.test/api/check"
  const post = (body: unknown, headers?: HeadersInit) =>
    new Request(url, { method: "POST", body: JSON.stringify(body), headers })

  it("rejects cross-site browser requests and accepts same-origin or header-less clients", async () => {
    const deps = { connector: vi.fn(), loadShard: loadTestShard }
    const status = async (headers?: HeadersInit) =>
      (await handleCheckRequest(post({ targets: ["c".repeat(64)] }, headers), deps)).status
    expect(await status()).toBe(200)
    expect(await status({ Origin: "https://checker.test", "Sec-Fetch-Site": "same-origin" })).toBe(
      200,
    )
    expect(await status({ Origin: "https://proxy.test", "Sec-Fetch-Site": "same-origin" })).toBe(
      200,
    )
    expect(await status({ Origin: "https://evil.test" })).toBe(403)
    expect(await status({ Origin: "null" })).toBe(403)
    expect(await status({ "Sec-Fetch-Site": "cross-site" })).toBe(403)
    expect(await status({ "Sec-Fetch-Site": "same-site" })).toBe(403)
  })

  it("stops before reading the body when the caller exceeds its allowance", async () => {
    const loadShard = vi.fn()
    const response = await handleCheckRequest(post({ targets: ["c".repeat(64)] }), {
      connector: vi.fn(),
      loadShard,
      allowRequest: () => Promise.resolve(false),
    })
    expect(response.status).toBe(429)
    expect(response.headers.get("Retry-After")).toBe("60")
    expect(loadShard).not.toHaveBeenCalled()
  })

  it("probes only allowlisted ports from the web and leaves the CLI unrestricted", async () => {
    const connector = vi.fn().mockRejectedValue(new Error("refused"))
    const deps = { connector, loadShard: loadTestShard }
    const response = await handleCheckRequest(
      post({ targets: ["jprs.jp:22", "jprs.jp:8443", "jprs.jp"] }),
      deps,
    )
    const { results } = CheckResponseSchema.parse(await response.json())
    expect(results[0]?.errorMessage).toContain("Port 22 cannot be probed")
    expect(connector.mock.calls.map((call: unknown[]) => call[1])).toEqual([8443, 443])

    await checkSingleTarget("jprs.jp:22", { ...deps, allowPrivateHosts: true })
    expect(connector).toHaveBeenLastCalledWith("jprs.jp", 22, expect.any(Number))
  })

  it("looks up the parent wildcard once per name and caps the number of hosts", async () => {
    expect(parentWildcardName("www.example.jp")).toBe("*.example.jp")
    expect(parentWildcardName("example.jp")).toBeNull()
    expect(parentWildcardName("example.co.jp")).toBeNull()
    expect(parentWildcardName("192.0.2.1")).toBeNull()

    const hit = {
      id: 7,
      issuer_name: "C=JP, CN=JPRS OV RSA CA 2024 G1",
      not_before: "2026-10-01T00:00:00",
      not_after: "2049-01-01T00:00:00",
      serial_number: "aa",
    }
    const queried: string[] = []
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const href = input instanceof Request ? input.url : String(input)
      const name = new URL(href).searchParams.get("q") ?? ""
      queried.push(name)
      return Promise.resolve(Response.json(name === "*.example.jp" ? [hit] : []))
    })
    try {
      const lookup = createCtLookup({ maxHosts: 2 })
      expect((await lookup("a.example.jp")).hits[0]?.crtShId).toBe(7)
      expect((await lookup("b.example.jp")).hits[0]?.crtShId).toBe(7)
      expect(queried).toEqual(["a.example.jp", "*.example.jp", "b.example.jp"])
      expect((await lookup("c.example.jp")).error).toContain("limited to 2 hosts")
      expect(queried).toHaveLength(3)
      expect((await lookup("a.example.jp")).error).toBeNull()
    } finally {
      fetchSpy.mockRestore()
    }
  })
})

describe("TLS certificate probe over a mock transport", () => {
  it("assembles a certificate across fragmented TLS records and clears the timer", async () => {
    vi.useFakeTimers()
    try {
      const first = new Uint8Array([0x16, 3, 3, 0, 6, 0x0b, 0, 0, 8, 0, 0])
      const second = new Uint8Array([0x16, 3, 3, 0, 6, 5, 0, 0, 2, 0x30, 0])
      const { conn, close } = mockTransport(first.subarray(0, 4), first.subarray(4), second)
      const certs = await probeTlsCertificates("example.test", 443, () => Promise.resolve(conn))
      expect(certs).toEqual([new Uint8Array([0x30, 0])])
      expect(close).toHaveBeenCalledOnce()
      expect(vi.getTimerCount()).toBe(0)
    } finally {
      vi.useRealTimers()
    }
  })

  it("bounds both incoming TLS records and stalled transport writes", async () => {
    const { conn, close } = mockTransport(new Uint8Array([0x16, 3, 3, 0x40, 1]))
    await expect(
      probeTlsCertificates("example.test", 443, () => Promise.resolve(conn)),
    ).rejects.toThrow("16 KiB")
    expect(close).toHaveBeenCalledOnce()

    vi.useFakeTimers()
    try {
      const stalled = mockTransport()
      stalled.conn.write = () => new Promise(() => {})
      const probe = probeTlsCertificates(
        "example.test",
        443,
        () => Promise.resolve(stalled.conn),
        20,
      )
      const rejected = expect(probe).rejects.toThrow("timed out")
      await vi.advanceTimersByTimeAsync(20)
      await rejected
      expect(stalled.close).toHaveBeenCalledOnce()
    } finally {
      vi.useRealTimers()
    }
  })

  it("ignores non-fatal TLS warning alerts and explains protocol_version alert 70", async () => {
    const warningAlert = new Uint8Array([0x15, 3, 3, 0, 2, 1, 112])
    const certRecord = new Uint8Array([0x16, 3, 3, 0, 12, 0x0b, 0, 0, 8, 0, 0, 5, 0, 0, 2, 0x30, 0])
    const { conn } = mockTransport(
      warningAlert.subarray(0, 6),
      warningAlert.subarray(6),
      certRecord,
    )
    await expect(
      probeTlsCertificates("example.test", 443, () => Promise.resolve(conn)),
    ).resolves.toEqual([new Uint8Array([0x30, 0])])

    const fatal70 = mockTransport(new Uint8Array([0x15, 3, 3, 0, 2, 2, 70]))
    await expect(
      probeTlsCertificates("example.test", 443, () => Promise.resolve(fatal70.conn)),
    ).rejects.toThrow("code 70 protocol_version")

    const ccs = mockTransport(new Uint8Array([0x14, 3, 3, 0, 1, 1]))
    await expect(
      probeTlsCertificates("example.test", 443, () => Promise.resolve(ccs.conn)),
    ).rejects.toThrow("encrypted handshake")
  })

  it("returns the certificate when an alert follows it in the same chunk", async () => {
    const certRecord = [0x16, 3, 3, 0, 12, 0x0b, 0, 0, 8, 0, 0, 5, 0, 0, 2, 0x30, 0]
    for (const alert of [
      [2, 40],
      [1, 0],
    ]) {
      const { conn } = mockTransport(new Uint8Array([...certRecord, 0x15, 3, 3, 0, 2, ...alert]))
      await expect(
        probeTlsCertificates("example.test", 443, () => Promise.resolve(conn)),
      ).resolves.toEqual([new Uint8Array([0x30, 0])])
    }
  })

  it("rejects oversized OID subidentifiers and still decodes a 128-bit UUID arc", () => {
    const uuidArc = [0x69, 0x83, ...Array<number>(17).fill(0xff), 0x7f]
    expect(decodeOid(new Uint8Array(uuidArc), 0, uuidArc.length)).toBe(`2.25.${2n ** 128n - 1n}`)

    const longestArc = new Uint8Array(32).fill(0xff)
    longestArc[31] = 0x7f
    expect(decodeOid(longestArc, 0, 32)).toBe(`2.${2n ** 224n - 81n}`)

    const hostile = new Uint8Array(64 * 1024).fill(0xff)
    hostile[hostile.length - 1] = 0x7f
    expect(() => decodeOid(hostile, 0, 33)).toThrow("Unterminated")
    expect(() => decodeOid(hostile, 0, hostile.length)).toThrow("exceeded 32 bytes")
    expect(() => decodeOid(hostile, hostile.length - 33, hostile.length)).toThrow(
      "exceeded 32 bytes",
    )
  })

  it("decodes X.690 2.x multibyte OIDs, survives repeated socket errors, and surfaces CT errors", async () => {
    expect(decodeOid(new Uint8Array([0x88, 0x37, 0x03]), 0, 3)).toBe("2.999.3")
    expect(() => decodeOid(new Uint8Array([0x88]), 0, 1)).toThrow("Unterminated")
    expect(
      extractIssuerCnFromDn('C=JP, O="SECOM Trust Systems CO.,LTD.", CN="JPRS OV RSA CA 2024 G1"'),
    ).toBe("JPRS OV RSA CA 2024 G1")

    class FakeSocket extends EventEmitter {
      destroyed = false
      write(_data: Uint8Array, cb?: (err?: Error | null) => void) {
        cb?.(null)
        return true
      }
      destroy(err?: Error) {
        this.destroyed = true
        if (err) this.emit("error", err)
        return this
      }
    }
    const fake = new FakeSocket()
    const connector = createNodeTcpConnector({
      createSocket: () => fake,
    })
    const connPromise = connector("localhost", 443, 1000)
    fake.emit("connect")
    const conn = await connPromise
    fake.emit("data", Buffer.from([1, 2]))
    fake.emit("error", new Error("first reset"))
    fake.emit("error", new Error("second reset"))
    await expect(conn.read()).resolves.toEqual(new Uint8Array([1, 2]))
    await expect(conn.read()).rejects.toThrow("first reset")

    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(new Response("Bad Gateway", { status: 502 }))
    try {
      const ct = await queryCtAffectedCerts("jprs.jp")
      expect(ct).toEqual({ hits: [], error: "crt.sh returned HTTP 502" })
    } finally {
      fetchSpy.mockRestore()
    }
  })

  it("rejects a TLS.zip whose SHA-256 differs from the pinned digest", () => {
    expect(() => assertTlsZipDigest(new Uint8Array([1]))).toThrow("SHA-256 mismatch")
  })

  it("validates TLS.txt line format, expected count, non-empty shards, and sorted binary output", () => {
    expect(EXPECTED_TLS_FINGERPRINTS).toBe(152_917)
    const lines: string[] = []
    for (const prefix of SHARD_HEX_CHARS) {
      lines.push(`cert sha256=${prefix}f${"0".repeat(62)}`)
      lines.push(`cert sha256=${prefix}1${"a".repeat(62)}`)
    }
    const built = buildTlsIndexShards(lines.join("\n"), { expectedTotal: 32 })
    expect(built.totalFingerprints).toBe(32)
    expect(built.shards.size).toBe(16)
    expect(containsSha256InShard(built.shards.get("0")!, `01${"a".repeat(62)}`)).toBe(true)
    expect(containsSha256InShard(built.shards.get("f")!, `ff${"0".repeat(62)}`)).toBe(true)

    expect(() => buildTlsIndexShards("<html>maintenance</html>")).toThrow("Malformed fingerprint")
    expect(() =>
      buildTlsIndexShards(`cert sha256=${"a".repeat(64)}`, { expectedTotal: 16 }),
    ).toThrow("Expected 16")
    expect(() =>
      buildTlsIndexShards(`cert sha256=${"a".repeat(64)}`, {
        expectedTotal: 1,
        requireAllShardsNonEmpty: true,
      }),
    ).toThrow('shard "0" is empty')
  })

  it("checks exact 1-second cutoff boundaries for TLS, S/MIME, and JPRS margin windows", () => {
    const baseCert: CertificateSummary = {
      sha256: "d".repeat(64),
      serialNumberHex: "01",
      issuerCn: "SECOM Passport for Web OV RSA CA 2024",
      issuerO: "SECOM Trust Systems CO.,LTD.",
      issuerFull: "CN=SECOM Passport for Web OV RSA CA 2024",
      subjectCn: "example.jp",
      sanDnsNames: ["example.jp"],
      notBefore: "2026-11-05T10:56:59Z",
      notAfter: "2049-11-05T10:56:59Z",
      signatureAlgorithm: "SHA256withRSA",
      ocspUrls: [],
      crlUrls: [],
    }
    expect(evaluateCertificate({ cert: baseCert, inOfficialList: false }).reason).toBe(
      "affected_ca_before_remediation",
    )
    expect(
      evaluateCertificate({
        cert: { ...baseCert, notBefore: "2026-11-05T10:57:00Z" },
        inOfficialList: false,
      }).reason,
    ).toBe("reissued_after_remediation")

    const smimeBefore = evaluateCertificate({
      cert: {
        ...baseCert,
        issuerCn: "SECOM Passport for PublicID SMIME RSA CA 2024",
        notBefore: "2026-11-05T12:59:59Z",
      },
      inOfficialList: false,
    })
    expect(smimeBefore.status).toBe("affected")
    expect(smimeBefore.reason).toBe("affected_smime_before_remediation")

    const smimeAtCutoff = evaluateCertificate({
      cert: {
        ...baseCert,
        issuerCn: "SECOM Passport for PublicID SMIME RSA CA 2024",
        notBefore: "2026-11-05T13:00:00Z",
      },
      inOfficialList: false,
    })
    expect(smimeAtCutoff.status).toBe("safe")
    expect(smimeAtCutoff.reason).toBe("reissued_after_remediation")

    const jprsAtTls = evaluateCertificate({
      cert: {
        ...baseCert,
        issuerCn: "JPRS OV RSA CA 2024 G1",
        notBefore: "2026-11-05T10:57:00Z",
      },
      inOfficialList: false,
    })
    expect(jprsAtTls.reason).toBe("jprs_margin_window")

    const jprsBeforeEnd = evaluateCertificate({
      cert: {
        ...baseCert,
        issuerCn: "JPRS OV RSA CA 2024 G1",
        notBefore: "2026-11-05T13:59:59Z",
      },
      inOfficialList: false,
    })
    expect(jprsBeforeEnd.reason).toBe("jprs_margin_window")

    const jprsAtEnd = evaluateCertificate({
      cert: {
        ...baseCert,
        issuerCn: "JPRS OV RSA CA 2024 G1",
        notBefore: "2026-11-05T14:00:00Z",
      },
      inOfficialList: false,
    })
    expect(jprsAtEnd.status).toBe("safe")
    expect(jprsAtEnd.reason).toBe("reissued_after_remediation")
  })

  it("parses GeneralizedTime, UniversalString, and v3 SAN / AIA OCSP / CRL extensions while rejecting odd BMPString", async () => {
    const universalCn = new Uint8Array([0, 0, 0, 0x61, 0, 0, 0, 0x2e, 0, 0, 0, 0x6a, 0, 0, 0, 0x70])
    const name = asn(0x30, asn(0x31, asn(0x30, asn(6, [0x55, 4, 3]), asn(0x1c, universalCn))))
    const sigAlgorithm = asn(0x30, asn(6, [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 11]))
    const validity = asn(
      0x30,
      asn(0x18, encoder.encode("20261105105700Z")),
      asn(0x18, encoder.encode("20271105105700Z")),
    )
    const spki = asn(0x30, sigAlgorithm, asn(3, [0, 1]))
    const sanExt = asn(
      0x30,
      asn(6, [0x55, 0x1d, 0x11]),
      asn(4, asn(0x30, asn(0x82, encoder.encode("www.a.jp")))),
    )
    const aiaExt = asn(
      0x30,
      asn(6, [0x2b, 6, 1, 5, 5, 7, 1, 1]),
      asn(
        4,
        asn(
          0x30,
          asn(
            0x30,
            asn(6, [0x2b, 6, 1, 5, 5, 7, 0x30, 1]),
            asn(0x86, encoder.encode("http://ocsp.example.jp")),
          ),
        ),
      ),
    )
    const crlExt = asn(
      0x30,
      asn(6, [0x55, 0x1d, 0x1f]),
      asn(
        4,
        asn(
          0x30,
          asn(
            0x30,
            asn(0xa0, asn(0xa0, asn(0x86, encoder.encode("http://crl.example.jp/ca.crl")))),
          ),
        ),
      ),
    )
    const extensions = asn(0xa3, asn(0x30, sanExt, aiaExt, crlExt))
    const tbs = asn(
      0x30,
      asn(0xa0, asn(2, [2])),
      asn(2, [0, 0x81]),
      sigAlgorithm,
      name,
      validity,
      name,
      spki,
      extensions,
    )
    const der = asn(0x30, tbs, sigAlgorithm, asn(3, [0, 1]))
    const summary = await parseX509Der(der)
    expect(summary.subjectCn).toBe("a.jp")
    expect(summary.notBefore).toBe("2026-11-05T10:57:00Z")
    expect(summary.sanDnsNames).toEqual(["www.a.jp"])
    expect(summary.ocspUrls).toEqual(["http://ocsp.example.jp"])
    expect(summary.crlUrls).toEqual(["http://crl.example.jp/ca.crl"])

    const oddBmpName = asn(
      0x30,
      asn(0x31, asn(0x30, asn(6, [0x55, 4, 3]), asn(0x1e, [0x00, 0x61, 0x00]))),
    )
    const badTbs = asn(0x30, asn(2, [1]), sigAlgorithm, oddBmpName, validity, oddBmpName, spki)
    await expect(parseX509Der(asn(0x30, badTbs, sigAlgorithm, asn(3, [0, 1])))).rejects.toThrow(
      "BMPString",
    )
  })

  it("handles transport and target edge cases including pending socket close and shard Promise dedup", async () => {
    expect(parseSingleTarget("example.jp:0").kind).toBe("invalid")
    expect(parseSingleTarget("example.jp:65536").kind).toBe("invalid")
    expect(parseSingleTarget("http://example.jp:80/")).toMatchObject({
      kind: "host",
      hostname: "example.jp",
      port: 443,
    })
    expect(parseSingleTarget("https://example.jp:8443/path")).toMatchObject({
      kind: "host",
      hostname: "example.jp",
      port: 8443,
    })
    expect(parseSingleTarget("JPRS.JP.")).toMatchObject({
      kind: "host",
      hostname: "jprs.jp",
      port: 443,
    })
    expect(
      parseSingleTarget(
        `${"a".repeat(63)}.${"b".repeat(63)}.${"c".repeat(63)}.${"d".repeat(63)}.jp`,
      ).kind,
    ).toBe("invalid")

    const { conn: doneConn } = mockTransport(new Uint8Array([0x16, 3, 3, 0, 4, 0x0e, 0, 0, 0]))
    await expect(
      probeTlsCertificates("example.test", 443, () => Promise.resolve(doneConn)),
    ).rejects.toThrow("without sending a certificate")

    const { conn: badLenConn } = mockTransport(
      new Uint8Array([0x16, 3, 3, 0, 9, 0x0b, 0, 0, 5, 0, 0, 4, 0, 0]),
    )
    await expect(
      probeTlsCertificates("example.test", 443, () => Promise.resolve(badLenConn)),
    ).rejects.toThrow("Certificate list length")

    class PendingSocket extends EventEmitter {
      destroyed = false
      write(_data: Uint8Array, cb?: (err?: Error | null) => void) {
        cb?.(null)
        return true
      }
      destroy() {
        this.destroyed = true
        return this
      }
    }
    const pendingSock = new PendingSocket()
    const connPromise = createNodeTcpConnector({ createSocket: () => pendingSock })(
      "localhost",
      443,
      1000,
    )
    pendingSock.emit("connect")
    const liveConn = await connPromise
    const pendingRead = liveConn.read()
    await liveConn.close()
    await expect(pendingRead).resolves.toBeNull()

    const tmpShardDir = mkdtempSync(join(tmpdir(), "shard-test-"))
    try {
      writeFileSync(join(tmpShardDir, "a.bin"), new Uint8Array(32).fill(0xaa))
      const loader = createFsShardLoader(tmpShardDir)
      const [p1, p2] = [loader("a"), loader("a")]
      expect(p1).toBe(p2)
      await expect(p1).resolves.toHaveLength(32)
      await expect(loader("b")).resolves.toBeNull()
    } finally {
      rmSync(tmpShardDir, { recursive: true, force: true })
    }
  })

  it("filters and caps CT hits, promotes safe edge certs to ct_affected_behind_proxy, and skips CT when affected", async () => {
    const futureIso = "2028-01-01T00:00:00Z"
    const rows = [
      {
        id: 1,
        issuer_name: 'C=JP, CN="JPRS OV RSA CA 2024 G1"',
        not_before: "2026-10-01T00:00:00",
        not_after: futureIso,
        serial_number: "aa00",
      },
      {
        id: 2,
        issuer_name: 'C=JP, CN="JPRS OV RSA CA 2024 G1"',
        not_before: "2026-10-01T00:00:00",
        not_after: futureIso,
        serial_number: "aa00",
      },
      {
        id: 3,
        issuer_name: 'C=JP, CN="JPRS OV RSA CA 2024 G1"',
        not_before: "2025-01-01T00:00:00Z",
        not_after: "2025-06-01T00:00:00Z",
        serial_number: "expired",
      },
      ...Array.from({ length: 11 }, (_, i) => ({
        id: 10 + i,
        issuer_name: "C=JP, CN=SECOM Passport for Web SR 3.0 CA",
        not_before: "2026-10-15T00:00:00Z",
        not_after: futureIso,
        serial_number: `bb${i.toString(16).padStart(2, "0")}`,
      })),
    ]

    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(
        new Response(JSON.stringify(rows), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
      )
      .mockRejectedValueOnce(new Error("AbortError: signal timed out"))
      .mockResolvedValueOnce(
        new Response(JSON.stringify([rows[0]]), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
      )

    try {
      const capped = await queryCtAffectedCerts("proxy.jprs.jp")
      expect(capped.error).toBeNull()
      expect(capped.hits).toHaveLength(10)
      expect(capped.hits[0]?.serialNumber).toBe("AA00")

      const timedOut = await queryCtAffectedCerts("proxy.jprs.jp")
      expect(timedOut.hits).toEqual([])
      expect(timedOut.error).toContain("timed out")

      const safeLeaf = certDer("261110000000Z", "271110000000Z")
      const promoted = await checkSingleTarget("jprs.jp", {
        connector: () => Promise.resolve(mockTransport(makeCertFrame(safeLeaf)).conn),
        loadShard: () => Promise.resolve(new Uint8Array(32).fill(0xff)),
        includeCt: true,
      })
      expect(promoted.status).toBe("warning")
      expect(promoted.reason).toBe("ct_affected_behind_proxy")
      expect(promoted.matchedBrand).toBe("JPRS")
      expect(fetchSpy).toHaveBeenCalledTimes(3)

      const affectedHash = createHash("sha256").update(safeLeaf).digest()
      const alreadyAffected = await checkSingleTarget("jprs.jp", {
        connector: () => Promise.resolve(mockTransport(makeCertFrame(safeLeaf)).conn),
        loadShard: () => Promise.resolve(new Uint8Array(affectedHash)),
        includeCt: true,
      })
      expect(alreadyAffected.status).toBe("affected")
      expect(fetchSpy).toHaveBeenCalledTimes(3)
    } finally {
      fetchSpy.mockRestore()
    }
  })
})
