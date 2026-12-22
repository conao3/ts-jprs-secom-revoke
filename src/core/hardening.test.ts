import { createHash } from "node:crypto"
import { EventEmitter } from "node:events"
import { describe, expect, it, vi } from "vite-plus/test"
import { handleCheckRequest } from "./check-api.ts"
import {
  CheckResponseSchema,
  checkPemCertificatesLocally,
  extractIssuerCnFromDn,
  queryCtAffectedCerts,
} from "./checker.ts"
import { createNodeTcpConnector } from "./node-transport.ts"
import { probeTlsCertificates, type TcpConnection } from "./tls-probe.ts"
import { decodeOid, parseX509Der } from "./x509.ts"
import {
  buildTlsIndexShards,
  EXPECTED_TLS_FINGERPRINTS,
  SHARD_HEX_CHARS,
} from "../../scripts/build-tls-index.ts"
import { containsSha256InShard } from "./sha256-index.ts"

const encoder = new TextEncoder()

function asn(tag: number, ...values: (Uint8Array | number[])[]): Uint8Array {
  const bytes = values.flatMap((value) => Array.from(value))
  return new Uint8Array([
    tag,
    ...(bytes.length < 128 ? [bytes.length] : [0x81, bytes.length]),
    ...bytes,
  ])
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
    const der = certDer()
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
})
