import { describe, expect, it } from "vite-plus/test"
import { MESSAGES } from "../i18n.ts"
import { CUTOFF_LABELS } from "../ui/format.ts"
import {
  AFFECTED_ISSUING_CAS,
  buildOpensslCheckCommand,
  CertificateSummarySchema,
  evaluateCertificate,
  findAffectedCa,
  type CertificateSummary,
} from "./revocation-rules.ts"
import { containsSha256InShard } from "./sha256-index.ts"
import { generatePredictableSerialStream, longToJavaSeedBytes, sha1 } from "./sha1prng.ts"
import { isPublicHostnameAllowed, parseSingleTarget } from "./checker.ts"
import { isPrivateOrReservedIp } from "./ip.ts"
import { createNodeTcpConnector } from "./node-transport.ts"
import { buildTls12ClientHello } from "./tls-probe.ts"

function makeCert(overrides: Partial<CertificateSummary> = {}): CertificateSummary {
  return {
    sha256: "a".repeat(64),
    serialNumberHex: "19F525C545E9FEB7F7863B8E9F0333D5",
    issuerCn: "JPRS OV RSA CA 2024 G1",
    issuerO: "Japan Registry Services Co., Ltd.",
    issuerFull: "C=JP, O=Japan Registry Services Co., Ltd., CN=JPRS OV RSA CA 2024 G1",
    subjectCn: "example.jp",
    sanDnsNames: ["example.jp"],
    notBefore: "2026-09-07T06:43:35Z",
    notAfter: "2049-09-07T06:43:35Z",
    signatureAlgorithm: "SHA256withRSA",
    ocspUrls: [],
    crlUrls: [],
    ...overrides,
  }
}

function evaluate(cert: CertificateSummary, inOfficialList: boolean, nowMs: number) {
  return evaluateCertificate({ cert, inOfficialList, nowMs })
}

describe("revocation rules", () => {
  it("matches all 13 TLS and 2 S/MIME official CAs case-insensitively", () => {
    const expected = [
      ["JPRS Organization Validation Authority - G4", "JPRS", "TLS"],
      ["JPRS Domain Validation Authority - G4", "JPRS", "TLS"],
      ["JPRS OV RSA CA 2024 G1", "JPRS", "TLS"],
      ["JPRS OV ECC CA 2024 G1", "JPRS", "TLS"],
      ["JPRS DV RSA CA 2024 G1", "JPRS", "TLS"],
      ["JPRS DV ECC CA 2024 G1", "JPRS", "TLS"],
      ["SECOM Passport for Web SR 3.0 CA", "SECOM", "TLS"],
      ["SECOM Passport for Web OV RSA CA 2024", "SECOM", "TLS"],
      ["SECOM Passport for Web OV ECC CA 2024", "SECOM", "TLS"],
      ["NII Open Domain CA - G8 RSA", "NII UPKI", "TLS"],
      ["NII Open Domain CA - G8 ECC", "NII UPKI", "TLS"],
      ["NII Open Domain CA - G7 RSA", "NII UPKI", "TLS"],
      ["NII Open Domain CA - G7 ECC", "NII UPKI", "TLS"],
      ["SECOM Passport for PublicID SMIME RSA CA 2023", "SECOM", "S/MIME"],
      ["SECOM Passport for PublicID SMIME RSA CA 2024", "SECOM", "S/MIME"],
    ] as const
    expect(AFFECTED_ISSUING_CAS).toEqual(
      expected.map(([cn, brand, certType]) => ({ cn, brand, certType })),
    )
    for (const [cn, brand, certType] of expected) {
      expect(findAffectedCa(cn.toLowerCase()), cn).toEqual({ cn, brand, certType })
    }
    expect(findAffectedCa("SECOM Passport for Web EV RSA CA 2024")).toBeNull()
  })

  it("flags certificates matching official TLS.zip list as affected", () => {
    const res = evaluateCertificate({ cert: makeCert(), inOfficialList: true })
    expect(res.status).toBe("affected")
    expect(res.reason).toBe("official_list_match")
    expect(res.inOfficialList).toBe(true)
  })

  it("flags affected CA issued before 2026-11-05T10:57:00Z as affected", () => {
    const res = evaluateCertificate({
      cert: makeCert({ notBefore: "2026-11-05T10:56:59Z" }),
      inOfficialList: false,
    })
    expect(res.status).toBe("affected")
    expect(res.reason).toBe("affected_ca_before_remediation")
  })

  it("flags JPRS certs in the 10:57Z..14:00Z conservative notice window as warning", () => {
    const res = evaluateCertificate({
      cert: makeCert({ notBefore: "2026-11-05T12:00:00Z" }),
      inOfficialList: false,
    })
    expect(res.status).toBe("warning")
    expect(res.reason).toBe("jprs_margin_window")
  })

  it("reports expired certificates in the affected scope with their own reason", () => {
    const cert = makeCert({ notAfter: "2026-12-01T00:00:00Z" })
    const before = Date.parse("2026-11-30T23:59:59Z")
    const after = Date.parse("2026-12-01T00:00:01Z")
    const smime = { ...cert, issuerCn: "SECOM Passport for PublicID SMIME RSA CA 2024" }

    expect(evaluate(cert, true, before).reason).toBe("official_list_match")
    expect(evaluate(cert, false, before).reason).toBe("affected_ca_before_remediation")
    expect(evaluate(smime, false, before).reason).toBe("affected_smime_before_remediation")
    for (const result of [
      evaluate(cert, true, after),
      evaluate(cert, false, after),
      evaluate(smime, false, after),
    ]) {
      expect(result).toMatchObject({ status: "affected", reason: "affected_expired" })
    }

    const reissued = { ...cert, notBefore: "2026-11-20T00:00:00Z" }
    expect(evaluate(reissued, false, after)).toMatchObject({
      status: "safe",
      reason: "reissued_after_remediation",
    })
  })

  it("marks reissued certificates after cutoff as safe", () => {
    const res = evaluateCertificate({
      cert: makeCert({
        issuerCn: "NII Open Domain CA - G8 RSA",
        notBefore: "2026-11-11T15:04:48Z",
      }),
      inOfficialList: false,
    })
    expect(res.status).toBe("safe")
    expect(res.reason).toBe("reissued_after_remediation")
  })

  it("marks unaffected CAs such as EV or Google Trust Services as safe", () => {
    const res = evaluateCertificate({
      cert: makeCert({
        issuerCn: "SECOM Passport for Web EV RSA CA 2024",
        issuerO: "SECOM Trust Systems CO.,LTD.",
        notBefore: "2026-09-04T03:16:11Z",
      }),
      inOfficialList: false,
    })
    expect(res.status).toBe("safe")
    expect(res.reason).toBe("unaffected_ca")
  })

  it("fails closed when an affected CA certificate has an unparseable notBefore", () => {
    expect(() =>
      evaluateCertificate({
        cert: makeCert({ notBefore: "not-a-timestamp" }),
        inOfficialList: false,
      }),
    ).toThrow("Invalid certificate notBefore timestamp")
    expect(
      CertificateSummarySchema.safeParse(makeCert({ notBefore: "not-a-timestamp" })).success,
    ).toBe(false)
  })

  it("renders the S/MIME remediation cutoff for reissued S/MIME certificates", () => {
    expect(MESSAGES.ja.reason.reissued_after_remediation(CUTOFF_LABELS, "S/MIME")).toContain(
      CUTOFF_LABELS.smime,
    )
    expect(MESSAGES.en.reason.reissued_after_remediation(CUTOFF_LABELS, "S/MIME")).toContain(
      CUTOFF_LABELS.smime,
    )
    expect(MESSAGES.en.reason.reissued_after_remediation(CUTOFF_LABELS, "TLS")).toContain(
      CUTOFF_LABELS.tls,
    )
    expect(MESSAGES.en.stats.warningNote("1")).toContain("1 warning host")
    expect(MESSAGES.en.stats.warningNote("1")).toContain("is left out")
    expect(MESSAGES.en.stats.warningNote("2")).toContain("2 warning hosts")
    expect(MESSAGES.en.stats.warningNote("2")).toContain("are left out")
  })

  it("sanitizes openssl check command", () => {
    const cmd = buildOpensslCheckCommand("jprs.jp", 443)
    expect(cmd).toContain("-connect jprs.jp:443 -servername jprs.jp")
    expect(buildOpensslCheckCommand("jprs.jp; $(touch /tmp/x) | `id` 'a' \"b\" &\n>c")).toBe(
      "openssl s_client -connect jprs.jptouchtmpxidabc:443 -servername jprs.jptouchtmpxidabc </dev/null 2>/dev/null | openssl x509 -noout -issuer -dates -serial -fingerprint -sha256",
    )
  })
})

describe("sha256 shard binary search", () => {
  it("finds exact 32-byte hashes in sorted shard buffer", () => {
    const hashes = [
      "0a29e44ed7b441b15c0f434caf43e203b59892d0661d7ca1953f8911c6e92460",
      "0c7e7cfd79d300db7b14bc0fce0964ea6e50dd0623a758460114ef94067a90af",
      "0fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    ]
    const shard = new Uint8Array(hashes.length * 32)
    hashes.forEach((hex, idx) => {
      for (let b = 0; b < 32; b++) {
        shard[idx * 32 + b] = Number.parseInt(hex.slice(b * 2, b * 2 + 2), 16)
      }
    })

    expect(containsSha256InShard(shard, hashes[0]!)).toBe(true)
    expect(containsSha256InShard(shard, hashes[1]!.toUpperCase())).toBe(true)
    expect(containsSha256InShard(shard, hashes[2]!)).toBe(true)
    expect(containsSha256InShard(shard, "0".repeat(64))).toBe(false)
  })
})

describe("OpenJDK SHA1PRNG bit-exact compatibility", () => {
  it("computes standard FIPS 180-4 SHA-1 digest", () => {
    const digest = sha1(new TextEncoder().encode("abc"))
    const hex = Array.from(digest, (b) => b.toString(16).padStart(2, "0")).join("")
    expect(hex).toBe("a9993e364706816aba3e25717850c26c9cd0d89d")
  })

  it("reproduces exact OpenJDK SecureRandom.setSeed(long) SHA1PRNG 127-bit serial stream", () => {
    const stream = generatePredictableSerialStream(longToJavaSeedBytes(1762339020000n), 5)
    expect(stream.map((s) => s.serialHex)).toEqual([
      "0D905E4CBA604FB44AB09C5116C70063",
      "25F4994D89A97C29DF7D0DD4F55A9A27",
      "7C8CBB05AA28943F1256254F98753408",
      "7A8D16291A06A3E9978C2ABBFCB6F0F1",
      "16C8F820FA02B373CA4D431CD7400EFB",
    ])
  })

  it("reproduces the OpenJDK SHA1PRNG stream seeded with the TLS remediation time", () => {
    const stream = generatePredictableSerialStream(longToJavaSeedBytes(1793876220000n), 5)
    expect(stream.map((s) => s.serialHex)).toEqual([
      "11AC32A78A4CC9C0BAD1F7172835E295",
      "39F32D65ACB642805A807B7E94FEEF0C",
      "37E3CF639031F13D7607DBE260D0B248",
      "3C5DAFF8DF14A00EDF508F197DC8AAD8",
      "558E565D36261B7EB8F45C3596B76154",
    ])
  })
})

describe("target parser and SSRF guard", () => {
  it("parses hostnames, URLs, host:port, and SHA-256 hashes", () => {
    expect(parseSingleTarget("https://jprs.jp/pubcert/")).toEqual({
      kind: "host",
      raw: "https://jprs.jp/pubcert/",
      hostname: "jprs.jp",
      port: 443,
    })
    expect(parseSingleTarget("example.jp:8443")).toEqual({
      kind: "host",
      raw: "example.jp:8443",
      hostname: "example.jp",
      port: 8443,
    })
    expect(
      parseSingleTarget("0A29E44ED7B441B15C0F434CAF43E203B59892D0661D7CA1953F8911C6E92460"),
    ).toEqual({
      kind: "sha256",
      raw: "0A29E44ED7B441B15C0F434CAF43E203B59892D0661D7CA1953F8911C6E92460",
      sha256: "0a29e44ed7b441b15c0f434caf43e203b59892d0661d7ca1953f8911c6e92460",
    })
  })

  it("converts internationalized hostnames to Punycode without accepting URL syntax", () => {
    for (const [input, hostname, port] of [
      ["日本語.jp", "xn--wgv71a119e.jp", 443],
      ["WWW.日本語.jp:8443", "www.xn--wgv71a119e.jp", 8443],
      ["日本語。jp。", "xn--wgv71a119e.jp", 443],
      ["https://日本語.jp/", "xn--wgv71a119e.jp", 443],
    ] as const) {
      expect(parseSingleTarget(input), input).toEqual({ kind: "host", raw: input, hostname, port })
    }
    for (const input of [
      "user@日本語.jp",
      "日本語.jp#x",
      "日本語.jp?x",
      "日本語.jp\\x",
      "日本語%2ejp",
      "日本 語.jp",
      "日本\t語.jp",
      "日本語\uff0fx.jp",
      "日本語",
      `${"あ".repeat(63)}.jp`,
    ]) {
      expect(parseSingleTarget(input).kind, input).toBe("invalid")
    }
  })

  it("accepts single-label internal hosts and IPv6 literals only when allowPrivateHosts is true", () => {
    expect(parseSingleTarget("localhost").kind).toBe("invalid")
    expect(parseSingleTarget("[::1]:8443").kind).toBe("invalid")

    expect(parseSingleTarget("localhost", { allowPrivateHosts: true })).toEqual({
      kind: "host",
      raw: "localhost",
      hostname: "localhost",
      port: 443,
    })
    expect(parseSingleTarget("intranet:8443", { allowPrivateHosts: true })).toEqual({
      kind: "host",
      raw: "intranet:8443",
      hostname: "intranet",
      port: 8443,
    })
    expect(parseSingleTarget("[::1]:8443", { allowPrivateHosts: true })).toEqual({
      kind: "host",
      raw: "[::1]:8443",
      hostname: "::1",
      port: 8443,
    })
    expect(
      parseSingleTarget("https://[2001:db8::1]:8443/health", { allowPrivateHosts: true }),
    ).toEqual({
      kind: "host",
      raw: "https://[2001:db8::1]:8443/health",
      hostname: "2001:db8::1",
      port: 8443,
    })
    expect(buildOpensslCheckCommand("::1", 8443)).toContain("-connect [::1]:8443 ")
    expect(buildOpensslCheckCommand("::1", 8443)).not.toContain("-servername")
  })

  it("reports non-64-character hex fingerprints with a SHA-256 length error", () => {
    const shortHex = parseSingleTarget("a".repeat(62))
    expect(shortHex).toEqual({
      kind: "invalid",
      raw: "a".repeat(62),
      error: "SHA-256 fingerprint must be 64 hexadecimal characters",
    })
    expect(parseSingleTarget("sha256:1234").kind).toBe("invalid")
  })

  it("blocks private, reserved, and IPv4 variant hostnames for web probing", () => {
    expect(isPublicHostnameAllowed("jprs.jp")).toBe(true)
    expect(isPublicHostnameAllowed("test.xn--wgv71a119e.jp")).toBe(true)
    for (const blocked of [
      "localhost",
      "127.0.0.1",
      "127.1",
      "0177.0.0.1",
      "0x7f.0.0.1",
      "2130706433",
      "::1",
      "[::1]",
      "internal.local",
      "svc.test",
      "svc.invalid",
      "svc.example",
      "db.corp",
      "nas.home",
      "gw.private",
    ]) {
      expect(isPublicHostnameAllowed(blocked), blocked).toBe(false)
    }
  })

  it("omits the SNI extension when building ClientHello for IPv4 or IPv6 literals", () => {
    const domainHello = buildTls12ClientHello("jprs.jp")
    const ipv4Hello = buildTls12ClientHello("203.0.113.10")
    const ipv6Hello = buildTls12ClientHello("2001:db8::1")
    expect(Buffer.from(domainHello).includes(Buffer.from("jprs.jp"))).toBe(true)
    expect(Buffer.from(ipv4Hello).includes(Buffer.from("203.0.113.10"))).toBe(false)
    expect(Buffer.from(ipv6Hello).includes(Buffer.from("2001:db8::1"))).toBe(false)
  })

  it("rejects private, loopback, link-local, CGNAT, and ULA addresses after DNS resolution in public mode", async () => {
    for (const ip of [
      "127.0.0.1",
      "10.1.2.3",
      "100.64.1.1",
      "169.254.169.254",
      "172.16.0.1",
      "192.168.1.1",
      "::1",
      "fc00::1",
      "fe80::1",
      "::ffff:127.0.0.1",
    ]) {
      expect(isPrivateOrReservedIp(ip), ip).toBe(true)
    }
    expect(isPrivateOrReservedIp("1.1.1.1")).toBe(false)
    expect(isPrivateOrReservedIp("2606:4700:4700::1111")).toBe(false)

    const connector = createNodeTcpConnector({
      allowPrivateHosts: false,
      lookup: (_host, opts, cb) => {
        if (opts.all) {
          cb(null, [{ address: "127.0.0.1", family: 4 }])
        } else {
          cb(null, "127.0.0.1", 4)
        }
      },
    })

    await expect(connector("rebind.jprs.jp", 443, 500)).rejects.toThrow("private or reserved")
  })
})
