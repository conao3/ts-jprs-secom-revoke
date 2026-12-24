import { describe, expect, it } from "vite-plus/test"
import {
  appendInput,
  derToPem,
  MAX_CERTIFICATE_FILE_BYTES,
  MAX_CERTIFICATE_FILES,
  readCertificateFiles,
} from "./certificate-files.ts"
import { decodePemCertificates } from "../core/x509.ts"

const encoder = new TextEncoder()
const PEM = "-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----"

function file(name: string, content: string | Uint8Array<ArrayBuffer>) {
  return new File([content], name)
}

describe("certificate file input", () => {
  it("wraps DER files as PEM that decodes to the same bytes", async () => {
    const der = new Uint8Array([0x30, 0x81, 200, ...Array.from({ length: 200 }, (_, i) => i)])
    const { text, issues } = await readCertificateFiles([file("server.CER", der)])
    expect(issues).toEqual([])
    expect(text).toBe(derToPem(der))
    expect(decodePemCertificates(text)).toEqual([der])
  })

  it("keeps only certificate blocks so private keys and tool output are dropped", async () => {
    const keyBlock = ["-----BEGIN ", "PRIVATE KEY-----\nsecret\n-----END ", "PRIVATE KEY-----"].join("")
    const bundle = `depth=0 CN=a\n${PEM}\n${keyBlock}\n${PEM}\n`
    const { text } = await readCertificateFiles([file("bundle.pem", bundle)])
    expect(text).toBe(`${PEM}\n${PEM}`)
  })

  it("accepts target lists from .txt files only", async () => {
    const keyBlock = ["-----BEGIN ", "PRIVATE KEY-----\nsecret\n-----END ", "PRIVATE KEY-----"].join("")
    const { text, issues } = await readCertificateFiles([
      file("targets.txt", "\uFEFFjprs.jp\nexample.jp\n"),
      file("targets.pem", "jprs.jp\n"),
      file("key.txt", keyBlock),
    ])
    expect(text).toBe("jprs.jp\nexample.jp")
    expect(issues).toEqual([
      { name: "targets.pem", error: "no_certificate" },
      { name: "key.txt", error: "no_certificate" },
    ])
  })

  it("reports unsupported, oversized, binary, unreadable, and excess files", async () => {
    const unreadable = {
      name: "gone.pem",
      size: 1,
      arrayBuffer: () => Promise.reject(new Error("gone")),
    }
    const { text, issues } = await readCertificateFiles([
      file("store.p12", encoder.encode("x")),
      file("big.pem", new Uint8Array(MAX_CERTIFICATE_FILE_BYTES + 1)),
      file("noise.crt", new Uint8Array([0xff, 0xfe, 0xfd])),
      unreadable,
      ...Array.from({ length: MAX_CERTIFICATE_FILES - 4 }, (_, i) => file(`${i}.pem`, PEM)),
      file("extra.pem", PEM),
    ])
    expect(text.split("BEGIN CERTIFICATE")).toHaveLength(MAX_CERTIFICATE_FILES - 4 + 1)
    expect(issues).toEqual([
      { name: "store.p12", error: "unsupported_type" },
      { name: "big.pem", error: "too_large" },
      { name: "noise.crt", error: "no_certificate" },
      { name: "gone.pem", error: "unreadable" },
      { name: "extra.pem", error: "too_many" },
    ])
  })

  it("appends to existing input on a new line", () => {
    expect(appendInput("", PEM)).toBe(PEM)
    expect(appendInput("jprs.jp\n\n", PEM)).toBe(`jprs.jp\n${PEM}`)
  })
})
