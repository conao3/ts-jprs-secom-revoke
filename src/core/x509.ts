import type { CertificateSummary } from "./revocation-rules.ts"

type Asn1Node = {
  tag: number
  headerLen: number
  valueStart: number
  valueEnd: number
  end: number
}

const SIG_ALG_OIDS: Record<string, string> = {
  "1.2.840.113549.1.1.5": "SHA1withRSA",
  "1.2.840.113549.1.1.11": "SHA256withRSA",
  "1.2.840.113549.1.1.12": "SHA384withRSA",
  "1.2.840.113549.1.1.13": "SHA512withRSA",
  "1.2.840.113549.1.1.10": "RSASSA-PSS",
  "1.2.840.10045.4.3.2": "ECDSA-SHA256",
  "1.2.840.10045.4.3.3": "ECDSA-SHA384",
  "1.2.840.10045.4.3.4": "ECDSA-SHA512",
  "1.3.101.112": "Ed25519",
}

const DN_OIDS: Record<string, string> = {
  "2.5.4.3": "CN",
  "2.5.4.6": "C",
  "2.5.4.7": "L",
  "2.5.4.8": "ST",
  "2.5.4.10": "O",
  "2.5.4.11": "OU",
}

function readNode(buf: Uint8Array, offset: number, limit: number): Asn1Node {
  if (offset >= limit) throw new Error("Unexpected end of ASN.1 data")
  const tag = buf[offset]!
  let pos = offset + 1
  if (pos >= limit) throw new Error("Truncated ASN.1 length")
  const lenByte = buf[pos]!
  pos += 1
  let length = 0
  if ((lenByte & 0x80) === 0) {
    length = lenByte
  } else {
    const count = lenByte & 0x7f
    if (count === 0 || count > 4) throw new Error(`Unsupported ASN.1 length octets: ${count}`)
    if (pos + count > limit) throw new Error("Truncated ASN.1 multibyte length")
    for (let i = 0; i < count; i++) {
      length = length * 256 + buf[pos + i]!
    }
    pos += count
  }
  const valueStart = pos
  const valueEnd = valueStart + length
  if (valueEnd > limit) throw new Error("ASN.1 value exceeds bounds")
  return { tag, headerLen: valueStart - offset, valueStart, valueEnd, end: valueEnd }
}

function readChildren(buf: Uint8Array, node: Asn1Node): Asn1Node[] {
  const out: Asn1Node[] = []
  let pos = node.valueStart
  while (pos < node.valueEnd) {
    const child = readNode(buf, pos, node.valueEnd)
    out.push(child)
    pos = child.end
  }
  return out
}

// A 128-bit UUID arc needs 19 bytes. The cap keeps BigInt decoding cheap for hostile certificates.
const MAX_OID_SUBIDENTIFIER_BYTES = 32

export function decodeOid(buf: Uint8Array, start: number, end: number): string {
  if (start >= end) throw new Error("Empty ASN.1 OBJECT IDENTIFIER")
  if ((buf[end - 1]! & 0x80) !== 0) {
    throw new Error("Unterminated ASN.1 OBJECT IDENTIFIER subidentifier")
  }
  const subs: bigint[] = []
  let value = 0n
  let subStart = start
  for (let i = start; i < end; i++) {
    const b = buf[i]!
    if (i === subStart && b === 0x80) {
      throw new Error("Non-minimal ASN.1 OBJECT IDENTIFIER subidentifier")
    }
    if (i - subStart >= MAX_OID_SUBIDENTIFIER_BYTES) {
      throw new Error("ASN.1 OBJECT IDENTIFIER subidentifier exceeded 32 bytes")
    }
    value = (value << 7n) | BigInt(b & 0x7f)
    if ((b & 0x80) === 0) {
      subs.push(value)
      value = 0n
      subStart = i + 1
    }
  }
  const first = subs[0]!
  const parts: string[] =
    first < 40n
      ? ["0", first.toString()]
      : first < 80n
        ? ["1", (first - 40n).toString()]
        : ["2", (first - 80n).toString()]
  for (let i = 1; i < subs.length; i++) {
    parts.push(subs[i]!.toString())
  }
  return parts.join(".")
}

function decodeString(buf: Uint8Array, node: Asn1Node): string {
  const slice = buf.subarray(node.valueStart, node.valueEnd)
  if (node.tag === 0x1e) {
    if (slice.length % 2 !== 0) {
      throw new Error("Invalid ASN.1 BMPString with odd byte length")
    }
    let out = ""
    for (let i = 0; i < slice.length; i += 2) {
      out += String.fromCharCode((slice[i]! << 8) | slice[i + 1]!)
    }
    return out
  }
  if (node.tag === 0x1c) {
    if (slice.length % 4 !== 0) {
      throw new Error("Invalid ASN.1 UniversalString byte length")
    }
    let out = ""
    for (let i = 0; i < slice.length; i += 4) {
      const cp =
        ((slice[i]! << 24) >>> 0) + (slice[i + 1]! << 16) + (slice[i + 2]! << 8) + slice[i + 3]!
      if (cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) {
        throw new Error("Invalid code point in ASN.1 UniversalString")
      }
      out += String.fromCodePoint(cp)
    }
    return out
  }
  return new TextDecoder("utf-8", { fatal: false }).decode(slice)
}

function bytesToHex(bytes: Uint8Array, upper = false): string {
  let out = ""
  for (let i = 0; i < bytes.length; i++) {
    const h = bytes[i]!.toString(16).padStart(2, "0")
    out += upper ? h.toUpperCase() : h
  }
  return out
}

function decodeAsn1Time(buf: Uint8Array, node: Asn1Node): string {
  const raw = new TextDecoder("ascii").decode(buf.subarray(node.valueStart, node.valueEnd))
  const pattern =
    node.tag === 0x17
      ? /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/
      : /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/
  const m = (node.tag === 0x17 || node.tag === 0x18) && pattern.exec(raw)
  if (!m) throw new Error("Invalid X.509 validity time")
  const encodedYear = Number(m[1])
  const year = node.tag === 0x17 ? (encodedYear >= 50 ? 1900 : 2000) + encodedYear : encodedYear
  const iso =
    [String(year).padStart(4, "0"), m[2], m[3]].join("-") + "T" + [m[4], m[5], m[6]].join(":") + "Z"
  const ts = Date.parse(iso)
  if (!Number.isFinite(ts) || new Date(ts).toISOString().replace(".000Z", "Z") !== iso) {
    throw new Error("Invalid X.509 validity time")
  }
  return iso
}

type ParsedName = {
  cn: string
  o: string
  full: string
}

function parseName(buf: Uint8Array, seqNode: Asn1Node): ParsedName {
  const rdns = readChildren(buf, seqNode)
  const parts: string[] = []
  let cn = ""
  let o = ""
  for (const rdn of rdns) {
    if (rdn.tag !== 0x31) continue
    for (const atv of readChildren(buf, rdn)) {
      if (atv.tag !== 0x30) continue
      const fields = readChildren(buf, atv)
      const oidNode = fields[0]
      const valNode = fields[1]
      if (!oidNode || !valNode || oidNode.tag !== 0x06) continue
      const oid = decodeOid(buf, oidNode.valueStart, oidNode.valueEnd)
      const label = DN_OIDS[oid] ?? oid
      const val = decodeString(buf, valNode)
      if (label === "CN" && !cn) cn = val
      if (label === "O" && !o) o = val
      parts.push(`${label}=${val}`)
    }
  }
  return { cn, o, full: parts.join(", ") }
}

function parseExtensions(
  buf: Uint8Array,
  extWrapper: Asn1Node,
): { sanDnsNames: string[]; ocspUrls: string[]; crlUrls: string[] } {
  const sanDnsNames: string[] = []
  const ocspUrls: string[] = []
  const crlUrls: string[] = []

  const extSeq = readChildren(buf, extWrapper)[0]
  if (!extSeq || extSeq.tag !== 0x30) return { sanDnsNames, ocspUrls, crlUrls }

  for (const ext of readChildren(buf, extSeq)) {
    if (ext.tag !== 0x30) continue
    const fields = readChildren(buf, ext)
    const oidNode = fields[0]
    const octetsNode = fields.find((f) => f.tag === 0x04)
    if (!oidNode || !octetsNode || oidNode.tag !== 0x06) continue
    const oid = decodeOid(buf, oidNode.valueStart, oidNode.valueEnd)

    try {
      if (oid === "2.5.29.17") {
        const inner = readNode(buf, octetsNode.valueStart, octetsNode.valueEnd)
        if (inner.tag === 0x30) {
          for (const entry of readChildren(buf, inner)) {
            if (entry.tag === 0x82) {
              sanDnsNames.push(decodeString(buf, entry))
            }
          }
        }
      } else if (oid === "1.3.6.1.5.5.7.1.1") {
        const inner = readNode(buf, octetsNode.valueStart, octetsNode.valueEnd)
        if (inner.tag === 0x30) {
          for (const desc of readChildren(buf, inner)) {
            if (desc.tag !== 0x30) continue
            const df = readChildren(buf, desc)
            const method = df[0]
            const loc = df[1]
            if (method?.tag === 0x06 && loc?.tag === 0x86) {
              const methodOid = decodeOid(buf, method.valueStart, method.valueEnd)
              if (methodOid === "1.3.6.1.5.5.7.48.1") {
                ocspUrls.push(decodeString(buf, loc))
              }
            }
          }
        }
      } else if (oid === "2.5.29.31") {
        const inner = readNode(buf, octetsNode.valueStart, octetsNode.valueEnd)
        if (inner.tag === 0x30) {
          const maxDepth = 16
          const scanForUri = (node: Asn1Node, depth: number) => {
            if (depth > maxDepth) {
              throw new Error("ASN.1 extension nesting depth exceeded")
            }
            if (node.tag === 0x86) {
              crlUrls.push(decodeString(buf, node))
              return
            }
            if ((node.tag & 0x20) !== 0) {
              for (const c of readChildren(buf, node)) {
                scanForUri(c, depth + 1)
              }
            }
          }
          scanForUri(inner, 0)
        }
      }
    } catch {
      // Ignore malformed optional extension while keeping core certificate fields.
    }
  }

  return { sanDnsNames, ocspUrls, crlUrls }
}

export async function parseX509Der(der: Uint8Array): Promise<CertificateSummary> {
  const root = readNode(der, 0, der.length)
  if (root.tag !== 0x30 || root.end !== der.length) {
    throw new Error("Invalid X.509 certificate: expected one DER SEQUENCE")
  }
  const topFields = readChildren(der, root)
  const [tbs, algorithm, signature] = topFields
  if (
    topFields.length !== 3 ||
    tbs?.tag !== 0x30 ||
    algorithm?.tag !== 0x30 ||
    signature?.tag !== 0x03
  ) {
    throw new Error("Invalid X.509 certificate structure")
  }

  const tbsFields = readChildren(der, tbs)
  let idx = 0
  if (tbsFields[0]?.tag === 0xa0) {
    idx = 1
  }

  const serialNode = tbsFields[idx]
  const sigAlgNode = tbsFields[idx + 1]
  const issuerNode = tbsFields[idx + 2]
  const validityNode = tbsFields[idx + 3]
  const subjectNode = tbsFields[idx + 4]

  if (
    serialNode?.tag !== 0x02 ||
    serialNode.valueStart === serialNode.valueEnd ||
    sigAlgNode?.tag !== 0x30 ||
    issuerNode?.tag !== 0x30 ||
    validityNode?.tag !== 0x30 ||
    subjectNode?.tag !== 0x30 ||
    tbsFields[idx + 5]?.tag !== 0x30
  ) {
    throw new Error("Invalid X.509 TBSCertificate structure")
  }

  let serialBytes = der.subarray(serialNode.valueStart, serialNode.valueEnd)
  if (serialBytes.length > 1 && serialBytes[0] === 0x00) {
    serialBytes = serialBytes.subarray(1)
  }
  const serialNumberHex = bytesToHex(serialBytes, true)

  const sigFields = readChildren(der, sigAlgNode)
  const sigOid =
    sigFields[0]?.tag === 0x06 ? decodeOid(der, sigFields[0].valueStart, sigFields[0].valueEnd) : ""
  const signatureAlgorithm = SIG_ALG_OIDS[sigOid] ?? (sigOid || "Unknown")

  const issuer = parseName(der, issuerNode)
  const subject = parseName(der, subjectNode)

  const validityFields = readChildren(der, validityNode)
  const [before, after] = validityFields
  if (!before || !after || validityFields.length !== 2) {
    throw new Error("Invalid X.509 validity structure")
  }
  const notBefore = decodeAsn1Time(der, before)
  const notAfter = decodeAsn1Time(der, after)
  if (notAfter < notBefore) throw new Error("X.509 validity ends before it starts")

  const extNode = tbsFields.slice(idx + 6).find((n) => n.tag === 0xa3)
  const { sanDnsNames, ocspUrls, crlUrls } = extNode
    ? parseExtensions(der, extNode)
    : { sanDnsNames: [], ocspUrls: [], crlUrls: [] }

  const copy = new Uint8Array(der.byteLength)
  copy.set(der)
  const hashBuf = await crypto.subtle.digest("SHA-256", copy)
  const sha256 = bytesToHex(new Uint8Array(hashBuf), false)

  return {
    sha256,
    serialNumberHex,
    issuerCn: issuer.cn,
    issuerO: issuer.o,
    issuerFull: issuer.full,
    subjectCn: subject.cn,
    sanDnsNames,
    notBefore,
    notAfter,
    signatureAlgorithm,
    ocspUrls,
    crlUrls,
  }
}

export function decodePemCertificates(pemText: string): (Uint8Array | null)[] {
  const certs: (Uint8Array | null)[] = []
  const begin = "-----BEGIN CERTIFICATE-----"
  const end = "-----END CERTIFICATE-----"
  for (const part of pemText.split(begin).slice(1)) {
    const endIndex = part.indexOf(end)
    const b64 = endIndex < 0 ? "" : part.slice(0, endIndex).replace(/\s+/g, "")
    try {
      if (!b64) throw new Error("Missing PEM certificate body or footer")
      const binary = atob(b64)
      const bytes = Uint8Array.from(binary, (ch) => ch.charCodeAt(0))
      certs.push(bytes)
    } catch {
      certs.push(null)
    }
  }
  return certs
}
