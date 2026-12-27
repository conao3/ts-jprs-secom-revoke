import * as z from "zod"
import {
  buildOpensslCheckCommand,
  CertificateSummarySchema,
  evaluateCertificate,
  findAffectedCa,
  TLS_REMEDIATION_UTC,
  VerdictReasonSchema,
  VerdictStatusSchema,
  type AffectedBrand,
  type AffectedCertType,
  type CertificateSummary,
  type VerdictReason,
  type VerdictStatus,
} from "./revocation-rules.ts"
import { isIpLiteral, parseIpv4Bytes, parseIpv6Bytes } from "./ip.ts"
import { lookupSha256InOfficialList, type ShardLoader } from "./sha256-index.ts"
import { probeTlsCertificates, type TcpConnector } from "./tls-probe.ts"
import { decodePemCertificates, parseX509Der } from "./x509.ts"

export const CheckRequestSchema = z.object({
  targets: z.array(z.string().min(1).max(255)).min(1).max(30),
  includeCt: z.boolean().optional(),
})
export type CheckRequest = z.infer<typeof CheckRequestSchema>

export const CtHitSchema = z.object({
  issuerName: z.string(),
  notBefore: z.string(),
  notAfter: z.string(),
  serialNumber: z.string(),
  crtShId: z.number(),
})
export type CtHit = z.infer<typeof CtHitSchema>

export const CheckResultItemSchema = z.object({
  input: z.string(),
  kind: z.enum(["host", "sha256", "pem"]),
  hostname: z.string().optional(),
  port: z.number().optional(),
  status: VerdictStatusSchema,
  reason: VerdictReasonSchema,
  matchedBrand: z.enum(["JPRS", "SECOM", "NII UPKI"]).nullable(),
  matchedCertType: z.enum(["TLS", "S/MIME"]).nullable(),
  inOfficialList: z.boolean(),
  isCdnEdgeIssuer: z.boolean(),
  certificate: CertificateSummarySchema.nullable(),
  ctAffectedHits: z.array(CtHitSchema),
  ctError: z.string().nullable().optional(),
  opensslCommand: z.string().nullable(),
  errorMessage: z.string().nullable(),
  checkedAt: z.string(),
})
export type CheckResultItem = z.infer<typeof CheckResultItemSchema>

export const CheckResponseSchema = z.object({
  results: z.array(CheckResultItemSchema),
  checkedAt: z.string(),
})
export type CheckResponse = z.infer<typeof CheckResponseSchema>

const RESERVED_OR_PRIVATE_SUFFIXES = [
  "localhost",
  "local",
  "internal",
  "home.arpa",
  "lan",
  "intranet",
  "corp",
  "home",
  "private",
  "localdomain",
  "test",
  "invalid",
  "example",
  "onion",
  "alt",
] as const

const DNS_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/
const PUBLIC_TLD_RE = /^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/

export type ParsedTarget =
  | { kind: "host"; raw: string; hostname: string; port: number }
  | { kind: "sha256"; raw: string; sha256: string }
  | { kind: "invalid"; raw: string; error: string }

function parsePort(portStr: string): number | null {
  if (!/^\d+$/.test(portStr)) return null
  const port = Number.parseInt(portStr, 10)
  return Number.isInteger(port) && port >= 1 && port <= 65535 ? port : null
}

/** Converts a non-ASCII hostname to Punycode. Returns null if it is not a plain hostname. */
function toAsciiHostname(hostname: string): string | null {
  if (/^[\x20-\x7e]*$/.test(hostname)) return hostname
  if (!/^[a-z0-9.\-\u0080-\u{10ffff}]+$/iu.test(hostname)) return null
  try {
    return new URL(`http://${hostname}`).hostname
  } catch {
    return null
  }
}

export function parseSingleTarget(
  rawInput: string,
  options?: { allowPrivateHosts?: boolean },
): ParsedTarget {
  const allowPrivateHosts = options?.allowPrivateHosts ?? false
  const invalidHostError = allowPrivateHosts
    ? "Invalid hostname or IP address"
    : "Invalid public hostname"

  const trimmed = rawInput.trim()
  if (!trimmed) return { kind: "invalid", raw: rawInput, error: "Empty target" }

  const hasShaPrefix = /^sha256[:=]/i.test(trimmed)
  const shaBody = trimmed.replace(/^sha256[:=]/i, "")
  const shaCandidate = shaBody.replace(/:/g, "")
  if (!trimmed.startsWith("[") && /^[0-9a-fA-F]{64}$/.test(shaCandidate)) {
    return { kind: "sha256", raw: trimmed, sha256: shaCandidate.toLowerCase() }
  }

  const isColonHexBytes =
    /^[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){2,}$/.test(trimmed) && parseIpv6Bytes(trimmed) === null
  const isBareHexFingerprint =
    /^[0-9a-fA-F]+$/.test(trimmed) &&
    (trimmed.length >= 16 || (!allowPrivateHosts && /[a-fA-F]/.test(trimmed)))
  if (hasShaPrefix || isColonHexBytes || isBareHexFingerprint) {
    return {
      kind: "invalid",
      raw: trimmed,
      error: "SHA-256 fingerprint must be 64 hexadecimal characters",
    }
  }

  let candidate = trimmed
  if (/^https?:\/\//i.test(candidate)) {
    try {
      const url = new URL(candidate)
      if (url.username || url.password) {
        return { kind: "invalid", raw: trimmed, error: "Invalid URL format" }
      }
      candidate = url.port ? `${url.hostname}:${url.port}` : url.hostname
    } catch {
      return { kind: "invalid", raw: trimmed, error: "Invalid URL format" }
    }
  } else if (candidate.includes("://")) {
    return { kind: "invalid", raw: trimmed, error: "Invalid URL format" }
  } else {
    candidate = candidate.split("/")[0] ?? ""
  }

  if (candidate.startsWith("[")) {
    const m = /^\[([^\]]+)\](?::(.*))?$/.exec(candidate)
    if (!m?.[1] || parseIpv6Bytes(m[1]) === null) {
      return {
        kind: "invalid",
        raw: trimmed,
        error: allowPrivateHosts ? "Invalid IPv6 address format" : invalidHostError,
      }
    }
    let port = 443
    if (m[2] !== undefined) {
      const parsedPort = parsePort(m[2])
      if (parsedPort === null) {
        return { kind: "invalid", raw: trimmed, error: "Port must be between 1 and 65535" }
      }
      port = parsedPort
    }
    if (!allowPrivateHosts) {
      return { kind: "invalid", raw: trimmed, error: invalidHostError }
    }
    return { kind: "host", raw: trimmed, hostname: m[1].toLowerCase(), port }
  }

  if ((candidate.match(/:/g)?.length ?? 0) >= 2) {
    if (parseIpv6Bytes(candidate) === null || !allowPrivateHosts) {
      return {
        kind: "invalid",
        raw: trimmed,
        error:
          allowPrivateHosts && parseIpv6Bytes(candidate) === null
            ? "Invalid IPv6 address format"
            : invalidHostError,
      }
    }
    return { kind: "host", raw: trimmed, hostname: candidate.toLowerCase(), port: 443 }
  }

  let hostname = candidate
  let port = 443
  const colonIdx = candidate.indexOf(":")
  if (colonIdx !== -1) {
    hostname = candidate.slice(0, colonIdx)
    const portPart = candidate.slice(colonIdx + 1)
    if (/^\d+$/.test(portPart)) {
      const parsedPort = parsePort(portPart)
      if (parsedPort === null) {
        return { kind: "invalid", raw: trimmed, error: "Port must be between 1 and 65535" }
      }
      port = parsedPort
    } else {
      return { kind: "invalid", raw: trimmed, error: invalidHostError }
    }
  }

  hostname = (toAsciiHostname(hostname) ?? "").replace(/\.+$/, "").toLowerCase()
  if (hostname.length === 0 || hostname.length > 253) {
    return { kind: "invalid", raw: trimmed, error: invalidHostError }
  }

  if (parseIpv4Bytes(hostname) !== null) {
    return { kind: "host", raw: trimmed, hostname, port }
  }

  const labels = hostname.split(".")
  if (!labels.every((label) => DNS_LABEL_RE.test(label))) {
    return { kind: "invalid", raw: trimmed, error: invalidHostError }
  }

  if (labels.length === 1) {
    if (!allowPrivateHosts || !/[a-z]/.test(hostname)) {
      return { kind: "invalid", raw: trimmed, error: invalidHostError }
    }
    return { kind: "host", raw: trimmed, hostname, port }
  }

  return { kind: "host", raw: trimmed, hostname, port }
}

export function isPublicHostnameAllowed(hostname: string): boolean {
  const normalized = hostname.trim().replace(/\.+$/, "").toLowerCase()
  if (normalized.length === 0 || normalized.length > 253) return false
  const labels = normalized.split(".")
  if (labels.length < 2) return false
  if (!labels.every((label) => DNS_LABEL_RE.test(label))) return false
  const tld = labels.at(-1)!
  if (!PUBLIC_TLD_RE.test(tld)) return false
  return !RESERVED_OR_PRIVATE_SUFFIXES.some(
    (suffix) => normalized === suffix || normalized.endsWith(`.${suffix}`),
  )
}

const CrtShRowSchema = z.object({
  id: z.number(),
  issuer_name: z.string(),
  not_before: z.string(),
  not_after: z.string(),
  serial_number: z.string(),
})

export type CtQueryOutcome = {
  hits: CtHit[]
  error: string | null
}

export function extractIssuerCnFromDn(dn: string): string {
  const quoted = /(?:^|[,;/]\s*)CN="((?:\\.|[^"\\])*)"/i.exec(dn)
  if (quoted?.[1] !== undefined) {
    return quoted[1].replace(/\\(.)/g, "$1").trim()
  }
  const plain = /(?:^|[,;/]\s*)CN=((?:\\.|[^,;/\\])*)/i.exec(dn)
  if (plain?.[1] !== undefined) {
    return plain[1].replace(/\\(.)/g, "$1").trim()
  }
  return ""
}

export async function queryCtAffectedCerts(hostname: string): Promise<CtQueryOutcome> {
  try {
    const url = `https://crt.sh/?q=${encodeURIComponent(hostname)}&output=json`
    const resp = await fetch(url, {
      headers: { Accept: "application/json" },
      signal: AbortSignal.timeout(6000),
    })
    if (!resp.ok) {
      return { hits: [], error: `crt.sh returned HTTP ${resp.status}` }
    }
    const raw: unknown = await resp.json()
    const parsed = z.array(CrtShRowSchema).safeParse(raw)
    if (!parsed.success) {
      return { hits: [], error: "crt.sh returned an unexpected response format" }
    }

    const nowMs = Date.now()
    const cutoffMs = Date.parse(TLS_REMEDIATION_UTC)
    const seen = new Set<string>()
    const hits: CtHit[] = []

    for (const row of parsed.data) {
      const issuerCn = extractIssuerCnFromDn(row.issuer_name)
      if (!findAffectedCa(issuerCn)) continue

      const nbStr = row.not_before.endsWith("Z") ? row.not_before : `${row.not_before}Z`
      const naStr = row.not_after.endsWith("Z") ? row.not_after : `${row.not_after}Z`
      const nbMs = Date.parse(nbStr)
      const naMs = Date.parse(naStr)
      if (Number.isNaN(nbMs) || Number.isNaN(naMs)) continue
      if (nbMs >= cutoffMs || naMs <= nowMs) continue

      const key = `${issuerCn}:${row.serial_number}`
      if (seen.has(key)) continue
      seen.add(key)

      hits.push({
        issuerName: issuerCn,
        notBefore: nbStr,
        notAfter: naStr,
        serialNumber: row.serial_number.toUpperCase(),
        crtShId: row.id,
      })
      if (hits.length >= 10) break
    }

    return { hits, error: null }
  } catch (err) {
    const msg = err instanceof Error && err.message ? err.message : "request failed"
    return { hits: [], error: `crt.sh query failed (${msg})` }
  }
}

const JP_PUBLIC_SECOND_LEVEL_RE = /^(?:ac|ad|co|ed|go|gr|lg|ne|or)\.jp$/

export function parentWildcardName(hostname: string): string | null {
  if (isIpLiteral(hostname)) return null
  const parent = hostname.split(".").slice(1).join(".")
  if (!parent.includes(".") || JP_PUBLIC_SECOND_LEVEL_RE.test(parent)) return null
  return `*.${parent}`
}

export type CtLookup = (hostname: string) => Promise<CtQueryOutcome>

/**
 * Looks up the exact hostname first, then the wildcard name that would also cover it.
 * Each distinct name is queried once, and only the first `maxHosts` hostnames are looked up.
 */
export function createCtLookup(options?: { maxHosts?: number }): CtLookup {
  const maxHosts = options?.maxHosts ?? Number.POSITIVE_INFINITY
  const hostnames = new Set<string>()
  const pendingByName = new Map<string, Promise<CtQueryOutcome>>()
  const query: CtLookup = (name) => {
    let pending = pendingByName.get(name)
    if (!pending) {
      pending = queryCtAffectedCerts(name)
      pendingByName.set(name, pending)
    }
    return pending
  }
  return async (hostname) => {
    if (!hostnames.has(hostname)) {
      if (hostnames.size >= maxHosts) {
        return {
          hits: [],
          error: `CT lookup skipped: limited to ${maxHosts} hosts per request`,
        }
      }
      hostnames.add(hostname)
    }
    const exact = await query(hostname)
    const wildcard = parentWildcardName(hostname)
    if (exact.error !== null || exact.hits.length > 0 || wildcard === null) return exact
    return query(wildcard)
  }
}

function errorResult(
  input: string,
  kind: CheckResultItem["kind"],
  checkedAt: string,
  errorMessage: string,
): CheckResultItem {
  return {
    input,
    kind,
    status: "error",
    reason: "probe_error",
    matchedBrand: null,
    matchedCertType: null,
    inOfficialList: false,
    isCdnEdgeIssuer: false,
    certificate: null,
    ctAffectedHits: [],
    opensslCommand: null,
    errorMessage,
    checkedAt,
  }
}

export async function checkPemCertificatesLocally(
  pemText: string,
  loadShard: ShardLoader,
): Promise<CheckResultItem[]> {
  const checkedAt = new Date().toISOString()
  const ders = decodePemCertificates(pemText)
  if (ders.length === 0) {
    return [errorResult("PEM input", "pem", checkedAt, "No PEM certificate blocks found")]
  }

  const out: CheckResultItem[] = []
  for (const [i, der] of ders.entries()) {
    const input = "PEM #" + (i + 1)
    try {
      if (!der) throw new Error("Malformed PEM certificate block")
      const cert = await parseX509Der(der)
      const inOfficialList = await lookupSha256InOfficialList(cert.sha256, loadShard)
      const ev = evaluateCertificate({ cert, inOfficialList })
      out.push({
        input: cert.subjectCn || input,
        kind: "pem",
        ...ev,
        certificate: cert,
        ctAffectedHits: [],
        opensslCommand: null,
        errorMessage: null,
        checkedAt,
      })
    } catch (err) {
      out.push(
        errorResult(
          input,
          "pem",
          checkedAt,
          err instanceof Error ? err.message : "Failed to check PEM certificate",
        ),
      )
    }
  }
  return out
}

export async function checkSingleTarget(
  rawInput: string,
  options: {
    connector: TcpConnector
    loadShard: ShardLoader
    includeCt?: boolean
    allowPrivateHosts?: boolean
    allowedPorts?: readonly number[]
    ctLookup?: CtLookup
    timeoutMs?: number
  },
): Promise<CheckResultItem> {
  const checkedAt = new Date().toISOString()
  const parsed = parseSingleTarget(rawInput, { allowPrivateHosts: options.allowPrivateHosts })

  if (parsed.kind === "invalid") {
    return errorResult(rawInput.trim() || rawInput, "host", checkedAt, parsed.error)
  }

  if (parsed.kind === "sha256") {
    try {
      const inOfficialList = await lookupSha256InOfficialList(parsed.sha256, options.loadShard)
      return {
        input: parsed.sha256,
        kind: "sha256",
        status: inOfficialList ? "affected" : "safe",
        reason: inOfficialList ? "official_list_match" : "sha256_not_in_official_list",
        matchedBrand: null,
        matchedCertType: inOfficialList ? "TLS" : null,
        inOfficialList,
        isCdnEdgeIssuer: false,
        certificate: null,
        ctAffectedHits: [],
        opensslCommand: null,
        errorMessage: null,
        checkedAt,
      }
    } catch (err) {
      return errorResult(
        parsed.sha256,
        "sha256",
        checkedAt,
        err instanceof Error ? err.message : "TLS.zip lookup failed",
      )
    }
  }

  const { hostname, port } = parsed
  const opensslCommand = buildOpensslCheckCommand(hostname, port)

  const blockedReason =
    !options.allowPrivateHosts && !isPublicHostnameAllowed(hostname)
      ? "Private or local hostnames cannot be probed from the web checker; use the CLI"
      : options.allowedPorts && !options.allowedPorts.includes(port)
        ? `Port ${port} cannot be probed from the web checker (allowed: ${options.allowedPorts.join(", ")}); use the CLI`
        : null
  if (blockedReason !== null) {
    return {
      input: parsed.raw,
      kind: "host",
      hostname,
      port,
      status: "error",
      reason: "probe_error",
      matchedBrand: null,
      matchedCertType: null,
      inOfficialList: false,
      isCdnEdgeIssuer: false,
      certificate: null,
      ctAffectedHits: [],
      opensslCommand,
      errorMessage: blockedReason,
      checkedAt,
    }
  }

  try {
    const certs = await probeTlsCertificates(
      hostname,
      port,
      options.connector,
      options.timeoutMs ?? 8000,
    )
    const leafDer = certs[0]
    if (!leafDer) {
      throw new Error("No leaf certificate returned by server")
    }
    const cert: CertificateSummary = await parseX509Der(leafDer)
    const inOfficialList = await lookupSha256InOfficialList(cert.sha256, options.loadShard)
    const ev = evaluateCertificate({ cert, inOfficialList })

    let status: VerdictStatus = ev.status
    let reason: VerdictReason = ev.reason
    let matchedBrand: AffectedBrand | null = ev.matchedBrand
    let matchedCertType: AffectedCertType | null = ev.matchedCertType
    let ctAffectedHits: CtHit[] = []
    let ctError: string | null = null

    if (options.includeCt && status === "safe") {
      const ct = await (options.ctLookup ?? createCtLookup())(hostname)
      ctAffectedHits = ct.hits
      ctError = ct.error
      if (ctAffectedHits.length > 0) {
        status = "warning"
        reason = "ct_affected_behind_proxy"
        const firstHitCa = findAffectedCa(ctAffectedHits[0]!.issuerName)
        matchedBrand = firstHitCa?.brand ?? matchedBrand
        matchedCertType = firstHitCa?.certType ?? matchedCertType
      }
    }

    return {
      input: parsed.raw,
      kind: "host",
      hostname,
      port,
      status,
      reason,
      matchedBrand,
      matchedCertType,
      inOfficialList: ev.inOfficialList,
      isCdnEdgeIssuer: ev.isCdnEdgeIssuer,
      certificate: cert,
      ctAffectedHits,
      ...(ctError ? { ctError } : {}),
      opensslCommand,
      errorMessage: null,
      checkedAt,
    }
  } catch (err) {
    return {
      input: parsed.raw,
      kind: "host",
      hostname,
      port,
      status: "error",
      reason: "probe_error",
      matchedBrand: null,
      matchedCertType: null,
      inOfficialList: false,
      isCdnEdgeIssuer: false,
      certificate: null,
      ctAffectedHits: [],
      opensslCommand,
      errorMessage: err instanceof Error ? err.message : "TLS probe failed",
      checkedAt,
    }
  }
}

export async function runWithConcurrency<T, R>(
  items: readonly T[],
  limit: number,
  fn: (item: T) => Promise<R>,
): Promise<R[]> {
  const results: R[] = Array.from({ length: items.length })
  let nextIndex = 0
  const workers = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (nextIndex < items.length) {
      const idx = nextIndex
      nextIndex += 1
      results[idx] = await fn(items[idx]!)
    }
  })
  await Promise.all(workers)
  return results
}
