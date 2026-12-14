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

const PRIVATE_OR_LOCAL_PATTERNS = [
  /^localhost$/i,
  /\.local$/i,
  /\.internal$/i,
  /\.localhost$/i,
  /\.home\.arpa$/i,
  /\.lan$/i,
  /^\d{1,3}(?:\.\d{1,3}){3}$/,
  /^\[.*\]$/,
  /:/,
]

export type ParsedTarget =
  | { kind: "host"; raw: string; hostname: string; port: number }
  | { kind: "sha256"; raw: string; sha256: string }
  | { kind: "invalid"; raw: string; error: string }

export function parseSingleTarget(rawInput: string): ParsedTarget {
  const trimmed = rawInput.trim()
  if (!trimmed) return { kind: "invalid", raw: rawInput, error: "Empty target" }

  const shaCandidate = trimmed.replace(/^sha256[:=]/i, "").replace(/:/g, "")
  if (/^[0-9a-fA-F]{64}$/.test(shaCandidate)) {
    return { kind: "sha256", raw: trimmed, sha256: shaCandidate.toLowerCase() }
  }

  let candidate = trimmed
  if (/^https?:\/\//i.test(candidate)) {
    try {
      const url = new URL(candidate)
      candidate = url.port ? `${url.hostname}:${url.port}` : url.hostname
    } catch {
      return { kind: "invalid", raw: trimmed, error: "Invalid URL format" }
    }
  } else {
    candidate = candidate.split("/")[0] ?? ""
  }

  let hostname = candidate
  let port = 443
  const portMatch = /^([^:]+):(\d+)$/.exec(candidate)
  if (portMatch?.[1] && portMatch[2]) {
    hostname = portMatch[1]
    port = Number.parseInt(portMatch[2], 10)
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      return { kind: "invalid", raw: trimmed, error: "Port must be between 1 and 65535" }
    }
  }

  hostname = hostname.replace(/\.+$/, "").toLowerCase()

  if (
    hostname.length === 0 ||
    hostname.length > 253 ||
    !hostname.includes(".") ||
    !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(
      hostname,
    )
  ) {
    return { kind: "invalid", raw: trimmed, error: "Invalid public hostname" }
  }

  return { kind: "host", raw: trimmed, hostname, port }
}

export function isPublicHostnameAllowed(hostname: string): boolean {
  return !PRIVATE_OR_LOCAL_PATTERNS.some((re) => re.test(hostname))
}

const CrtShRowSchema = z.object({
  id: z.number(),
  issuer_name: z.string(),
  not_before: z.string(),
  not_after: z.string(),
  serial_number: z.string(),
})

export async function queryCtAffectedCerts(hostname: string): Promise<CtHit[]> {
  try {
    const url = `https://crt.sh/?q=${encodeURIComponent(hostname)}&output=json`
    const resp = await fetch(url, {
      headers: { Accept: "application/json" },
      signal: AbortSignal.timeout(6000),
    })
    if (!resp.ok) return []
    const parsed = z.array(CrtShRowSchema).safeParse(await resp.json())
    if (!parsed.success) return []

    const nowMs = Date.now()
    const cutoffMs = Date.parse(TLS_REMEDIATION_UTC)
    const seen = new Set<string>()
    const hits: CtHit[] = []

    for (const row of parsed.data) {
      const cnMatch = /CN=([^,]+)/.exec(row.issuer_name)
      const issuerCn = cnMatch?.[1]?.trim() ?? ""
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

    return hits
  } catch {
    return []
  }
}

export async function checkPemCertificatesLocally(
  pemText: string,
  loadShard: ShardLoader,
): Promise<CheckResultItem[]> {
  const checkedAt = new Date().toISOString()
  const ders = decodePemCertificates(pemText)
  if (ders.length === 0) {
    return [
      {
        input: "PEM input",
        kind: "pem",
        status: "error",
        reason: "probe_error",
        matchedBrand: null,
        matchedCertType: null,
        inOfficialList: false,
        isCdnEdgeIssuer: false,
        certificate: null,
        ctAffectedHits: [],
        opensslCommand: null,
        errorMessage: "No valid PEM certificate blocks found",
        checkedAt,
      },
    ]
  }

  const out: CheckResultItem[] = []
  for (let i = 0; i < ders.length; i++) {
    const der = ders[i]!
    try {
      const cert = await parseX509Der(der)
      const inOfficialList = await lookupSha256InOfficialList(cert.sha256, loadShard)
      const ev = evaluateCertificate({ cert, inOfficialList })
      out.push({
        input: cert.subjectCn || `PEM #${i + 1}`,
        kind: "pem",
        status: ev.status,
        reason: ev.reason,
        matchedBrand: ev.matchedBrand,
        matchedCertType: ev.matchedCertType,
        inOfficialList: ev.inOfficialList,
        isCdnEdgeIssuer: ev.isCdnEdgeIssuer,
        certificate: cert,
        ctAffectedHits: [],
        opensslCommand: null,
        errorMessage: null,
        checkedAt,
      })
    } catch (err) {
      out.push({
        input: `PEM #${i + 1}`,
        kind: "pem",
        status: "error",
        reason: "probe_error",
        matchedBrand: null,
        matchedCertType: null,
        inOfficialList: false,
        isCdnEdgeIssuer: false,
        certificate: null,
        ctAffectedHits: [],
        opensslCommand: null,
        errorMessage: err instanceof Error ? err.message : "Failed to parse PEM certificate",
        checkedAt,
      })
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
    timeoutMs?: number
  },
): Promise<CheckResultItem> {
  const checkedAt = new Date().toISOString()
  const parsed = parseSingleTarget(rawInput)

  if (parsed.kind === "invalid") {
    return {
      input: rawInput.trim() || rawInput,
      kind: "host",
      status: "error",
      reason: "probe_error",
      matchedBrand: null,
      matchedCertType: null,
      inOfficialList: false,
      isCdnEdgeIssuer: false,
      certificate: null,
      ctAffectedHits: [],
      opensslCommand: null,
      errorMessage: parsed.error,
      checkedAt,
    }
  }

  if (parsed.kind === "sha256") {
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
  }

  const { hostname, port } = parsed
  const opensslCommand = buildOpensslCheckCommand(hostname, port)

  if (!options.allowPrivateHosts && !isPublicHostnameAllowed(hostname)) {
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
      errorMessage: "Private or local hostnames cannot be probed from the web checker; use the CLI",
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

    if (options.includeCt && status === "safe") {
      ctAffectedHits = await queryCtAffectedCerts(hostname)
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
