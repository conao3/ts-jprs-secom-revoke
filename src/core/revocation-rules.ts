import * as z from "zod"
import { isIpLiteral, parseIpv6Bytes } from "./ip.ts"

export const AFFECTED_ISSUING_CAS = [
  { cn: "JPRS Organization Validation Authority - G4", brand: "JPRS", certType: "TLS" },
  { cn: "JPRS Domain Validation Authority - G4", brand: "JPRS", certType: "TLS" },
  { cn: "JPRS OV RSA CA 2024 G1", brand: "JPRS", certType: "TLS" },
  { cn: "JPRS OV ECC CA 2024 G1", brand: "JPRS", certType: "TLS" },
  { cn: "JPRS DV RSA CA 2024 G1", brand: "JPRS", certType: "TLS" },
  { cn: "JPRS DV ECC CA 2024 G1", brand: "JPRS", certType: "TLS" },
  { cn: "SECOM Passport for Web SR 3.0 CA", brand: "SECOM", certType: "TLS" },
  { cn: "SECOM Passport for Web OV RSA CA 2024", brand: "SECOM", certType: "TLS" },
  { cn: "SECOM Passport for Web OV ECC CA 2024", brand: "SECOM", certType: "TLS" },
  { cn: "NII Open Domain CA - G8 RSA", brand: "NII UPKI", certType: "TLS" },
  { cn: "NII Open Domain CA - G8 ECC", brand: "NII UPKI", certType: "TLS" },
  { cn: "NII Open Domain CA - G7 RSA", brand: "NII UPKI", certType: "TLS" },
  { cn: "NII Open Domain CA - G7 ECC", brand: "NII UPKI", certType: "TLS" },
  {
    cn: "SECOM Passport for PublicID SMIME RSA CA 2023",
    brand: "SECOM",
    certType: "S/MIME",
  },
  {
    cn: "SECOM Passport for PublicID SMIME RSA CA 2024",
    brand: "SECOM",
    certType: "S/MIME",
  },
] as const

export type AffectedBrand = (typeof AFFECTED_ISSUING_CAS)[number]["brand"]
export type AffectedCertType = (typeof AFFECTED_ISSUING_CAS)[number]["certType"]

export const TLS_REMEDIATION_UTC = "2026-11-05T10:57:00Z"
export const JPRS_NOTICE_CUTOFF_UTC = "2026-11-05T14:00:00Z"
export const SMIME_REMEDIATION_UTC = "2026-11-05T13:00:00Z"

export const INCIDENT_REFERENCES = {
  bugzillaMain: "https://bugzilla.mozilla.org/show_bug.cgi?id=2096366",
  bugzillaDelayed: "https://bugzilla.mozilla.org/show_bug.cgi?id=2104473",
  bugzillaTlsZip: "https://bugzilla.mozilla.org/attachment.cgi?id=9697840",
  jprsNotice: "https://jprs.jp/pubcert/info/notice/20261213-certificate-reissue.html",
  secomTrust: "https://www.secomtrust.net/",
  niiUpki: "https://certs.nii.ac.jp/",
} as const

export const VerdictStatusSchema = z.enum(["affected", "warning", "safe", "error"])
export type VerdictStatus = z.infer<typeof VerdictStatusSchema>

export const VerdictReasonSchema = z.enum([
  "official_list_match",
  "affected_ca_before_remediation",
  "affected_smime_before_remediation",
  "affected_expired",
  "jprs_margin_window",
  "ct_affected_behind_proxy",
  "reissued_after_remediation",
  "unaffected_ca",
  "sha256_not_in_official_list",
  "probe_error",
])
export type VerdictReason = z.infer<typeof VerdictReasonSchema>

const IsoTimestampSchema = z.iso
  .datetime({ offset: true })
  .refine((value) => !Number.isNaN(Date.parse(value)), "Invalid ISO-8601 timestamp")

export const CertificateSummarySchema = z.object({
  sha256: z.string().regex(/^[0-9a-f]{64}$/),
  serialNumberHex: z.string(),
  issuerCn: z.string(),
  issuerO: z.string(),
  issuerFull: z.string(),
  subjectCn: z.string(),
  sanDnsNames: z.array(z.string()),
  notBefore: IsoTimestampSchema,
  notAfter: IsoTimestampSchema,
  signatureAlgorithm: z.string(),
  ocspUrls: z.array(z.string()),
  crlUrls: z.array(z.string()),
})
export type CertificateSummary = z.infer<typeof CertificateSummarySchema>

export type EvaluationInput = {
  cert: CertificateSummary
  inOfficialList: boolean
  nowMs?: number
}

export type EvaluationResult = {
  status: VerdictStatus
  reason: VerdictReason
  matchedBrand: AffectedBrand | null
  matchedCertType: AffectedCertType | null
  inOfficialList: boolean
  isCdnEdgeIssuer: boolean
}

const CA_MAP = new Map<string, (typeof AFFECTED_ISSUING_CAS)[number]>(
  AFFECTED_ISSUING_CAS.map((entry) => [entry.cn.toLowerCase(), entry]),
)

const CDN_EDGE_ISSUER_PATTERNS = [
  /google trust services/i,
  /cloudflare/i,
  /let's encrypt/i,
  /amazon/i,
  /globalsign atlas/i,
  /digicert.*fastly/i,
]

export function findAffectedCa(issuerCn: string): (typeof AFFECTED_ISSUING_CAS)[number] | null {
  return CA_MAP.get(issuerCn.trim().toLowerCase()) ?? null
}

export function isLikelyCdnEdgeIssuer(issuerCn: string, issuerO: string): boolean {
  const combined = `${issuerCn} ${issuerO}`
  return CDN_EDGE_ISSUER_PATTERNS.some((re) => re.test(combined))
}

export function evaluateCertificate(input: EvaluationInput): EvaluationResult {
  const { cert, inOfficialList } = input
  const matchedCa = findAffectedCa(cert.issuerCn)
  const isCdnEdgeIssuer = isLikelyCdnEdgeIssuer(cert.issuerCn, cert.issuerO)
  const notBeforeMs = Date.parse(cert.notBefore)
  const isExpired = Date.parse(cert.notAfter) < (input.nowMs ?? Date.now())

  if (inOfficialList) {
    return {
      status: "affected",
      reason: isExpired ? "affected_expired" : "official_list_match",
      matchedBrand: matchedCa?.brand ?? null,
      matchedCertType: matchedCa?.certType ?? "TLS",
      inOfficialList: true,
      isCdnEdgeIssuer,
    }
  }

  if (matchedCa) {
    if (Number.isNaN(notBeforeMs)) {
      throw new Error(`Invalid certificate notBefore timestamp: ${cert.notBefore}`)
    }

    const cutoffMs =
      matchedCa.certType === "S/MIME"
        ? Date.parse(SMIME_REMEDIATION_UTC)
        : Date.parse(TLS_REMEDIATION_UTC)

    if (notBeforeMs < cutoffMs) {
      return {
        status: "affected",
        reason: isExpired
          ? "affected_expired"
          : matchedCa.certType === "S/MIME"
            ? "affected_smime_before_remediation"
            : "affected_ca_before_remediation",
        matchedBrand: matchedCa.brand,
        matchedCertType: matchedCa.certType,
        inOfficialList: false,
        isCdnEdgeIssuer,
      }
    }

    if (matchedCa.brand === "JPRS" && notBeforeMs < Date.parse(JPRS_NOTICE_CUTOFF_UTC)) {
      return {
        status: "warning",
        reason: "jprs_margin_window",
        matchedBrand: matchedCa.brand,
        matchedCertType: matchedCa.certType,
        inOfficialList: false,
        isCdnEdgeIssuer,
      }
    }

    return {
      status: "safe",
      reason: "reissued_after_remediation",
      matchedBrand: matchedCa.brand,
      matchedCertType: matchedCa.certType,
      inOfficialList: false,
      isCdnEdgeIssuer,
    }
  }

  return {
    status: "safe",
    reason: "unaffected_ca",
    matchedBrand: null,
    matchedCertType: null,
    inOfficialList: false,
    isCdnEdgeIssuer,
  }
}

export function buildOpensslCheckCommand(hostname: string, port = 443): string {
  if (parseIpv6Bytes(hostname) !== null) {
    const bare = hostname.replace(/^\[|\]$/g, "").replace(/[^a-fA-F0-9:.]/g, "")
    return `openssl s_client -connect [${bare}]:${port} </dev/null 2>/dev/null | openssl x509 -noout -issuer -dates -serial -fingerprint -sha256`
  }
  const safeHost = hostname.replace(/[^a-zA-Z0-9.-]/g, "")
  const sniArg = isIpLiteral(safeHost) ? "" : ` -servername ${safeHost}`
  return `openssl s_client -connect ${safeHost}:${port}${sniArg} </dev/null 2>/dev/null | openssl x509 -noout -issuer -dates -serial -fingerprint -sha256`
}
