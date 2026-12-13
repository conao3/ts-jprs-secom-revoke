import {
  JPRS_NOTICE_CUTOFF_UTC,
  REVOCATION_START_UTC,
  SMIME_REMEDIATION_UTC,
  TLS_REMEDIATION_UTC,
} from "../core/revocation-rules.ts"
import type { CutoffLabels } from "../i18n.ts"

const formatters = new Map<string, Intl.DateTimeFormat>()

function formatInZone(iso: string, timeZone: string): string | null {
  const ms = Date.parse(iso)
  if (Number.isNaN(ms)) return null
  let formatter = formatters.get(timeZone)
  if (!formatter) {
    formatter = new Intl.DateTimeFormat("en-CA", {
      timeZone,
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      hourCycle: "h23",
    })
    formatters.set(timeZone, formatter)
  }
  const parts = new Map(formatter.formatToParts(ms).map((part) => [part.type, part.value]))
  const get = (type: Intl.DateTimeFormatPartTypes) => parts.get(type) ?? ""
  return `${get("year")}-${get("month")}-${get("day")} ${get("hour")}:${get("minute")}`
}

export function formatJst(iso: string): string {
  const text = formatInZone(iso, "Asia/Tokyo")
  return text ? `${text} JST` : iso
}

export function formatUtc(iso: string): string {
  const text = formatInZone(iso, "UTC")
  return text ? `${text} UTC` : iso
}

export const CUTOFF_LABELS: CutoffLabels = {
  tls: formatJst(TLS_REMEDIATION_UTC),
  jprs: formatJst(JPRS_NOTICE_CUTOFF_UTC),
  smime: formatJst(SMIME_REMEDIATION_UTC),
  revocation: formatJst(REVOCATION_START_UTC),
}

export function shortHash(hex: string): string {
  return hex.length > 24 ? `${hex.slice(0, 16)}…${hex.slice(-8)}` : hex
}
