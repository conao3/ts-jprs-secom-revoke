import { TLS_REMEDIATION_UTC } from "../core/revocation-rules.ts"

export const PRESET_EPOCH_MS = Date.parse(TLS_REMEDIATION_UTC)
export const LAB_COUNTS = [5, 10, 20] as const
export const LAB_OFFSETS = [-1, 0, 1] as const

export type LabQuery = { epochText: string; count: number; offset: number }

export const LAB_DEFAULTS: LabQuery = {
  epochText: String(PRESET_EPOCH_MS),
  count: 5,
  offset: 0,
}

const EPOCH_PATTERN = /^\d{1,15}$/

function pickNumber(raw: string | null, allowed: readonly number[], fallback: number): number {
  if (raw === null || !/^-?\d+$/.test(raw)) return fallback
  const value = Number(raw)
  return allowed.includes(value) ? value : fallback
}

export function parseLabQuery(search: string): LabQuery {
  const params = new URLSearchParams(search)
  const epoch = params.get("epoch")
  return {
    epochText: epoch !== null && EPOCH_PATTERN.test(epoch) ? epoch : LAB_DEFAULTS.epochText,
    count: pickNumber(params.get("count"), LAB_COUNTS, LAB_DEFAULTS.count),
    offset: pickNumber(params.get("offset"), LAB_OFFSETS, LAB_DEFAULTS.offset),
  }
}

export function serializeLabQuery({ epochText, count, offset }: LabQuery): string {
  const params = new URLSearchParams()
  const epoch = epochText.trim()
  if (EPOCH_PATTERN.test(epoch) && epoch !== LAB_DEFAULTS.epochText) params.set("epoch", epoch)
  if (count !== LAB_DEFAULTS.count) params.set("count", String(count))
  if (offset !== LAB_DEFAULTS.offset) params.set("offset", String(offset))
  const query = params.toString()
  return query ? `?${query}` : ""
}
