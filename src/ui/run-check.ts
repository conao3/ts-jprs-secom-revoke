import * as z from "zod"
import {
  checkPemCertificatesLocally,
  CheckResponseSchema,
  parseSingleTarget,
  type CheckResultItem,
} from "../core/checker.ts"
import { buildOpensslCheckCommand } from "../core/revocation-rules.ts"
import { lookupSha256InOfficialList, type ShardLoader } from "../core/sha256-index.ts"

export const MAX_TARGETS = 30

const ARMOR_RE = /-----BEGIN ([A-Z0-9 ]+)-----[\s\S]*?(?:-----END \1-----|$)/g
const ApiErrorSchema = z.object({ error: z.string() })

const shardCache = new Map<string, Promise<Uint8Array>>()

async function fetchShard(shardChar: string): Promise<Uint8Array> {
  const resp = await fetch(`/data/tls/${shardChar}.bin`)
  const contentType = resp.headers.get("Content-Type") ?? ""
  if (!resp.ok || contentType.includes("text/html")) {
    throw new Error(`Could not load the TLS.zip index shard "${shardChar}" (HTTP ${resp.status})`)
  }
  const bytes = new Uint8Array(await resp.arrayBuffer())
  if (bytes.length === 0 || bytes.length % 32 !== 0) {
    throw new Error(`The TLS.zip index shard "${shardChar}" is corrupted`)
  }
  return bytes
}

export const loadShard: ShardLoader = (shardChar) => {
  let pending = shardCache.get(shardChar)
  if (!pending) {
    pending = fetchShard(shardChar)
    shardCache.set(shardChar, pending)
    pending.catch(() => shardCache.delete(shardChar))
  }
  return pending
}

type Segment = { kind: "pem"; text: string } | { kind: "line"; raw: string }

export type InputPlan = {
  segments: Segment[]
  ignoredBlocks: number
}

export function planInput(text: string): InputPlan {
  const segments: Segment[] = []
  const seen = new Set<string>()
  let ignoredBlocks = 0

  const pushLines = (chunk: string) => {
    for (const line of chunk.split(/[\r\n]+/)) {
      if (line.trim().startsWith("#")) continue
      for (const piece of line.split(",")) {
        const raw = piece.trim()
        if (!raw || raw.startsWith("#")) continue
        const key = raw.toLowerCase()
        if (seen.has(key)) continue
        seen.add(key)
        segments.push({ kind: "line", raw })
      }
    }
  }

  let cursor = 0
  for (const match of text.matchAll(ARMOR_RE)) {
    pushLines(text.slice(cursor, match.index))
    cursor = match.index + match[0].length
    if (match[1] !== "CERTIFICATE") {
      ignoredBlocks += 1
      continue
    }
    const last = segments.at(-1)
    if (last?.kind === "pem") last.text += `\n${match[0]}`
    else segments.push({ kind: "pem", text: match[0] })
  }
  pushLines(text.slice(cursor))

  return { segments, ignoredBlocks }
}

function errorItem(
  input: string,
  kind: CheckResultItem["kind"],
  errorMessage: string,
  host?: { hostname: string; port: number },
): CheckResultItem {
  return {
    input,
    kind,
    ...(host ? { hostname: host.hostname, port: host.port } : {}),
    status: "error",
    reason: "probe_error",
    matchedBrand: null,
    matchedCertType: null,
    inOfficialList: false,
    isCdnEdgeIssuer: false,
    certificate: null,
    ctAffectedHits: [],
    opensslCommand: host ? buildOpensslCheckCommand(host.hostname, host.port) : null,
    errorMessage,
    checkedAt: new Date().toISOString(),
  }
}

function messageOf(err: unknown, fallback: string): string {
  return err instanceof Error && err.message ? err.message : fallback
}

async function checkSha256Locally(sha256: string): Promise<CheckResultItem> {
  try {
    const inOfficialList = await lookupSha256InOfficialList(sha256, loadShard)
    return {
      input: sha256,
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
      checkedAt: new Date().toISOString(),
    }
  } catch (err) {
    return errorItem(sha256, "sha256", messageOf(err, "TLS.zip lookup failed"))
  }
}

async function checkPemLocally(pemText: string): Promise<CheckResultItem[]> {
  try {
    return await checkPemCertificatesLocally(pemText, loadShard)
  } catch (err) {
    return [errorItem("PEM input", "pem", messageOf(err, "Failed to parse PEM certificate"))]
  }
}

type HostTarget = { target: string; hostname: string; port: number }

async function checkHostsRemotely(
  hosts: HostTarget[],
  includeCt: boolean,
): Promise<CheckResultItem[]> {
  const fail = (message: string) =>
    hosts.map((host) => errorItem(host.target, "host", message, host))
  try {
    const resp = await fetch("/api/check", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ targets: hosts.map((host) => host.target), includeCt }),
    })
    const body: unknown = await resp.json().catch(() => null)
    if (!resp.ok) {
      const apiError = ApiErrorSchema.safeParse(body)
      return fail(apiError.success ? apiError.data.error : `Check API failed (HTTP ${resp.status})`)
    }
    const parsed = CheckResponseSchema.safeParse(body)
    if (!parsed.success || parsed.data.results.length !== hosts.length) {
      return fail("Check API returned an unexpected response")
    }
    return parsed.data.results
  } catch (err) {
    return fail(messageOf(err, "Could not reach the check API"))
  }
}

export type CheckRun = {
  results: CheckResultItem[]
  dropped: number
  ignoredBlocks: number
}

export async function runCheck(text: string, includeCt: boolean): Promise<CheckRun> {
  const plan = planInput(text)
  const hosts: HostTarget[] = []
  let dropped = 0
  const slots: (Promise<CheckResultItem[]> | number)[] = []

  for (const segment of plan.segments) {
    if (segment.kind === "pem") {
      slots.push(checkPemLocally(segment.text))
      continue
    }
    const parsed = parseSingleTarget(segment.raw)
    if (parsed.kind === "invalid") {
      slots.push(Promise.resolve([errorItem(segment.raw.slice(0, 255), "host", parsed.error)]))
    } else if (parsed.kind === "sha256") {
      slots.push(checkSha256Locally(parsed.sha256).then((item) => [item]))
    } else if (hosts.length >= MAX_TARGETS) {
      dropped += 1
    } else {
      const target = parsed.port === 443 ? parsed.hostname : `${parsed.hostname}:${parsed.port}`
      slots.push(hosts.length)
      hosts.push({ target, hostname: parsed.hostname, port: parsed.port })
    }
  }

  const remote = hosts.length > 0 ? checkHostsRemotely(hosts, includeCt) : Promise.resolve([])
  const groups = await Promise.all(
    slots.map(async (slot) => {
      if (typeof slot !== "number") return slot
      const item = (await remote)[slot]
      return item ? [item] : []
    }),
  )

  return { results: groups.flat(), dropped, ignoredBlocks: plan.ignoredBlocks }
}

const CSV_COLUMNS = [
  "input",
  "kind",
  "status",
  "reason",
  "brand",
  "cert_type",
  "in_tls_zip",
  "issuer_cn",
  "subject_cn",
  "serial_hex",
  "sha256",
  "not_before",
  "not_after",
  "ct_hits",
  "error",
  "checked_at",
] as const

function csvCell(value: string): string {
  const guarded = /^[=+\-@\t\r]/.test(value) ? `'${value}` : value
  return /[",\r\n]/.test(guarded) ? `"${guarded.replaceAll('"', '""')}"` : guarded
}

export function buildCsv(results: readonly CheckResultItem[]): string {
  const rows = results.map((item) =>
    [
      item.input,
      item.kind,
      item.status,
      item.reason,
      item.matchedBrand ?? "",
      item.matchedCertType ?? "",
      item.inOfficialList ? "yes" : "no",
      item.certificate?.issuerCn ?? "",
      item.certificate?.subjectCn ?? "",
      item.certificate?.serialNumberHex ?? "",
      item.certificate?.sha256 ?? (item.kind === "sha256" ? item.input : ""),
      item.certificate?.notBefore ?? "",
      item.certificate?.notAfter ?? "",
      item.ctAffectedHits.map((hit) => `https://crt.sh/?id=${hit.crtShId}`).join(" "),
      item.errorMessage ?? (item.ctError ? `CT unverified: ${item.ctError}` : ""),
      item.checkedAt,
    ]
      .map(csvCell)
      .join(","),
  )
  return `﻿${[CSV_COLUMNS.join(","), ...rows].join("\r\n")}\r\n`
}
