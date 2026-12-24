import {
  CheckRequestSchema,
  checkSingleTarget,
  createCtLookup,
  runWithConcurrency,
} from "./checker.ts"

const MAX_CHECK_BODY_BYTES = 64 * 1024

/** Ports that commonly serve TLS from the first byte: HTTPS variants, SMTPS, LDAPS, DoT, IMAPS, POP3S. */
export const WEB_ALLOWED_PORTS: readonly number[] = [
  443, 465, 636, 853, 993, 995, 4443, 8443, 9443, 10443,
]
/** Each host costs at most two crt.sh requests: the exact name and its parent wildcard. */
export const MAX_WEB_CT_HOSTS = 10

export type CheckApiDeps = Pick<
  Parameters<typeof checkSingleTarget>[1],
  "connector" | "loadShard"
> & {
  /** Resolves to false when the caller has exceeded its request allowance. */
  allowRequest?: (request: Request) => Promise<boolean>
}

/**
 * Browsers set Sec-Fetch-Site themselves, so it wins over Origin, whose host may differ behind a proxy.
 * Clients that send neither header, such as curl, are accepted.
 */
export function isCrossSiteRequest(request: Request): boolean {
  const fetchSite = request.headers.get("Sec-Fetch-Site")
  if (fetchSite !== null) return fetchSite !== "same-origin" && fetchSite !== "none"
  const origin = request.headers.get("Origin")
  if (origin === null) return false
  return !URL.canParse(origin) || new URL(origin).host !== new URL(request.url).host
}

export function jsonResponse(body: unknown, status = 200, headers?: HeadersInit): Response {
  const responseHeaders = new Headers(headers)
  responseHeaders.set("Content-Type", "application/json; charset=utf-8")
  responseHeaders.set("Cache-Control", "no-store")
  return new Response(JSON.stringify(body), { status, headers: responseHeaders })
}

async function readCheckBody(request: Request): Promise<string | null> {
  if (Number(request.headers.get("Content-Length")) > MAX_CHECK_BODY_BYTES) {
    await request.body?.cancel().catch(() => {})
    return null
  }
  const reader = request.body?.getReader()
  if (!reader) return ""
  let length = 0
  let text = ""
  const decoder = new TextDecoder("utf-8", { fatal: true })
  try {
    while (true) {
      const { value, done } = await reader.read()
      if (done) return text + decoder.decode()
      length += value.byteLength
      if (length > MAX_CHECK_BODY_BYTES) {
        await reader.cancel().catch(() => {})
        return null
      }
      text += decoder.decode(value, { stream: true })
    }
  } catch (err) {
    await reader.cancel().catch(() => {})
    throw err
  } finally {
    reader.releaseLock()
  }
}

export async function handleCheckRequest(request: Request, deps: CheckApiDeps): Promise<Response> {
  if (request.method !== "POST") {
    return jsonResponse({ error: "Use POST to check targets" }, 405, { Allow: "POST" })
  }
  if (isCrossSiteRequest(request)) {
    return jsonResponse({ error: "Cross-site browser requests are not allowed" }, 403)
  }
  if (deps.allowRequest && !(await deps.allowRequest(request))) {
    return jsonResponse({ error: "Too many requests; try again in a minute" }, 429, {
      "Retry-After": "60",
    })
  }

  let raw: unknown
  try {
    const body = await readCheckBody(request)
    if (body === null) return jsonResponse({ error: "Request body exceeds 64 KiB" }, 413)
    raw = JSON.parse(body)
  } catch {
    return jsonResponse({ error: "Invalid JSON body" }, 400)
  }

  const parsed = CheckRequestSchema.safeParse(raw)
  if (!parsed.success) {
    const issue = parsed.error.issues[0]
    const path = issue && issue.path.length > 0 ? `${issue.path.join(".")}: ` : ""
    const detail = issue ? `${path}${issue.message}` : "Provide between 1 and 30 valid targets"
    return jsonResponse({ error: `Invalid check request (${detail})` }, 400)
  }

  const ctLookup = createCtLookup({ maxHosts: MAX_WEB_CT_HOSTS })
  const results = await runWithConcurrency(parsed.data.targets, 6, (target) =>
    checkSingleTarget(target, {
      connector: deps.connector,
      loadShard: deps.loadShard,
      includeCt: parsed.data.includeCt ?? false,
      ctLookup,
      allowPrivateHosts: false,
      allowedPorts: WEB_ALLOWED_PORTS,
      timeoutMs: 8000,
    }),
  )
  return jsonResponse({ results, checkedAt: new Date().toISOString() })
}

export async function handleApiRequest(
  request: Request,
  deps: CheckApiDeps,
): Promise<Response | null> {
  const { pathname } = new URL(request.url)
  if (pathname === "/api/health") {
    if (request.method !== "GET") {
      return jsonResponse({ error: "Use GET for health checks" }, 405, { Allow: "GET" })
    }
    return jsonResponse({ ok: true })
  }
  if (pathname === "/api/check") {
    return handleCheckRequest(request, deps)
  }
  if (pathname === "/api" || pathname.startsWith("/api/")) {
    return jsonResponse({ error: "API endpoint not found" }, 404)
  }
  return null
}
