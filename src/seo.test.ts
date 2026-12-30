import { readdirSync, readFileSync, statSync } from "node:fs"
import { extname, join, relative } from "node:path"
import { describe, expect, it } from "vite-plus/test"
import { AFFECTED_ISSUING_CAS, INCIDENT_REFERENCES } from "./core/revocation-rules.ts"
import type { CombinedCategoryKey } from "./core/survey.ts"
import surveyDataset from "./data/survey-snapshots.json"
import { MESSAGES } from "./i18n.ts"
import { prerenderRoutes, prerenderSitemap, renderRouteHtml } from "./prerender.ts"
import {
  parseRoute,
  renderHead,
  renderSitemapXml,
  ROUTES,
  routePath,
  SITE_ORIGIN,
  STATIC_PAGES_LASTMOD,
  type Route,
} from "./seo.ts"

const TEMPLATE = readFileSync(join(process.cwd(), "index.html"), "utf8")

type JsonLd = { "@graph": { "@type": string }[] }

function parseJsonLd(text: string): JsonLd {
  const parsed: JsonLd = JSON.parse(text)
  return parsed
}

type SeoTags = {
  title: string | undefined
  tags: string[]
  jsonLd: JsonLd[]
}

function extractSeo(html: string): SeoTags {
  const head = html.slice(0, html.indexOf("</head>"))
  const tags = [...head.matchAll(/<(meta|link)\s([^>]*?)\s*\/?>/g)]
    .map((match) => {
      const attrs = [...(match[2] ?? "").matchAll(/([\w:-]+)="([^"]*)"/g)].map(
        ([, key, value]) => `${key}=${value}`,
      )
      return `${match[1]} ${attrs.toSorted().join(" ")}`
    })
    .filter((tag) =>
      /(name=(description|author|twitter:)|property=og:|rel=(canonical|alternate))/.test(tag),
    )
    .toSorted()
  const jsonLd = [
    ...head.matchAll(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/g),
  ].map((match) => parseJsonLd(match[1] ?? ""))
  return { title: /<title>([\s\S]*?)<\/title>/.exec(head)?.[1], tags, jsonLd }
}

function headValue(html: string, pattern: RegExp): string | undefined {
  return pattern.exec(html)?.[1]
}

describe("parseRoute", () => {
  const cases: [string, Route][] = [
    ["/", { lang: "ja", tab: "check" }],
    ["/stats/", { lang: "ja", tab: "stats" }],
    ["/stats", { lang: "ja", tab: "stats" }],
    ["/lab/", { lang: "ja", tab: "lab" }],
    ["/lab", { lang: "ja", tab: "lab" }],
    ["/incident/", { lang: "ja", tab: "incident" }],
    ["/incident", { lang: "ja", tab: "incident" }],
    ["/en/", { lang: "en", tab: "check" }],
    ["/en", { lang: "en", tab: "check" }],
    ["/en/stats/", { lang: "en", tab: "stats" }],
    ["/en/stats", { lang: "en", tab: "stats" }],
    ["/en/lab/", { lang: "en", tab: "lab" }],
    ["/en/lab", { lang: "en", tab: "lab" }],
    ["/en/incident/", { lang: "en", tab: "incident" }],
    ["/en/incident", { lang: "en", tab: "incident" }],
    ["/english", { lang: "ja", tab: "check" }],
    ["/unknown/page", { lang: "ja", tab: "check" }],
  ]
  for (const [path, route] of cases) {
    it(`maps ${path} to ${route.lang}/${route.tab}`, () => {
      expect(parseRoute(path)).toEqual(route)
    })
  }

  it("round-trips every route path", () => {
    for (const route of ROUTES) {
      expect(parseRoute(routePath(route))).toEqual(route)
    }
  })
})

describe("prerendered pages", () => {
  const pages = ROUTES.map((route) => ({ route, html: renderRouteHtml(TEMPLATE, route) }))

  it("keeps index.html in sync with the Japanese home metadata", () => {
    const fromSource = extractSeo(TEMPLATE)
    const generated = extractSeo(`${renderHead({ lang: "ja", tab: "check" })}</head>`)
    expect(fromSource).toEqual(generated)
  })

  it("writes one file per route", () => {
    expect(prerenderRoutes(TEMPLATE).map((page) => page.file)).toEqual([
      "index.html",
      "stats/index.html",
      "lab/index.html",
      "incident/index.html",
      "en/index.html",
      "en/stats/index.html",
      "en/lab/index.html",
      "en/incident/index.html",
    ])
  })

  it("has unique titles, descriptions and canonical URLs", () => {
    for (const pattern of [
      /<title>([^<]+)<\/title>/,
      /<meta name="description" content="([^"]+)"/,
      /<link rel="canonical" href="([^"]+)"/,
    ]) {
      const values = pages.map(({ html }) => headValue(html, pattern))
      expect(values.every(Boolean)).toBe(true)
      expect(new Set(values).size).toBe(pages.length)
    }
  })

  for (const { route, html } of pages) {
    const path = routePath(route)
    describe(path, () => {
      const seo = extractSeo(html)

      it("shows the revised JPRS schedule without a single countdown", () => {
        const notice = html.match(/<aside class="schedule">([\s\S]*?)<\/aside>/)?.[1] ?? ""
        expect(notice).toContain(INCIDENT_REFERENCES.jprsNotice)
        expect(notice).toContain("ACME")
        expect(notice).toContain(route.lang === "ja" ? "12月19日" : "December 19")
        expect(notice).toContain(route.lang === "ja" ? "12月22日" : "December 22")
        expect(notice).toContain(route.lang === "ja" ? "重要インフラ" : "critical infrastructure")
        expect(html).not.toContain('role="timer"')
      })

      it("replaces every SEO tag exactly once", () => {
        expect(html.match(/<title>/g)).toHaveLength(1)
        expect(html.match(/<meta name="description"/g)).toHaveLength(1)
        expect(html.match(/<link rel="canonical"/g)).toHaveLength(1)
        expect(html.match(/rel="alternate"/g)).toHaveLength(3)
        expect(html.match(/property="og:url"/g)).toHaveLength(1)
        expect(seo.jsonLd).toHaveLength(1)
      })

      it("sets language, canonical and Open Graph URLs", () => {
        expect(html).toContain(`<html lang="${route.lang}">`)
        expect(html).toContain(`<link rel="canonical" href="${SITE_ORIGIN}${path}" />`)
        expect(html).toContain(`<meta property="og:url" content="${SITE_ORIGIN}${path}" />`)
        expect(html).toContain(
          `<meta property="og:locale" content="${route.lang === "ja" ? "ja_JP" : "en_US"}" />`,
        )
        const ogName = `${route.lang === "en" ? "en-" : ""}${route.tab === "check" ? "index" : route.tab}`
        expect(html).toContain(
          `<meta property="og:image" content="${SITE_ORIGIN}/og/${ogName}.png" />`,
        )
      })

      it("declares reciprocal hreflang alternates", () => {
        const ja = `${SITE_ORIGIN}${routePath({ lang: "ja", tab: route.tab })}`
        const en = `${SITE_ORIGIN}${routePath({ lang: "en", tab: route.tab })}`
        expect(html).toContain(`<link rel="alternate" hreflang="ja" href="${ja}" />`)
        expect(html).toContain(`<link rel="alternate" hreflang="en" href="${en}" />`)
        expect(html).toContain(`<link rel="alternate" hreflang="x-default" href="${ja}" />`)
      })

      it("embeds valid JSON-LD for the page type", () => {
        const types = (seo.jsonLd[0]?.["@graph"] ?? []).map((node) => node["@type"])
        expect(types).toEqual(
          route.tab === "check"
            ? ["WebSite", "WebApplication", "Person"]
            : ["WebPage", "BreadcrumbList"],
        )
      })

      it("prerenders exactly one non-empty h1 and the active nav link", () => {
        const headings = [...html.matchAll(/<h1[^>]*>([\s\S]*?)<\/h1>/g)]
        expect(headings).toHaveLength(1)
        expect(headings[0]?.[1]?.trim()).not.toBe("")
        expect(html).toContain(`href="${path}" aria-current="page"`)
        expect(html).not.toMatch(/<div id="root"><\/div>/)
      })
    })
  }

  it("lists all 15 affected CAs on the incident pages", () => {
    expect(AFFECTED_ISSUING_CAS).toHaveLength(15)
    for (const { route, html } of pages) {
      if (route.tab !== "incident") continue
      for (const ca of AFFECTED_ISSUING_CAS) {
        expect(html).toContain(ca.cn)
      }
    }
  })

  it("prerenders the stats dashboard from the latest snapshot without hostnames", () => {
    const latest = surveyDataset.snapshots.at(-1)
    expect(latest).toBeDefined()
    if (!latest) return
    for (const { route, html } of pages) {
      if (route.tab !== "stats") continue
      const label = routePath(route)
      expect(html, label).toContain(`${latest.dateJst} JST`)
      expect(html, label).toContain(latest.totals.affected.toLocaleString("en-US"))
      expect(html, label).toContain(latest.totals.monitored.toLocaleString("en-US"))
      expect(html, label).toContain(latest.totals.resolvedSkipped.toLocaleString("en-US"))
      if (surveyDataset.snapshots.length < 2) {
        expect(html, label).toContain(route.lang === "ja" ? "初回スキャン" : "First scan")
      }
      for (const { dateJst, filledFrom } of surveyDataset.snapshots) {
        if (filledFrom === undefined) continue
        expect(html, label).toContain(
          MESSAGES[route.lang].stats.dailyNoteFilled(dateJst, filledFrom),
        )
      }
      expect(html, label).toContain(route.lang === "ja" ? "表で見る" : "Show as table")
      expect(html, label).toContain(
        "https://github.com/conao3/ts-jprs-secom-revoke/blob/master/src/data/survey-snapshots.json",
      )
      const combinedKeys: readonly CombinedCategoryKey[] = [
        "public_univ",
        "ov_other",
        "public_local",
        "public_gov",
        "listed",
        "group",
      ]
      const topCategory = combinedKeys
        .map((key) => ({ key, ...latest.combined[key] }))
        .toSorted((a, b) => b.affectedHosts - a.affectedHosts)[0]
      if (topCategory && topCategory.affectedHosts > 0) {
        const expectedLead = MESSAGES[route.lang].stats.whereLead(
          MESSAGES[route.lang].stats.categories[topCategory.key],
          topCategory.affectedHosts.toLocaleString("en-US"),
          topCategory.affectedOrgs.toLocaleString("en-US"),
          topCategory.affectedOrgs > 0
            ? (topCategory.affectedHosts / topCategory.affectedOrgs).toFixed(1)
            : "0",
        )
        expect(html, label).toContain(expectedLead)
      }
      expect(html.match(/<figure[\s>]/g)?.length ?? 0, label).toBeGreaterThanOrEqual(5)
      const text = html.replace(/href="[^"]*"/g, "")
      expect(text, label).not.toMatch(/[a-z0-9-]+\.(?:ac|go|lg|co|or|ed)\.jp\b/)
    }
  })

  it("prerenders author attribution and activity links on every page", () => {
    for (const { route, html } of pages) {
      const label = routePath(route)
      const writeup =
        route.lang === "ja"
          ? "https://s.conao3.com/blog/2026/a4d49c"
          : "https://s.conao3.com/blog/2026/97c448"
      const footer = /<footer[^>]*>([\s\S]*?)<\/footer>/.exec(html)?.[1] ?? ""
      expect(html.match(/<footer[\s>]/g), label).toHaveLength(1)
      for (const href of [
        `href="https://s.conao3.com/"`,
        `href="https://s.conao3.com/${route.lang}/portfolio/"`,
        `href="https://s.conao3.com/sites/"`,
        `href="https://s.conao3.com/${route.lang}/contributions/"`,
        `href="https://github.com/conao3"`,
        `href="https://x.com/conao_3"`,
        `href="${writeup}"`,
        `href="https://bugzilla.mozilla.org/show_bug.cgi?id=2096366"`,
        `href="https://github.com/conao3/ts-jprs-secom-revoke"`,
      ]) {
        expect(footer, `${label} footer ${href}`).toContain(href)
      }
      expect(footer, label).toMatch(/src="\/(?:src\/assets\/icon\.jpg|assets\/icon-[^"]+\.jpg)"/)
      expect(footer, label).not.toContain('src="/icon.jpg"')
      expect(html.slice(html.indexOf("<main"), html.indexOf("</main>")), label).not.toContain(
        "icon.jpg",
      )
      expect(html.match(/<h1[\s>]/g), label).toHaveLength(1)
    }
  })

  it("keeps public/_headers, public/sitemap.xml, and CSS minimum font size aligned with SEO rules", () => {
    const headers = readFileSync(join(process.cwd(), "public", "_headers"), "utf8")
    for (const expected of [
      "/llms.txt\n  Content-Type: text/plain; charset=utf-8",
      "/robots.txt\n  Content-Type: text/plain; charset=utf-8",
      "/sitemap.xml\n  Content-Type: application/xml; charset=utf-8",
      "/favicon.ico\n  Cache-Control: public, max-age=86400, stale-while-revalidate=604800",
      "/favicon.svg\n  Cache-Control: public, max-age=86400, stale-while-revalidate=604800",
      "/apple-touch-icon.png\n  Cache-Control: public, max-age=86400, stale-while-revalidate=604800",
      "/assets/*\n  Cache-Control: public, max-age=31536000, immutable",
    ]) {
      expect(headers).toContain(expected)
    }

    const sitemap = readFileSync(join(process.cwd(), "public", "sitemap.xml"), "utf8")
    expect(sitemap).toBe(renderSitemapXml(STATIC_PAGES_LASTMOD, STATIC_PAGES_LASTMOD))
    expect(sitemap).not.toContain("<lastmod>2026-12-14</lastmod>")

    const latestSurveyDate = surveyDataset.snapshots.at(-1)?.dateJst ?? STATIC_PAGES_LASTMOD
    expect(prerenderSitemap()).toBe(renderSitemapXml(latestSurveyDate, STATIC_PAGES_LASTMOD))

    const futureSitemap = renderSitemapXml("2026-12-24", STATIC_PAGES_LASTMOD)
    expect(futureSitemap).toContain(
      `<loc>${SITE_ORIGIN}/stats/</loc>\n    <lastmod>2026-12-24</lastmod>`,
    )
    expect(futureSitemap).toContain(
      `<loc>${SITE_ORIGIN}/en/stats/</loc>\n    <lastmod>2026-12-24</lastmod>`,
    )
    expect(futureSitemap).toContain(
      `<loc>${SITE_ORIGIN}/</loc>\n    <lastmod>${STATIC_PAGES_LASTMOD}</lastmod>`,
    )

    const css = readFileSync(join(process.cwd(), "src", "style.css"), "utf8")
    expect(css).not.toContain("11.5px")
  })

  it("adds AdSense tags, the ad slot and the Privacy Policy link to every public page", () => {
    const adsenseMeta = '<meta name="google-adsense-account" content="ca-pub-6967466971667895" />'
    const adsenseScript =
      '<script async src="https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js?client=ca-pub-6967466971667895" crossorigin="anonymous"></script>'
    for (const { route, html } of pages) {
      const label = routePath(route)
      const head = html.slice(0, html.indexOf("</head>"))
      expect(head.split(adsenseMeta).length - 1, label).toBe(1)
      expect(head.split(adsenseScript).length - 1, label).toBe(1)
      const main = html.slice(html.indexOf("<main"), html.indexOf("</main>"))
      expect(main, label).toContain('class="ad-slot-frame"')
      expect(main, label).toContain('data-ad-client="ca-pub-6967466971667895"')
      expect(main, label).toContain('data-ad-slot="3903502127"')
      expect(main, label).toContain(
        `<p class="ad-slot-label">${route.lang === "ja" ? "広告" : "Advertisements"}</p>`,
      )
      expect(html.indexOf('data-ad-slot="3903502127"'), label).toBeLessThan(html.indexOf("<footer"))
      const footer = /<footer[^>]*>([\s\S]*?)<\/footer>/.exec(html)?.[1] ?? ""
      expect(footer, label).toContain(`href="https://s.conao3.com/${route.lang}/privacy/"`)
      expect(footer, label).toContain(
        route.lang === "ja" ? "プライバシーポリシー" : "Privacy Policy",
      )
    }
  })

  it("keeps ads.txt, _headers, index.html and 404.html consistent with AdSense rules", () => {
    const ads = readFileSync(join(process.cwd(), "public", "ads.txt"), "utf8")
    expect(ads).toBe("google.com, pub-6967466971667895, DIRECT, f08c47fec0942fa0\n")
    const headers = readFileSync(join(process.cwd(), "public", "_headers"), "utf8")
    expect(headers).toContain("/ads.txt\n  Content-Type: text/plain; charset=utf-8")
    expect(TEMPLATE).toContain(
      '<meta name="google-adsense-account" content="ca-pub-6967466971667895" />',
    )
    expect(TEMPLATE).toMatch(
      /<script\b[^>]*adsbygoogle\.js\?client=ca-pub-6967466971667895[^>]*><\/script>/,
    )
    const notFound = readFileSync(join(process.cwd(), "public", "404.html"), "utf8")
    expect(notFound).not.toMatch(/adsbygoogle|ca-pub-|google-adsense-account|3903502127/)
    expect(MESSAGES.ja.adLabel).toBe("広告")
    expect(MESSAGES.en.adLabel).toBe("Advertisements")
  })

  it("forbids middle dots (U+00B7, U+30FB) and em dashes (U+2014) across src/, public/, README.md, and AGENTS.md", () => {
    const forbidden = /[\u00b7\u30fb\u2014]/
    const textExts = new Set([
      ".ts",
      ".tsx",
      ".css",
      ".json",
      ".html",
      ".txt",
      ".xml",
      ".svg",
      ".md",
    ])
    const collectTextFiles = (dir: string): string[] => {
      const out: string[] = []
      for (const entry of readdirSync(dir)) {
        const full = join(dir, entry)
        const st = statSync(full)
        if (st.isDirectory()) {
          out.push(...collectTextFiles(full))
        } else if (entry === "_headers" || textExts.has(extname(entry))) {
          out.push(relative(process.cwd(), full))
        }
      }
      return out
    }

    const files = [
      "index.html",
      "README.md",
      "AGENTS.md",
      ...collectTextFiles(join(process.cwd(), "src")),
      ...collectTextFiles(join(process.cwd(), "public")),
    ]
    expect(files.length).toBeGreaterThan(25)
    for (const rel of files) {
      expect(readFileSync(join(process.cwd(), rel), "utf8"), rel).not.toMatch(forbidden)
    }
    for (const { route, html } of pages) {
      expect(html, routePath(route)).not.toMatch(forbidden)
    }
  })
})
