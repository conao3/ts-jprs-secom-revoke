import { MESSAGES, type Lang } from "./i18n.ts"

export const SITE_ORIGIN = "https://jprs-secom-revoke.conao3.com"
export const SITE_NAME = "jprs-secom-revoke"
export const REPOSITORY_URL = "https://github.com/conao3/ts-jprs-secom-revoke"

export const TAB_IDS = ["check", "stats", "lab", "incident"] as const
export type TabId = (typeof TAB_IDS)[number]

export type Route = { lang: Lang; tab: TabId }

export const ROUTES: readonly Route[] = (["ja", "en"] as const).flatMap((lang) =>
  TAB_IDS.map((tab) => ({ lang, tab })),
)

type PageCopy = { title: string; description: string; ogImageAlt: string }

const PAGE_COPY: Record<Lang, Record<TabId, PageCopy>> = {
  ja: {
    check: {
      title: "JPRS、セコム、NII UPKI 証明書強制失効チェッカー | jprs-secom-revoke",
      description:
        "JPRS、セコム、NII UPKI の証明書が強制失効の対象かをホスト名、PEM、SHA-256 から一括判定。JPRS の一部証明書は12月19日から22日に失効延期。個別の失効日は判定できません。",
      ogImageAlt: "JPRS、セコム、NII UPKI 証明書強制失効チェッカー",
    },
    stats: {
      title: "強制失効の影響統計ダッシュボード（JPRS、セコム、NII UPKI） | jprs-secom-revoke",
      description:
        "上場企業と公的機関と大学の公式サイトおよび CT ログ逆引きホストを毎日スキャンし、JPRS、セコム、NII UPKI 強制失効の対象証明書を配信中のホスト数、対応率、母集団ごとの影響率を集計統計で公開します。",
      ogImageAlt: "強制失効の影響統計ダッシュボード（JPRS、セコム、NII UPKI）",
    },
    lab: {
      title: "Java SHA1PRNG シリアル番号再現ラボ | jprs-secom-revoke",
      description:
        "SECOM と JPRS の証明書強制失効（Bugzilla #2096366）の原因となった OpenJDK SHA1PRNG の起動時刻シードによる127ビットシリアル番号列をブラウザ上で再現し検証できます。",
      ogImageAlt: "Java SHA1PRNG シリアル番号再現ラボ",
    },
    incident: {
      title: "対象 CA 一覧と経緯（JPRS、セコム、NII UPKI 強制失効） | jprs-secom-revoke",
      description:
        "JPRS の12月19日と22日の失効予定、強制失効の対象となる JPRS、SECOM、NII UPKI の TLS 13 CA と S/MIME 2 CA の一覧、修正完了時刻の基準、Mozilla Bugzilla #2096366 と #2104473 の経緯と一次情報リンク。",
      ogImageAlt: "対象 CA 一覧と経緯（JPRS、セコム、NII UPKI 強制失効）",
    },
  },
  en: {
    check: {
      title: "SECOM / JPRS / NII UPKI Forced Certificate Revocation Checker | jprs-secom-revoke",
      description:
        "Batch-check hostnames, PEM certificates, and SHA-256 fingerprints against the SECOM Trust Systems, JPRS, and NII UPKI forced revocation (152,917 official TLS.zip entries). JPRS postponed some revocations to December 22.",
      ogImageAlt: "SECOM / JPRS / NII UPKI Forced Certificate Revocation Checker",
    },
    stats: {
      title: "Forced Revocation Impact Statistics (SECOM / JPRS / NII UPKI) | jprs-secom-revoke",
      description:
        "Daily TLS scan of Japanese listed companies, public agencies, universities, and CT reverse-lookup hosts: affected counts, reissuance progress, and population rates for the SECOM, JPRS, and NII UPKI forced revocation. Aggregated statistics only.",
      ogImageAlt: "Forced Revocation Impact Statistics | SECOM / JPRS / NII UPKI",
    },
    lab: {
      title: "OpenJDK SHA1PRNG Serial Number Lab | jprs-secom-revoke",
      description:
        "Reproduce the predictable 127-bit serial numbers from startup-time-seeded OpenJDK SHA1PRNG behind Bugzilla #2096366 directly in your browser and verify against Java.",
      ogImageAlt: "OpenJDK SHA1PRNG Serial Number Lab",
    },
    incident: {
      title: "Affected CAs & Timeline (SECOM / JPRS / NII UPKI Revocation) | jprs-secom-revoke",
      description:
        "All 13 TLS and 2 S/MIME issuing CAs from JPRS, SECOM Trust Systems, and NII UPKI affected by forced revocation on the revised schedule, remediation cutoffs, timeline, and Bugzilla references.",
      ogImageAlt: "Affected CAs & Timeline | SECOM / JPRS / NII UPKI",
    },
  },
}

const OG_LOCALE: Record<Lang, string> = { ja: "ja_JP", en: "en_US" }

export function routePath({ lang, tab }: Route): string {
  const prefix = lang === "en" ? "/en/" : "/"
  return tab === "check" ? prefix : `${prefix}${tab}/`
}

export function routeUrl(route: Route): string {
  return `${SITE_ORIGIN}${routePath(route)}`
}

export function parseRoute(pathname: string): Route {
  const normalized = `${pathname.replace(/\/+$/, "")}/`
  return ROUTES.find((route) => routePath(route) === normalized) ?? { lang: "ja", tab: "check" }
}

export type PageMeta = PageCopy & {
  lang: Lang
  url: string
  ogImage: string
  ogLocale: string
  ogLocaleAlternate: string
  alternates: { hreflang: string; href: string }[]
}

export function pageMeta(route: Route): PageMeta {
  const otherLang: Lang = route.lang === "ja" ? "en" : "ja"
  const jaUrl = routeUrl({ lang: "ja", tab: route.tab })
  const ogName = route.tab === "check" ? "index" : route.tab
  return {
    ...PAGE_COPY[route.lang][route.tab],
    lang: route.lang,
    url: routeUrl(route),
    ogImage: `${SITE_ORIGIN}/og/${route.lang === "en" ? `en-${ogName}` : ogName}.png`,
    ogLocale: OG_LOCALE[route.lang],
    ogLocaleAlternate: OG_LOCALE[otherLang],
    alternates: [
      { hreflang: "ja", href: jaUrl },
      { hreflang: "en", href: routeUrl({ lang: "en", tab: route.tab }) },
      { hreflang: "x-default", href: jaUrl },
    ],
  }
}

const AUTHOR_ID = `${SITE_ORIGIN}/#author`

const AUTHOR = {
  "@type": "Person",
  "@id": AUTHOR_ID,
  name: "conao3",
  url: "https://s.conao3.com/en/portfolio/",
  image: "https://s.conao3.com/assets/icon.jpg",
  jobTitle: "Software Engineer",
  sameAs: [
    "https://github.com/conao3",
    "https://x.com/conao_3",
    "https://www.linkedin.com/in/conao3/",
    "https://techbookfest.org/organization/b48gui73eygdZDs02kqB1C",
  ],
}

export function structuredData(route: Route): Record<string, unknown> {
  const meta = pageMeta(route)
  const homeUrl = routeUrl({ lang: route.lang, tab: "check" })
  const websiteId = `${homeUrl}#website`
  if (route.tab === "check") {
    return {
      "@context": "https://schema.org",
      "@graph": [
        {
          "@type": "WebSite",
          "@id": websiteId,
          url: homeUrl,
          name: SITE_NAME,
          description: meta.description,
          inLanguage: route.lang,
          author: { "@id": AUTHOR_ID },
        },
        {
          "@type": "WebApplication",
          "@id": `${homeUrl}#app`,
          url: homeUrl,
          name: meta.ogImageAlt,
          description: meta.description,
          inLanguage: route.lang,
          applicationCategory: "SecurityApplication",
          operatingSystem: "Any",
          isAccessibleForFree: true,
          codeRepository: REPOSITORY_URL,
          image: meta.ogImage,
          author: { "@id": AUTHOR_ID },
        },
        AUTHOR,
      ],
    }
  }
  return {
    "@context": "https://schema.org",
    "@graph": [
      {
        "@type": "WebPage",
        "@id": `${meta.url}#webpage`,
        url: meta.url,
        name: meta.title,
        description: meta.description,
        inLanguage: route.lang,
        isPartOf: { "@id": websiteId },
        breadcrumb: { "@id": `${meta.url}#breadcrumb` },
        primaryImageOfPage: meta.ogImage,
      },
      {
        "@type": "BreadcrumbList",
        "@id": `${meta.url}#breadcrumb`,
        itemListElement: [
          { "@type": "ListItem", position: 1, name: SITE_NAME, item: homeUrl },
          {
            "@type": "ListItem",
            position: 2,
            name: MESSAGES[route.lang].tabs[route.tab],
            item: meta.url,
          },
        ],
      },
    ],
  }
}

function escapeAttr(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll('"', "&quot;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
}

export function renderHead(route: Route): string {
  const meta = pageMeta(route)
  const tag = (name: string, attrs: Record<string, string>) =>
    `<${name} ${Object.entries(attrs)
      .map(([key, value]) => `${key}="${escapeAttr(value)}"`)
      .join(" ")} />`
  const property = (key: string, content: string) => tag("meta", { property: key, content })
  const named = (key: string, content: string) => tag("meta", { name: key, content })
  const jsonLd = JSON.stringify(structuredData(route)).replaceAll("<", "\\u003c")
  return [
    `<title>${escapeAttr(meta.title)}</title>`,
    named("description", meta.description),
    named("author", "conao3"),
    tag("link", { rel: "canonical", href: meta.url }),
    ...meta.alternates.map(({ hreflang, href }) =>
      tag("link", { rel: "alternate", hreflang, href }),
    ),
    property("og:title", meta.title),
    property("og:type", "website"),
    property("og:url", meta.url),
    property("og:image", meta.ogImage),
    property("og:image:width", "1200"),
    property("og:image:height", "630"),
    property("og:image:alt", meta.ogImageAlt),
    property("og:site_name", SITE_NAME),
    property("og:locale", meta.ogLocale),
    property("og:locale:alternate", meta.ogLocaleAlternate),
    property("og:description", meta.description),
    named("twitter:card", "summary_large_image"),
    named("twitter:site", "@conao_3"),
    named("twitter:creator", "@conao_3"),
    named("google-adsense-account", "ca-pub-6967466971667895"),
    `<script async src="https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js?client=ca-pub-6967466971667895" crossorigin="anonymous"></script>`,
    `<script type="application/ld+json">${jsonLd}</script>`,
  ].join("\n    ")
}

export const STATIC_PAGES_LASTMOD = "2026-12-23"

export function renderSitemapXml(
  statsLastMod: string,
  staticLastMod = STATIC_PAGES_LASTMOD,
): string {
  const entries = ROUTES.map((route) => {
    const meta = pageMeta(route)
    const lastmod = route.tab === "stats" ? statsLastMod : staticLastMod
    const links = meta.alternates
      .map(
        ({ hreflang, href }) =>
          `    <xhtml:link rel="alternate" hreflang="${escapeAttr(hreflang)}" href="${escapeAttr(href)}" />`,
      )
      .join("\n")
    return [
      "  <url>",
      `    <loc>${escapeAttr(meta.url)}</loc>`,
      `    <lastmod>${escapeAttr(lastmod)}</lastmod>`,
      links,
      "  </url>",
    ].join("\n")
  }).join("\n")
  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:xhtml="http://www.w3.org/1999/xhtml">',
    entries,
    "</urlset>",
    "",
  ].join("\n")
}
