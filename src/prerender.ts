import { createElement } from "react"
import { renderToString } from "react-dom/server"
import { App } from "./App.tsx"
import surveyDataset from "./data/survey-snapshots.json"
import {
  renderHead,
  renderSitemapXml,
  routePath,
  ROUTES,
  STATIC_PAGES_LASTMOD,
  type Route,
} from "./seo.ts"

const SEO_TAG_PATTERNS = [
  /<title>[\s\S]*?<\/title>/g,
  /<meta\s+name="(?:description|author|twitter:[^"]+)"[^>]*>/g,
  /<meta\s+property="og:[^"]+"[^>]*>/g,
  /<link\s+rel="(?:canonical|alternate)"[^>]*>/g,
  /<meta\s+name="google-adsense-account"[^>]*>/g,
  /<script\b[^>]*\badsbygoogle\.js[^>]*><\/script>/g,
  /<script type="application\/ld\+json">[\s\S]*?<\/script>/g,
]

const HEAD_SLOT = "<!--seo-head-->"

export function renderRouteHtml(template: string, route: Route): string {
  let html = template.replace(/<title>[\s\S]*?<\/title>/, HEAD_SLOT)
  for (const pattern of SEO_TAG_PATTERNS) {
    html = html.replace(pattern, "")
  }
  const body = renderToString(createElement(App, { initialPath: routePath(route) }))
  return html
    .replace(/^[ \t]*\n/gm, "")
    .replace(HEAD_SLOT, () => renderHead(route))
    .replace(/<html lang="[^"]*">/, () => `<html lang="${route.lang}">`)
    .replace('<div id="root"></div>', () => `<div id="root">${body}</div>`)
}

export function routeOutputFile(route: Route): string {
  return `${routePath(route).slice(1)}index.html`
}

export function prerenderRoutes(template: string): { file: string; html: string }[] {
  return ROUTES.map((route) => ({
    file: routeOutputFile(route),
    html: renderRouteHtml(template, route),
  }))
}

export function prerenderSitemap(): string {
  const latestDate = surveyDataset.snapshots.at(-1)?.dateJst ?? STATIC_PAGES_LASTMOD
  return renderSitemapXml(latestDate, STATIC_PAGES_LASTMOD)
}
