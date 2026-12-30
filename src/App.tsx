import { useEffect, useState, type MouseEvent, type ReactNode } from "react"
import { ShieldCheck } from "lucide-react"
import { Link } from "react-aria-components"
import { INCIDENT_REFERENCES } from "./core/revocation-rules.ts"
import { MESSAGES } from "./i18n.ts"
import { pageMeta, parseRoute, routePath, structuredData, TAB_IDS, type Route } from "./seo.ts"
import { AdSlot } from "./ui/AdSlot.tsx"
import { Checker, useCheckerState } from "./ui/Checker.tsx"
import { Footer } from "./ui/Footer.tsx"
import { Incident } from "./ui/Incident.tsx"
import { Sha1PrngLab } from "./ui/Sha1PrngLab.tsx"
import { Stats } from "./ui/Stats.tsx"
import { GithubIcon } from "./ui/shared.tsx"

function syncDocument(route: Route) {
  const meta = pageMeta(route)
  document.documentElement.lang = meta.lang
  document.title = meta.title
  document.querySelector('meta[name="description"]')?.setAttribute("content", meta.description)
  document.querySelector('link[rel="canonical"]')?.setAttribute("href", meta.url)
  for (const { hreflang, href } of meta.alternates) {
    document
      .querySelector(`link[rel="alternate"][hreflang="${hreflang}"]`)
      ?.setAttribute("href", href)
  }
  const ogProps: readonly [string, string][] = [
    ["og:title", meta.title],
    ["og:description", meta.description],
    ["og:url", meta.url],
    ["og:image", meta.ogImage],
    ["og:image:alt", meta.ogImageAlt],
    ["og:locale", meta.ogLocale],
    ["og:locale:alternate", meta.ogLocaleAlternate],
  ]
  for (const [prop, content] of ogProps) {
    document.querySelector(`meta[property="${prop}"]`)?.setAttribute("content", content)
  }
  const ld = document.querySelector('script[type="application/ld+json"]')
  if (ld) {
    ld.textContent = JSON.stringify(structuredData(route)).replaceAll("<", "\\u003c")
  }
}

type NavLinkProps = {
  to: Route
  current: Route
  onNavigate: (event: MouseEvent<HTMLAnchorElement>, to: Route) => void
  className?: string
  children: ReactNode
}

function NavLink({ to, current, onNavigate, className, children }: NavLinkProps) {
  const isCurrent = to.lang === current.lang && to.tab === current.tab
  return (
    <a
      className={className}
      href={routePath(to)}
      hrefLang={to.lang === current.lang ? undefined : to.lang}
      aria-current={isCurrent ? "page" : undefined}
      onClick={(event) => onNavigate(event, to)}
    >
      {children}
    </a>
  )
}

export function App({ initialPath }: { initialPath: string }) {
  const [route, setRoute] = useState<Route>(() => parseRoute(initialPath))
  const t = MESSAGES[route.lang]
  const checker = useCheckerState()

  useEffect(() => {
    syncDocument(route)
  }, [route])

  useEffect(() => {
    const onPopState = () => {
      const next = parseRoute(location.pathname)
      setRoute((prev) => (prev.lang === next.lang && prev.tab === next.tab ? prev : next))
    }
    window.addEventListener("popstate", onPopState)
    return () => window.removeEventListener("popstate", onPopState)
  }, [])

  const navigate = (event: MouseEvent<HTMLAnchorElement>, to: Route) => {
    if (
      event.defaultPrevented ||
      event.button !== 0 ||
      event.metaKey ||
      event.ctrlKey ||
      event.shiftKey ||
      event.altKey
    ) {
      return
    }
    event.preventDefault()
    const path = routePath(to)
    if (path === location.pathname) return
    const search = to.tab === "lab" && route.tab === "lab" ? location.search : ""
    history.pushState(null, "", `${path}${search}`)
    setRoute(to)
    if (to.tab !== route.tab) window.scrollTo(0, 0)
  }

  const home: Route = { lang: route.lang, tab: "check" }

  return (
    <>
      <header>
        <div className="header-inner">
          <div className="brand-group">
            <NavLink className="brand" to={home} current={route} onNavigate={navigate}>
              <ShieldCheck size={20} aria-hidden="true" />
              jprs-secom-revoke
            </NavLink>
            <Link
              className="brand-author"
              href={t.author.portfolioHref}
              target="_blank"
              rel="noopener"
            >
              {t.byAuthor}
            </Link>
          </div>
          <nav className="lang-switch" aria-label={t.langSwitch}>
            <NavLink to={{ ...route, lang: "ja" }} current={route} onNavigate={navigate}>
              <span lang="ja">JA</span>
            </NavLink>
            <NavLink to={{ ...route, lang: "en" }} current={route} onNavigate={navigate}>
              <span lang="en">EN</span>
            </NavLink>
          </nav>
          <Link
            className="icon-link"
            href="https://github.com/conao3/ts-jprs-secom-revoke"
            target="_blank"
            rel="noopener"
            aria-label={t.github}
          >
            <GithubIcon size={18} />
          </Link>
        </div>
      </header>
      <main>
        <nav className="tab-list" aria-label={t.pagesNav}>
          {TAB_IDS.map((tab) => (
            <NavLink key={tab} to={{ lang: route.lang, tab }} current={route} onNavigate={navigate}>
              {t.tabs[tab]}
            </NavLink>
          ))}
        </nav>
        <aside className="schedule">
          <a href={INCIDENT_REFERENCES.jprsNotice} target="_blank" rel="noopener">
            {t.schedule.title}
          </a>
          <p>{t.schedule.dec19}</p>
          <p>{t.schedule.dec22}</p>
        </aside>
        <div className="tab-panel">
          {route.tab === "check" && <Checker t={t} state={checker} />}
          {route.tab === "stats" && <Stats t={t} />}
          {route.tab === "lab" && <Sha1PrngLab t={t} />}
          {route.tab === "incident" && <Incident t={t} />}
        </div>
        <AdSlot label={t.adLabel} />
      </main>
      <Footer t={t} />
    </>
  )
}
