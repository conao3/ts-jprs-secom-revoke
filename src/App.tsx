import { useEffect, useState, type MouseEvent, type ReactNode } from "react"
import { ShieldCheck } from "lucide-react"
import { Link } from "react-aria-components"
import { INCIDENT_REFERENCES, REVOCATION_START_UTC } from "./core/revocation-rules.ts"
import { MESSAGES, type Messages } from "./i18n.ts"
import { pageMeta, parseRoute, routePath, TAB_IDS, type Route } from "./seo.ts"
import { Checker, useCheckerState } from "./ui/Checker.tsx"
import { CUTOFF_LABELS } from "./ui/format.ts"
import { Incident } from "./ui/Incident.tsx"
import { AuthorCard } from "./ui/AuthorCard.tsx"
import { Sha1PrngLab } from "./ui/Sha1PrngLab.tsx"
import { GithubIcon } from "./ui/shared.tsx"

const REVOCATION_MS = Date.parse(REVOCATION_START_UTC)

function pad(value: number): string {
  return String(value).padStart(2, "0")
}

function Countdown({ t }: { t: Messages }) {
  const [now, setNow] = useState<number | null>(null)
  useEffect(() => {
    setNow(Date.now())
    const timer = window.setInterval(() => setNow(Date.now()), 1000)
    return () => window.clearInterval(timer)
  }, [])
  const remaining = now === null ? null : Math.floor((REVOCATION_MS - now) / 1000)
  if (remaining !== null && remaining <= 0) {
    return (
      <span className="countdown" data-started="true" title={CUTOFF_LABELS.revocation}>
        {t.countdownStarted}
      </span>
    )
  }
  return (
    <span className="countdown" role="timer" title={CUTOFF_LABELS.revocation}>
      <span className="countdown-label">{t.countdownLabel}</span>
      {remaining === null ? (
        <strong>{CUTOFF_LABELS.revocation}</strong>
      ) : (
        <strong>
          {Math.floor(remaining / 86400)}
          {t.days} {pad(Math.floor((remaining % 86400) / 3600))}:
          {pad(Math.floor((remaining % 3600) / 60))}:{pad(remaining % 60)}
        </strong>
      )}
    </span>
  )
}

function syncDocument(route: Route) {
  const meta = pageMeta(route)
  document.documentElement.lang = meta.lang
  document.title = meta.title
  document.querySelector('meta[name="description"]')?.setAttribute("content", meta.description)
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
          <Countdown t={t} />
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
        <div className="tab-panel">
          {route.tab === "check" && <Checker t={t} state={checker} />}
          {route.tab === "lab" && <Sha1PrngLab t={t} />}
          {route.tab === "incident" && <Incident t={t} />}
        </div>
        <AuthorCard t={t} />
      </main>
      <footer>
        <span>{t.footer}</span>
        <Link href={INCIDENT_REFERENCES.bugzillaMain} target="_blank" rel="noopener">
          {t.sources.main}
        </Link>
        <Link href={INCIDENT_REFERENCES.bugzillaDelayed} target="_blank" rel="noopener">
          {t.sources.delayed}
        </Link>
        <Link href="https://github.com/conao3/ts-jprs-secom-revoke" target="_blank" rel="noopener">
          {t.sourceLicense}
        </Link>
      </footer>
    </>
  )
}
