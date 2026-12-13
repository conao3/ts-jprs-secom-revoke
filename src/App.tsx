import { useEffect, useState } from "react"
import { ShieldCheck } from "lucide-react"
import {
  Link,
  Tab,
  TabList,
  TabPanel,
  Tabs,
  ToggleButton,
  ToggleButtonGroup,
} from "react-aria-components"
import { INCIDENT_REFERENCES, REVOCATION_START_UTC } from "./core/revocation-rules.ts"
import { detectLang, LANG_STORAGE_KEY, MESSAGES, type Lang, type Messages } from "./i18n.ts"
import { Checker } from "./ui/Checker.tsx"
import { CUTOFF_LABELS } from "./ui/format.ts"
import { Incident } from "./ui/Incident.tsx"
import { Sha1PrngLab } from "./ui/Sha1PrngLab.tsx"
import { GithubIcon } from "./ui/shared.tsx"

const REVOCATION_MS = Date.parse(REVOCATION_START_UTC)
const TAB_IDS = ["check", "lab", "incident"] as const
type TabId = (typeof TAB_IDS)[number]

function tabFromHash(): TabId {
  const hash = location.hash.slice(1)
  return TAB_IDS.find((id) => id === hash) ?? "check"
}

function pad(value: number): string {
  return String(value).padStart(2, "0")
}

function Countdown({ t }: { t: Messages }) {
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 1000)
    return () => window.clearInterval(timer)
  }, [])
  const remaining = Math.floor((REVOCATION_MS - now) / 1000)
  if (remaining <= 0) {
    return (
      <span className="countdown" data-started="true" title={CUTOFF_LABELS.revocation}>
        {t.countdownStarted}
      </span>
    )
  }
  const days = Math.floor(remaining / 86400)
  const hours = Math.floor((remaining % 86400) / 3600)
  const minutes = Math.floor((remaining % 3600) / 60)
  const seconds = remaining % 60
  return (
    <span className="countdown" role="timer" title={CUTOFF_LABELS.revocation}>
      <span className="countdown-label">{t.countdownLabel}</span>
      <strong>
        {days}
        {t.days} {pad(hours)}:{pad(minutes)}:{pad(seconds)}
      </strong>
    </span>
  )
}

export function App() {
  const [lang, setLang] = useState<Lang>(detectLang)
  const [tab, setTab] = useState<TabId>(tabFromHash)
  const t = MESSAGES[lang]

  useEffect(() => {
    document.documentElement.lang = lang
    document.title = t.documentTitle
  }, [lang, t])

  useEffect(() => {
    const onHashChange = () => setTab(tabFromHash())
    window.addEventListener("hashchange", onHashChange)
    return () => window.removeEventListener("hashchange", onHashChange)
  }, [])

  return (
    <>
      <header>
        <div className="header-inner">
          <a className="brand" href="/">
            <ShieldCheck size={20} aria-hidden="true" />
            jprs-secom-revoke
          </a>
          <Countdown t={t} />
          <ToggleButtonGroup
            className="lang-switch"
            selectionMode="single"
            disallowEmptySelection
            selectedKeys={[lang]}
            onSelectionChange={(keys) => {
              const next = [...keys][0]
              if (next !== "ja" && next !== "en") return
              setLang(next)
              try {
                localStorage.setItem(LANG_STORAGE_KEY, next)
              } catch {
                // Storage can be blocked; the choice then lasts for this page view.
              }
            }}
            aria-label={t.langSwitch}
          >
            <ToggleButton id="ja">JA</ToggleButton>
            <ToggleButton id="en">EN</ToggleButton>
          </ToggleButtonGroup>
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
        <Tabs
          className="tabs"
          selectedKey={tab}
          onSelectionChange={(key) => {
            const next = TAB_IDS.find((id) => id === key) ?? "check"
            setTab(next)
            history.replaceState(null, "", next === "check" ? location.pathname : `#${next}`)
          }}
        >
          <TabList className="tab-list" aria-label="jprs-secom-revoke">
            <Tab id="check">{t.tabs.check}</Tab>
            <Tab id="lab">{t.tabs.lab}</Tab>
            <Tab id="incident">{t.tabs.incident}</Tab>
          </TabList>
          <TabPanel id="check" className="tab-panel" shouldForceMount>
            <Checker t={t} />
          </TabPanel>
          <TabPanel id="lab" className="tab-panel">
            <Sha1PrngLab t={t} />
          </TabPanel>
          <TabPanel id="incident" className="tab-panel">
            <Incident t={t} />
          </TabPanel>
        </Tabs>
      </main>
      <footer>
        <span>{t.footer}</span>
        <Link href={INCIDENT_REFERENCES.bugzillaMain} target="_blank" rel="noopener">
          {t.sources.main}
        </Link>
        <Link href={INCIDENT_REFERENCES.bugzillaDelayed} target="_blank" rel="noopener">
          {t.sources.delayed}
        </Link>
      </footer>
    </>
  )
}
