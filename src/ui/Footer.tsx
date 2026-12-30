import type { ReactNode } from "react"
import { ArrowUpRight, BookOpen, Briefcase, GitPullRequest, LayoutGrid } from "lucide-react"
import { Link } from "react-aria-components"
import authorIcon from "../assets/icon.jpg"
import { INCIDENT_REFERENCES } from "../core/revocation-rules.ts"
import type { Messages } from "../i18n.ts"
import { GithubIcon } from "./shared.tsx"

function XIcon({ size = 14 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
      <path d="M17.75 3h3.07l-6.7 7.66L22 21h-6.17l-4.83-6.32L5.47 21H2.4l7.17-8.2L2 3h6.33l4.37 5.77L17.75 3Zm-1.08 16.17h1.7L7.4 4.74H5.58l11.09 14.43Z" />
    </svg>
  )
}

type ExternalLink = {
  href: string
  label: string
  icon?: ReactNode
  primary?: boolean
}

export function Footer({ t }: { t: Messages }) {
  const a = t.author
  const activities: ExternalLink[] = [
    {
      href: "https://s.conao3.com/",
      label: a.links.blog,
      icon: <BookOpen size={14} aria-hidden="true" />,
      primary: true,
    },
    {
      href: a.portfolioHref,
      label: a.links.portfolio,
      icon: <Briefcase size={14} aria-hidden="true" />,
      primary: true,
    },
    {
      href: "https://s.conao3.com/sites/",
      label: a.links.tools,
      icon: <LayoutGrid size={14} aria-hidden="true" />,
    },
    {
      href: a.contributionsHref,
      label: a.links.contributions,
      icon: <GitPullRequest size={14} aria-hidden="true" />,
    },
    { href: "https://github.com/conao3", label: a.links.github, icon: <GithubIcon size={14} /> },
    { href: "https://x.com/conao_3", label: a.links.x, icon: <XIcon size={13} /> },
  ]
  const sources: ExternalLink[] = [
    { href: INCIDENT_REFERENCES.bugzillaMain, label: t.sources.main },
    { href: INCIDENT_REFERENCES.bugzillaDelayed, label: t.sources.delayed },
    { href: t.privacyHref, label: t.privacyLabel },
    { href: "https://github.com/conao3/ts-jprs-secom-revoke", label: t.sourceLicense },
  ]

  return (
    <footer>
      <div className="footer-inner">
        <div className="footer-grid">
          <section className="footer-author">
            <div className="footer-profile">
              <img
                className="footer-avatar"
                src={authorIcon}
                alt="conao3"
                width={40}
                height={40}
                loading="lazy"
              />
              <div>
                <p className="footer-name">{a.name}</p>
                <p className="footer-bio">{a.bio}</p>
              </div>
            </div>
            <nav className="footer-links" aria-label={a.linksLabel}>
              {activities.map((link) => (
                <Link
                  key={link.href}
                  className={link.primary ? "footer-link footer-link-primary" : "footer-link"}
                  href={link.href}
                  target="_blank"
                  rel="noopener"
                >
                  {link.icon}
                  {link.label}
                </Link>
              ))}
            </nav>
          </section>
          <div className="footer-resources">
            <section>
              <Link className="footer-writeup" href={a.writeupHref} target="_blank" rel="noopener">
                {a.writeupTitle}
                <ArrowUpRight size={16} aria-hidden="true" />
              </Link>
              <p className="footer-writeup-summary">{a.writeupSummary}</p>
            </section>
            <section>
              <ul className="footer-sources">
                {sources.map((link) => (
                  <li key={link.href}>
                    <Link href={link.href} target="_blank" rel="noopener">
                      {link.label}
                    </Link>
                  </li>
                ))}
              </ul>
            </section>
          </div>
        </div>
      </div>
    </footer>
  )
}
