import type { ReactNode } from "react"
import { ArrowUpRight, BookOpen, Briefcase, GitPullRequest, LayoutGrid } from "lucide-react"
import { Link } from "react-aria-components"
import type { Messages } from "../i18n.ts"
import { GithubIcon } from "./shared.tsx"

function XIcon({ size = 14 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
      <path d="M17.75 3h3.07l-6.7 7.66L22 21h-6.17l-4.83-6.32L5.47 21H2.4l7.17-8.2L2 3h6.33l4.37 5.77L17.75 3Zm-1.08 16.17h1.7L7.4 4.74H5.58l11.09 14.43Z" />
    </svg>
  )
}

type AuthorLink = {
  href: string
  label: string
  icon: ReactNode
  primary?: boolean
}

export function AuthorCard({ t }: { t: Messages }) {
  const a = t.author
  const links: AuthorLink[] = [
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

  return (
    <section className="author-card" aria-labelledby="author-name">
      <Link className="author-writeup" href={a.writeupHref} target="_blank" rel="noopener">
        <span>
          <span className="author-eyebrow">{a.writeupEyebrow}</span>
          <span className="author-writeup-title">{a.writeupTitle}</span>
          <span className="author-writeup-summary">{a.writeupSummary}</span>
        </span>
        <span className="author-cta">
          {a.writeupCta}
          <ArrowUpRight size={16} aria-hidden="true" />
        </span>
      </Link>
      <div className="author-profile">
        <img
          className="author-avatar"
          src="/icon.jpg"
          alt="conao3"
          width={48}
          height={48}
          loading="lazy"
        />
        <div>
          <h2 className="author-name" id="author-name">
            {a.name}
          </h2>
          <p className="author-bio">{a.bio}</p>
        </div>
        <nav className="author-links" aria-label={a.linksLabel}>
          {links.map((link) => (
            <Link
              key={link.href}
              className={link.primary ? "author-link author-link-primary" : "author-link"}
              href={link.href}
              target="_blank"
              rel="noopener"
            >
              {link.icon}
              {link.label}
            </Link>
          ))}
        </nav>
      </div>
    </section>
  )
}
