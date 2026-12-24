import { ChevronDown, ExternalLink } from "lucide-react"
import { Button, Disclosure, DisclosurePanel, Link } from "react-aria-components"
import type { CheckResultItem } from "../core/checker.ts"
import { INCIDENT_REFERENCES, type AffectedBrand } from "../core/revocation-rules.ts"
import type { Messages } from "../i18n.ts"
import { CUTOFF_LABELS, formatJst, formatUtc, shortHash } from "./format.ts"
import { Terminal } from "./shared.tsx"

const VENDOR_LINKS: Record<AffectedBrand, string> = {
  JPRS: INCIDENT_REFERENCES.jprsNotice,
  SECOM: INCIDENT_REFERENCES.secomTrust,
  "NII UPKI": INCIDENT_REFERENCES.niiUpki,
}
const ALL_BRANDS: AffectedBrand[] = ["JPRS", "SECOM", "NII UPKI"]

function UrlList({ urls, none }: { urls: string[]; none: string }) {
  if (urls.length === 0) return <>{none}</>
  return (
    <>
      {urls.map((url) => (
        <span key={url} className="mono url-line">
          {url}
        </span>
      ))}
    </>
  )
}

export function ResultRow({
  item,
  t,
  expanded,
  onExpandedChange,
}: {
  item: CheckResultItem
  t: Messages
  expanded: boolean
  onExpandedChange: (expanded: boolean) => void
}) {
  const cert = item.certificate
  const isHash = item.kind === "sha256"
  const title = isHash ? shortHash(item.input) : item.input
  const sha256 = cert?.sha256 ?? (isHash ? item.input : null)
  const needsAction = item.status === "affected" || item.status === "warning"
  const remediationBrands = needsAction
    ? item.matchedBrand
      ? [item.matchedBrand]
      : ALL_BRANDS
    : []
  let secondary = item.errorMessage ?? ""
  if (cert) secondary = cert.issuerCn || cert.issuerO || cert.issuerFull
  else if (!secondary && isHash) {
    secondary = item.inOfficialList ? t.check.kindSha256 : t.check.kindSha256NotListed
  } else if (!secondary && item.kind === "pem") secondary = t.check.kindPem
  return (
    <Disclosure
      className="result"
      data-status={item.status}
      isExpanded={expanded}
      onExpandedChange={onExpandedChange}
    >
      <div
        className="result-row"
        onClick={(event) => {
          if (
            event.target instanceof Element &&
            !event.target.closest("a,button") &&
            !getSelection()?.toString()
          )
            onExpandedChange(!expanded)
        }}
      >
        <span className="pill" data-status={item.status}>
          {t.status[item.status]}
        </span>
        <span className="result-id">
          <span className="result-title">
            <Button
              slot="trigger"
              className={isHash ? "result-trigger mono" : "result-trigger"}
              aria-label={t.check.details(item.input)}
            >
              {title}
            </Button>
            {item.inOfficialList && (
              <span className="badge badge-official" title={t.check.officialBadgeTitle}>
                {t.check.officialBadge}
              </span>
            )}
          </span>
          <span className="result-sub">
            <span className="result-issuer" title={secondary}>
              {secondary}
            </span>
            {item.matchedBrand && <span className="chip">{item.matchedBrand}</span>}
            {item.matchedCertType === "S/MIME" && <span className="chip">S/MIME</span>}
            {item.isCdnEdgeIssuer && <span className="chip chip-muted">{t.check.cdnEdge}</span>}
            {item.ctError && (
              <span className="chip chip-muted" title={item.ctError}>
                {t.check.ctUnverifiedBadge}
              </span>
            )}
            {item.kind === "pem" && (
              <span className="chip chip-muted" title={t.check.kindPem}>
                PEM
              </span>
            )}
          </span>
        </span>
        <span className="result-date">
          {cert ? (
            <>
              <time dateTime={cert.notBefore}>{formatJst(cert.notBefore)}</time>
              <span>{formatUtc(cert.notBefore)}</span>
            </>
          ) : (
            <span>{t.detail.none}</span>
          )}
        </span>
        <ChevronDown className="chevron" size={16} aria-hidden="true" />
      </div>
      <DisclosurePanel className="result-panel">
        <div className="verdict" data-status={item.status}>
          <p>{t.reason[item.reason](CUTOFF_LABELS, item.matchedCertType)}</p>
          {item.errorMessage && (
            <p className="verdict-error">
              <span>{t.detail.error}</span>
              <code className="mono">{item.errorMessage}</code>
            </p>
          )}
          {item.ctError && (
            <p className="verdict-error">
              <span>{t.detail.ctUnverified(item.ctError)}</span>
            </p>
          )}
          {item.isCdnEdgeIssuer && item.status === "safe" && <p>{t.cdnEdgeNote}</p>}
          {remediationBrands.length > 0 && (
            <p className="verdict-links">
              <span>{t.detail.remediation}</span>
              {remediationBrands.map((brand) => (
                <Link key={brand} href={VENDOR_LINKS[brand]} target="_blank" rel="noopener">
                  {t.detail.remediationFor(brand)}
                  <ExternalLink size={11} aria-hidden="true" />
                </Link>
              ))}
            </p>
          )}
        </div>
        {(cert || sha256) && (
          <dl className="facts">
            {cert && (
              <>
                <dt>{t.detail.subject}</dt>
                <dd>{cert.subjectCn || t.detail.none}</dd>
                <dt>{t.detail.issuer}</dt>
                <dd>{cert.issuerFull || cert.issuerCn || t.detail.none}</dd>
                <dt>{t.detail.sans}</dt>
                <dd className="sans">
                  {cert.sanDnsNames.length > 0
                    ? cert.sanDnsNames.map((name) => (
                        <span key={name} className="mono">
                          {name}
                        </span>
                      ))
                    : t.detail.none}
                </dd>
                <dt>{t.detail.serial}</dt>
                <dd className="mono">{cert.serialNumberHex}</dd>
              </>
            )}
            {sha256 && (
              <>
                <dt>{t.detail.sha256}</dt>
                <dd>
                  <Link
                    className="mono hash-link"
                    href={`https://crt.sh/?sha256=${sha256}`}
                    target="_blank"
                    rel="noopener"
                  >
                    {sha256}
                    <ExternalLink size={11} aria-hidden="true" />
                  </Link>
                </dd>
              </>
            )}
            {cert && (
              <>
                <dt>{t.detail.notBefore}</dt>
                <dd>
                  {formatJst(cert.notBefore)}
                  <span className="dim">{formatUtc(cert.notBefore)}</span>
                </dd>
                <dt>{t.detail.notAfter}</dt>
                <dd>
                  {formatJst(cert.notAfter)}
                  <span className="dim">{formatUtc(cert.notAfter)}</span>
                </dd>
                <dt>{t.detail.signature}</dt>
                <dd>{cert.signatureAlgorithm || t.detail.none}</dd>
                <dt>{t.detail.ocsp}</dt>
                <dd>
                  <UrlList urls={cert.ocspUrls} none={t.detail.none} />
                </dd>
                <dt>{t.detail.crl}</dt>
                <dd>
                  <UrlList urls={cert.crlUrls} none={t.detail.none} />
                </dd>
              </>
            )}
          </dl>
        )}
        {item.ctAffectedHits.length > 0 && (
          <div className="ct-hits">
            <h3>{t.detail.ctHits}</h3>
            <div className="table-scroll" data-scroll-x="">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>crt.sh</th>
                    <th>{t.detail.ctIssuer}</th>
                    <th>{t.detail.notBefore}</th>
                    <th>{t.detail.notAfter}</th>
                    <th>{t.detail.ctSerial}</th>
                  </tr>
                </thead>
                <tbody>
                  {item.ctAffectedHits.map((hit) => (
                    <tr key={hit.crtShId}>
                      <td>
                        <Link
                          className="text-link"
                          href={`https://crt.sh/?id=${hit.crtShId}`}
                          target="_blank"
                          rel="noopener"
                        >
                          {hit.crtShId}
                        </Link>
                      </td>
                      <td>{hit.issuerName}</td>
                      <td>{formatJst(hit.notBefore)}</td>
                      <td>{formatJst(hit.notAfter)}</td>
                      <td className="mono">{hit.serialNumber}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
        {item.opensslCommand && (
          <Terminal
            title={t.detail.opensslTitle}
            code={item.opensslCommand}
            copyLabel={t.detail.copy}
            copiedLabel={t.check.copied}
            wrap
          />
        )}
      </DisclosurePanel>
    </Disclosure>
  )
}
