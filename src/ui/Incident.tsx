import { ExternalLink } from "lucide-react"
import { Link } from "react-aria-components"
import { AFFECTED_ISSUING_CAS, INCIDENT_REFERENCES } from "../core/revocation-rules.ts"
import type { Messages, TimelineSource } from "../i18n.ts"
import { CUTOFF_LABELS } from "./format.ts"

const SOURCE_URLS: Record<TimelineSource, string> = {
  main: INCIDENT_REFERENCES.bugzillaMain,
  tlsZip: INCIDENT_REFERENCES.bugzillaTlsZip,
  delayed: INCIDENT_REFERENCES.bugzillaDelayed,
  secom: INCIDENT_REFERENCES.secomTrust,
  nii: INCIDENT_REFERENCES.niiUpki,
  jprs: INCIDENT_REFERENCES.jprsNotice,
}

export function Incident({ t }: { t: Messages }) {
  return (
    <div className="incident">
      <section>
        <div className="intro">
          <h1>{t.incident.casHeading}</h1>
          <p>{t.incident.casLead}</p>
        </div>
        <div className="table-card table-scroll" data-scroll-x="">
          <table className="data-table ca-table">
            <thead>
              <tr>
                <th>{t.incident.colCa}</th>
                <th>{t.incident.colBrand}</th>
                <th>{t.incident.colType}</th>
                <th>{t.incident.colCutoff}</th>
              </tr>
            </thead>
            <tbody>
              {AFFECTED_ISSUING_CAS.map((ca) => (
                <tr key={ca.cn}>
                  <td className="ca-name">{ca.cn}</td>
                  <td>
                    <span className="chip">{ca.brand}</span>
                  </td>
                  <td>{ca.certType}</td>
                  <td>
                    {t.incident.cutoffBefore(
                      ca.certType === "S/MIME" ? CUTOFF_LABELS.smime : CUTOFF_LABELS.tls,
                    )}
                    {ca.brand === "JPRS" && (
                      <span className="dim">{t.incident.jprsConservative(CUTOFF_LABELS.jprs)}</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
      <section>
        <h2>{t.incident.timelineHeading}</h2>
        <div className="table-card table-scroll" data-scroll-x="">
          <table className="data-table timeline-table">
            <thead>
              <tr>
                <th>{t.incident.colDate}</th>
                <th>{t.incident.colEvent}</th>
                <th>{t.incident.colSource}</th>
              </tr>
            </thead>
            <tbody>
              {t.incident.timeline.map((entry) => (
                <tr key={entry.date}>
                  <td className="nowrap">{entry.date}</td>
                  <td>{entry.event}</td>
                  <td>
                    <div className="source-links">
                      {entry.sources.map((source) => (
                        <Link
                          key={source}
                          className="text-link"
                          href={SOURCE_URLS[source]}
                          target="_blank"
                          rel="noopener"
                        >
                          {t.sources[source]}
                          <ExternalLink size={11} aria-hidden="true" />
                        </Link>
                      ))}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  )
}
