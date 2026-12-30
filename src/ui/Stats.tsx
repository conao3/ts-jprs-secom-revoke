import { useId, type CSSProperties, type ReactNode } from "react"
import { ExternalLink } from "lucide-react"
import { Link } from "react-aria-components"
import { AFFECTED_ISSUING_CAS, INCIDENT_REFERENCES } from "../core/revocation-rules.ts"
import {
  affectedRate,
  buildDateSlots,
  formatDelta,
  REVOCATION_DATE_JST,
  sumForwardGroups,
  SURVEY_FIRST_DATE,
  SURVEY_MIN_END_DATE,
  type BrandKey,
  type CombinedCategoryKey,
  type ForwardGroupKey,
  type SurveyDataset,
  type SurveySnapshot,
} from "../core/survey.ts"
import surveyJson from "../data/survey-snapshots.json"
import type {
  Messages,
  StatsGroupKey,
  StatsMessages,
  StatsRowKey,
  StatsSourceKey,
} from "../i18n.ts"
import { REPOSITORY_URL } from "../seo.ts"

const DATASET: SurveyDataset = surveyJson

const SNAPSHOT_URL = `${REPOSITORY_URL}/blob/master/src/data/survey-snapshots.json`

const SOURCE_URLS: Record<StatsSourceKey, string> = {
  jpx: "https://www.jpx.co.jp/markets/statistics-equities/misc/01.html",
  edinet: "https://disclosure2.edinet-fsa.go.jp/",
  wikidata: "https://www.wikidata.org/",
  localgovjp: "https://github.com/code4fukui/localgovjp",
  activetk: "https://dcc.activetk.jp/",
  crtsh: "https://crt.sh/",
  tlsZip: INCIDENT_REFERENCES.bugzillaTlsZip,
}

const SOURCE_ORDER: readonly StatsSourceKey[] = [
  "jpx",
  "edinet",
  "wikidata",
  "localgovjp",
  "activetk",
  "crtsh",
  "tlsZip",
]

const BRAND_ORDER: readonly BrandKey[] = ["NII UPKI", "JPRS", "SECOM"]

const CA_BRAND = new Map<string, string>(AFFECTED_ISSUING_CAS.map((ca) => [ca.cn, ca.brand]))

const LISTED_KEYS = ["tse_prime", "tse_standard", "tse_growth"] as const

const COMBINED_KEYS: readonly CombinedCategoryKey[] = [
  "listed",
  "group",
  "public_gov",
  "public_local",
  "public_univ",
  "ov_other",
]

function fmt(value: number): string {
  return value.toLocaleString("en-US")
}

function percent(numerator: number, denominator: number, digits = 1): string {
  if (denominator <= 0) return `${(0).toFixed(digits)}%`
  return `${((numerator / denominator) * 100).toFixed(digits)}%`
}

function pos(value: number): string {
  return `${value.toFixed(2)}%`
}

function shortDate(date: string): string {
  return date.slice(5)
}

function useDomId(): string {
  return useId().replace(/[^A-Za-z0-9_-]/g, "")
}

function niceCeil(value: number): number {
  if (value <= 0) return 1
  const magnitude = 10 ** Math.floor(Math.log10(value))
  const scaled = value / magnitude
  const step = [1, 2, 2.5, 5, 10].find((candidate) => scaled <= candidate) ?? 10
  return step * magnitude
}

type FigureIds = { caption: string; summary: string }

function useFigureIds(): FigureIds {
  const base = useDomId()
  return { caption: `${base}-caption`, summary: `${base}-summary` }
}

function ChartFigure({
  ids,
  caption,
  summary,
  className,
  children,
}: {
  ids: FigureIds
  caption: string
  summary: string
  className?: string
  children: ReactNode
}) {
  return (
    <figure className={`st-figure${className ? ` ${className}` : ""}`}>
      <figcaption id={ids.caption}>{caption}</figcaption>
      <span id={ids.summary} className="sr-only">
        {summary}
      </span>
      {children}
    </figure>
  )
}

function StatusTiles({ s, dataset }: { s: StatsMessages; dataset: SurveyDataset }) {
  const snapshots = dataset.snapshots
  const latest = snapshots.at(-1)
  const previous = snapshots.length >= 2 ? snapshots.at(-2) : undefined
  if (!latest) return null
  const { totals } = latest
  const needing = totals.affected + totals.reissuedAfterRemediation + totals.error
  const delta = previous ? formatDelta(totals.affected, previous.totals.affected) : null
  const reissuedDelta = previous
    ? formatDelta(totals.reissuedAfterRemediation, previous.totals.reissuedAfterRemediation)
    : null
  return (
    <div className="table-card st-tiles" role="list" aria-label={s.tiles.label}>
      <div className="st-tile" role="listitem">
        <span className="st-tile-label">{s.tiles.affected}</span>
        <strong className="st-tile-value" data-tone="err">
          {fmt(totals.affected)}
          <span className="st-tile-pct">({percent(totals.affected, needing)})</span>
        </strong>
        <span className="st-tile-sub">{s.tiles.affectedSub(fmt(needing))}</span>
      </div>
      <div className="st-tile" role="listitem">
        <span className="st-tile-label">{s.tiles.reissued}</span>
        <strong className="st-tile-value" data-tone="ok">
          {fmt(totals.reissuedAfterRemediation)}
          <span className="st-tile-pct">({percent(totals.reissuedAfterRemediation, needing)})</span>
        </strong>
        <span className="st-tile-sub">{s.tiles.reissuedSub(fmt(needing))}</span>
      </div>
      <div className="st-tile" role="listitem">
        <span className="st-tile-label">{s.tiles.delta}</span>
        {previous && delta !== null ? (
          <>
            <strong className="st-tile-value">{delta}</strong>
            <span className="st-tile-sub">{s.tiles.deltaSub(previous.dateJst, reissuedDelta)}</span>
          </>
        ) : (
          <strong className="st-tile-value" data-tone="muted">
            {s.tiles.deltaFirst}
          </strong>
        )}
      </div>
      <div className="st-tile" role="listitem">
        <span className="st-tile-label">{s.tiles.publicHosts}</span>
        <strong className="st-tile-value">{fmt(totals.monitored)}</strong>
        <span className="st-tile-sub">{s.tiles.publicHostsSub(fmt(totals.resolvedSkipped))}</span>
      </div>
    </div>
  )
}

function CompositionBar({ s, latest }: { s: StatsMessages; latest: SurveySnapshot }) {
  const ids = useFigureIds()
  const { totals } = latest
  const unaffected = totals.safe - totals.reissuedAfterRemediation
  const segments = [
    { key: "affected", value: totals.affected, className: "st-fill-err" },
    { key: "reissued", value: totals.reissuedAfterRemediation, className: "st-fill-ok" },
    ...(totals.error > 0
      ? [{ key: "unreachable", value: totals.error, className: "st-fill-unreach" } as const]
      : []),
    { key: "unaffected", value: unaffected, className: "st-fill-neutral" },
  ] as const
  const sum = segments.reduce((acc, segment) => acc + segment.value, 0)
  let cursor = 0
  const placed = segments.map((segment) => {
    const x = sum > 0 ? (cursor / sum) * 100 : 0
    const width = sum > 0 ? (segment.value / sum) * 100 : 0
    cursor += segment.value
    return { ...segment, x, width }
  })
  const gaps = placed.slice(1).map((segment) => ({
    x: segment.x,
    width: 2,
  }))
  return (
    <ChartFigure
      ids={ids}
      caption={s.compositionCaption}
      summary={s.compositionSummary(
        fmt(totals.affected),
        fmt(totals.reissuedAfterRemediation),
        totals.error > 0 ? fmt(totals.error) : null,
        fmt(unaffected),
      )}
    >
      <div className="st-bar" role="img" aria-labelledby={`${ids.caption} ${ids.summary}`}>
        <svg width="100%" height="14" aria-hidden="true" focusable="false">
          {placed.map((segment) => (
            <rect
              key={segment.key}
              className={`st-seg ${segment.className}`}
              x={pos(segment.x)}
              y="0"
              width={pos(segment.width)}
              height="14"
            />
          ))}
          {gaps.map((gap) => (
            <line
              key={gap.x}
              className="st-gap"
              x1={pos(gap.x)}
              x2={pos(gap.x)}
              y1="0"
              y2="14"
              strokeWidth={gap.width}
            />
          ))}
        </svg>
      </div>
      <ul className="st-legend">
        {placed.map((segment) => (
          <li key={segment.key}>
            <span className={`st-swatch ${segment.className}`} data-kind={segment.key} />
            {s.segments[segment.key]}
            <span className="mono">{fmt(segment.value)}</span>
          </li>
        ))}
      </ul>
      {totals.warning > 0 && <p className="hint">{s.warningNote(fmt(totals.warning))}</p>}
    </ChartFigure>
  )
}

function BrandProgress({ s, latest }: { s: StatsMessages; latest: SurveySnapshot }) {
  const ids = useFigureIds()
  const rows = BRAND_ORDER.map((brand) => {
    const { affected, reissued, error } = latest.brands[brand]
    const total = affected + reissued + error
    const share = total > 0 ? (reissued / total) * 100 : 0
    const affectedShare = total > 0 ? (affected / total) * 100 : 0
    const errorShare = total > 0 ? (error / total) * 100 : 0
    return { brand, affected, reissued, error, total, share, affectedShare, errorShare }
  })
  return (
    <ChartFigure
      ids={ids}
      caption={s.brandCaption}
      summary={rows
        .map((row) =>
          s.brandSummary(row.brand, fmt(row.reissued), fmt(row.total), `${row.share.toFixed(1)}%`),
        )
        .join("; ")}
    >
      <div className="st-brand-rows" role="img" aria-labelledby={`${ids.caption} ${ids.summary}`}>
        {rows.map((row) => (
          <div key={row.brand} className="st-brand-row">
            <span className="chip">{row.brand}</span>
            <div className="st-bar st-bar-thin">
              <svg width="100%" height="10" aria-hidden="true" focusable="false">
                <rect
                  className="st-seg st-fill-ok"
                  x="0"
                  y="0"
                  width={pos(row.share)}
                  height="10"
                />
                <rect
                  className="st-seg st-fill-err"
                  x={pos(row.share)}
                  y="0"
                  width={pos(row.affectedShare)}
                  height="10"
                />
                {row.error > 0 && (
                  <rect
                    className="st-seg st-fill-unreach"
                    x={pos(row.share + row.affectedShare)}
                    y="0"
                    width={pos(row.errorShare)}
                    height="10"
                  />
                )}
                <line
                  className="st-gap"
                  x1={pos(row.share)}
                  x2={pos(row.share)}
                  y1="0"
                  y2="10"
                  strokeWidth={2}
                />
                {row.error > 0 && (
                  <line
                    className="st-gap"
                    x1={pos(row.share + row.affectedShare)}
                    x2={pos(row.share + row.affectedShare)}
                    y1="0"
                    y2="10"
                    strokeWidth={2}
                  />
                )}
              </svg>
            </div>
            <span className="st-brand-value">
              <span className="st-muted">{s.brandReissued(fmt(row.reissued), fmt(row.total))}</span>
              <strong className="mono">{row.share.toFixed(1)}%</strong>
            </span>
          </div>
        ))}
      </div>
    </ChartFigure>
  )
}

const TS_HEIGHT = 168
const TS_TOP = 22
const TS_POLYLINE_THRESHOLD = 45

function DailyChart({ s, dataset }: { s: StatsMessages; dataset: SurveyDataset }) {
  const ids = useFigureIds()
  const hatchId = `${useDomId()}-served`
  const snapshots = dataset.snapshots
  const latest = snapshots.at(-1)
  const slots = buildDateSlots(SURVEY_FIRST_DATE, SURVEY_MIN_END_DATE, latest?.dateJst ?? null)
  const byDate = new Map(snapshots.map((snapshot) => [snapshot.dateJst, snapshot]))
  const slotWidth = 100 / slots.length
  const barWidth = slotWidth * 0.56
  const maxTotal = Math.max(
    0,
    ...snapshots.map(
      (snap) => snap.totals.affected + snap.totals.reissuedAfterRemediation + snap.totals.error,
    ),
  )
  const hasUnreachable = snapshots.some((snap) => snap.totals.error > 0)
  const yMax = niceCeil(maxTotal)
  const plotHeight = TS_HEIGHT - TS_TOP
  const baseline = TS_HEIGHT
  const scale = (value: number) => (value / yMax) * plotHeight
  const deadlineIndex = slots.indexOf(REVOCATION_DATE_JST)
  const deadlineX = deadlineIndex >= 0 ? deadlineIndex * slotWidth : null
  const usePolyline = slots.length > TS_POLYLINE_THRESHOLD
  const latestIndex = latest ? slots.indexOf(latest.dateJst) : -1
  const center = (index: number) => index * slotWidth + slotWidth / 2

  const columns = slots.flatMap((date, index) => {
    const snap = byDate.get(date)
    if (!snap) return []
    const affectedHeight = scale(snap.totals.affected)
    const reissuedHeight = scale(snap.totals.reissuedAfterRemediation)
    const errorHeight = scale(snap.totals.error)
    return [
      {
        date,
        index,
        affectedHeight,
        reissuedHeight,
        errorHeight,
        served: date >= REVOCATION_DATE_JST,
        x: index * slotWidth + (slotWidth - barWidth) / 2,
      },
    ]
  })

  const labelIndexes: number[] = []
  for (const candidate of [latestIndex, deadlineIndex, 0]) {
    if (candidate < 0) continue
    if (labelIndexes.some((existing) => Math.abs(existing - candidate) * slotWidth < 9)) continue
    labelIndexes.push(candidate)
  }
  labelIndexes.sort((a, b) => a - b)

  const latestColumn = columns.find((column) => column.index === latestIndex)
  const latestTop = latestColumn
    ? baseline -
      latestColumn.affectedHeight -
      (latestColumn.reissuedHeight > 0 ? latestColumn.reissuedHeight + 2 : 0) -
      (latestColumn.errorHeight > 0 ? latestColumn.errorHeight + 2 : 0)
    : baseline

  const polyPoints = (pick: (snap: SurveySnapshot) => number) =>
    slots
      .flatMap((date, index) => {
        const snap = byDate.get(date)
        return snap
          ? [`${(index + 0.5).toFixed(2)},${(baseline - scale(pick(snap))).toFixed(2)}`]
          : []
      })
      .join(" ")

  return (
    <ChartFigure
      ids={ids}
      caption={s.dailyCaption}
      summary={
        latest
          ? s.dailySummary(
              latest.dateJst,
              fmt(latest.totals.affected),
              fmt(latest.totals.reissuedAfterRemediation),
              latest.totals.error > 0 ? fmt(latest.totals.error) : null,
            )
          : ""
      }
    >
      <ul className="st-legend st-legend-top">
        <li>
          <span className="st-swatch st-fill-err" />
          {s.dailyLegendAffected}
        </li>
        <li>
          <span className="st-swatch st-fill-ok" />
          {s.dailyLegendReissued}
        </li>
        {hasUnreachable && (
          <li>
            <span className="st-swatch st-fill-unreach" />
            {s.dailyLegendUnreachable}
          </li>
        )}
        <li>
          <span className="st-swatch st-fill-err st-swatch-hatch" />
          {s.dailyLegendServed}
        </li>
      </ul>
      <div className="st-ts" role="img" aria-labelledby={`${ids.caption} ${ids.summary}`}>
        <div className="st-ts-top" aria-hidden="true">
          {deadlineX !== null && (
            <span className="st-ts-deadline" style={{ left: pos(deadlineX) }}>
              {s.deadlineLabel}
            </span>
          )}
        </div>
        <div className="st-ts-plot">
          <svg width="100%" height={TS_HEIGHT} aria-hidden="true" focusable="false">
            <defs>
              <pattern
                id={hatchId}
                width="5"
                height="5"
                patternUnits="userSpaceOnUse"
                patternTransform="rotate(45)"
              >
                <line x1="0" y1="0" x2="0" y2="5" className="st-hatch-surface" />
              </pattern>
            </defs>
            {deadlineX !== null && (
              <rect
                className="st-fill-errbg"
                x={pos(deadlineX)}
                y="0"
                width={pos(100 - deadlineX)}
                height={TS_HEIGHT}
              />
            )}
            <line className="st-gridline" x1="0" x2="100%" y1={TS_TOP + 0.5} y2={TS_TOP + 0.5} />
            {usePolyline ? (
              <svg
                width="100%"
                height={TS_HEIGHT}
                viewBox={`0 0 ${slots.length} ${TS_HEIGHT}`}
                preserveAspectRatio="none"
              >
                <polyline
                  className="st-line st-stroke-err"
                  points={polyPoints((snap) => snap.totals.affected)}
                  vectorEffect="non-scaling-stroke"
                />
                <polyline
                  className="st-line st-stroke-ok"
                  points={polyPoints((snap) => snap.totals.reissuedAfterRemediation)}
                  vectorEffect="non-scaling-stroke"
                />
                {hasUnreachable && (
                  <polyline
                    className="st-line st-stroke-unreach"
                    points={polyPoints((snap) => snap.totals.error)}
                    vectorEffect="non-scaling-stroke"
                  />
                )}
              </svg>
            ) : (
              slots.map((date, index) => {
                const column = columns.find((entry) => entry.index === index)
                const x = index * slotWidth + (slotWidth - barWidth) / 2
                if (!column) {
                  return (
                    <rect
                      key={date}
                      className="st-tick"
                      x={pos(x)}
                      y={baseline - 2}
                      width={pos(barWidth)}
                      height="2"
                    />
                  )
                }
                const affectedY = baseline - column.affectedHeight
                const reissuedY =
                  column.reissuedHeight > 0 ? affectedY - 2 - column.reissuedHeight : affectedY
                return (
                  <g key={date}>
                    <rect
                      className="st-seg st-fill-err"
                      x={pos(x)}
                      y={affectedY.toFixed(2)}
                      width={pos(barWidth)}
                      height={column.affectedHeight.toFixed(2)}
                    />
                    {column.served && (
                      <rect
                        x={pos(x)}
                        y={affectedY.toFixed(2)}
                        width={pos(barWidth)}
                        height={column.affectedHeight.toFixed(2)}
                        fill={`url(#${hatchId})`}
                      />
                    )}
                    {column.reissuedHeight > 0 && (
                      <rect
                        className="st-seg st-fill-ok"
                        x={pos(x)}
                        y={reissuedY.toFixed(2)}
                        width={pos(barWidth)}
                        height={column.reissuedHeight.toFixed(2)}
                      />
                    )}
                    {column.errorHeight > 0 && (
                      <rect
                        className="st-seg st-fill-unreach"
                        x={pos(x)}
                        y={(reissuedY - 2 - column.errorHeight).toFixed(2)}
                        width={pos(barWidth)}
                        height={column.errorHeight.toFixed(2)}
                      />
                    )}
                  </g>
                )
              })
            )}
            {deadlineX !== null && (
              <line
                className="st-deadline"
                x1={pos(deadlineX)}
                x2={pos(deadlineX)}
                y1="0"
                y2={TS_HEIGHT}
              />
            )}
            <line
              className="st-baseline"
              x1="0"
              x2="100%"
              y1={baseline - 0.5}
              y2={baseline - 0.5}
            />
          </svg>
          <span className="st-ts-scale" style={{ top: `${TS_TOP - 16}px` }} aria-hidden="true">
            {fmt(yMax)}
          </span>
          {latest &&
            latestIndex >= 0 &&
            (() => {
              const latestX = center(latestIndex)
              const align = latestX < 15 ? "start" : latestX > 85 ? "end" : "center"
              const style: CSSProperties =
                align === "start"
                  ? { left: "0", top: `${(latestTop - 18).toFixed(2)}px` }
                  : align === "end"
                    ? { right: "0", top: `${(latestTop - 18).toFixed(2)}px` }
                    : { left: pos(latestX), top: `${(latestTop - 18).toFixed(2)}px` }
              return (
                <span className="st-ts-count" data-align={align} style={style} aria-hidden="true">
                  <span className="st-ts-count-label">{s.dailyLatestAffected}</span>
                  {fmt(latest.totals.affected)}
                </span>
              )
            })()}
        </div>
        <div className="st-ts-dates" aria-hidden="true">
          {labelIndexes.map((index) => (
            <span key={index} style={{ left: pos(center(index)) }}>
              {shortDate(slots[index] ?? "")}
            </span>
          ))}
        </div>
      </div>
      {snapshots.length < 2 && <p className="hint">{s.dailyNoteFirst}</p>}
      {snapshots.map(
        (snap) =>
          snap.filledFrom && (
            <p key={snap.dateJst} className="hint">
              {s.dailyNoteFilled(snap.dateJst, snap.filledFrom)}
            </p>
          ),
      )}
      <details className="st-details">
        <summary>{s.showTable}</summary>
        <div className="table-card table-scroll" data-scroll-x="">
          <table className="data-table">
            <thead>
              <tr>
                <th>{s.colDate}</th>
                <th className="num">{s.colAffected}</th>
                <th className="num">{s.colReissued}</th>
                <th className="num">{s.colUnreachable}</th>
                <th className="num">{s.colRate}</th>
              </tr>
            </thead>
            <tbody>
              {snapshots.map((snap) => (
                <tr key={snap.dateJst}>
                  <td className="nowrap">{snap.dateJst}</td>
                  <td className="num mono">{fmt(snap.totals.affected)}</td>
                  <td className="num mono">{fmt(snap.totals.reissuedAfterRemediation)}</td>
                  <td className="num mono">{fmt(snap.totals.error)}</td>
                  <td className="num mono">
                    {percent(
                      snap.totals.reissuedAfterRemediation,
                      snap.totals.affected +
                        snap.totals.reissuedAfterRemediation +
                        snap.totals.error,
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </details>
    </ChartFigure>
  )
}

type RateRow = {
  key: StatsRowKey
  affected: number
  reachable: number
  strong?: boolean
  note?: string
  extended?: { affected: number; reachable: number; total: number }
}

type RateGroup = { key: StatsGroupKey; rows: RateRow[] }

function byRateDesc(a: RateRow, b: RateRow): number {
  return affectedRate(b) - affectedRate(a)
}

function buildRateGroups(s: StatsMessages, latest: SurveySnapshot): RateGroup[] {
  const { forward } = latest
  const row = (key: ForwardGroupKey): RateRow => ({
    key,
    affected: forward[key].affected,
    reachable: forward[key].reachable,
  })
  const granularity = (key: "prefecture" | "activetk_gov"): RateRow => ({
    ...row(key),
    note:
      forward[key].reachable > 0
        ? s.granularity[key]((100 / forward[key].reachable).toFixed(1))
        : undefined,
  })
  const listedTotal = sumForwardGroups(forward, LISTED_KEYS)
  return [
    {
      key: "listed",
      rows: [
        ...LISTED_KEYS.map(row).toSorted(byRateDesc),
        {
          key: "tse_total",
          affected: listedTotal.affected,
          reachable: listedTotal.reachable,
          strong: true,
          extended: {
            affected: latest.listedImpact.totalAffected,
            reachable: listedTotal.reachable,
            total: latest.listedImpact.totalDomestic,
          },
        },
      ],
    },
    {
      key: "public",
      rows: [
        row("central_gov"),
        granularity("prefecture"),
        row("municipality_other"),
        row("municipality"),
      ].toSorted(byRateDesc),
    },
    { key: "univ", rows: [row("university")] },
    {
      key: "external",
      rows: [
        row("activetk_other"),
        granularity("activetk_gov"),
        row("activetk_pref"),
        row("activetk_muni"),
      ].toSorted(byRateDesc),
    },
  ]
}

function RateChart({ s, latest }: { s: StatsMessages; latest: SurveySnapshot }) {
  const ids = useFigureIds()
  const groups = buildRateGroups(s, latest)
  const allRates = groups.flatMap((group) =>
    group.rows.flatMap((row) => [affectedRate(row), row.extended ? affectedRate(row.extended) : 0]),
  )
  const axisMax = allRates.some((rate) => rate > 30) ? 40 : 30
  const ticks = Array.from({ length: axisMax / 10 + 1 }, (_, index) => index * 10)
  const x = (rate: number) => pos(Math.min(rate, axisMax) * (100 / axisMax))
  const total = groups[0]?.rows.find((row) => row.extended)
  return (
    <ChartFigure
      ids={ids}
      caption={s.ratesCaption}
      summary={`${s.axisLabel} 0% - ${axisMax}%`}
      className="st-rates"
    >
      <div className="st-rate-axis" aria-hidden="true">
        <span />
        <div className="st-rate-ticks">
          {ticks.map((tick) => (
            <span key={tick} style={{ left: x(tick) }}>
              {tick}%
            </span>
          ))}
        </div>
        <span />
      </div>
      {groups.map((group) => (
        <div
          key={group.key}
          className="st-rate-group"
          role="group"
          aria-label={s.groups[group.key]}
        >
          <h3>{s.groups[group.key]}</h3>
          {group.rows.map((row) => {
            const rate = affectedRate(row)
            const extendedRate = row.extended ? affectedRate(row.extended) : null
            return (
              <div key={row.key} className="st-rate-row" data-strong={row.strong ? "" : undefined}>
                <span className="st-rate-label">
                  {s.rows[row.key]}
                  {row.note && <span className="st-rate-note">{row.note}</span>}
                </span>
                <svg
                  className="st-rate-plot"
                  width="100%"
                  height="24"
                  aria-hidden="true"
                  focusable="false"
                >
                  {ticks.map((tick) => (
                    <line
                      key={tick}
                      className="st-gridline"
                      x1={x(tick)}
                      x2={x(tick)}
                      y1="0"
                      y2="24"
                    />
                  ))}
                  <line className="st-stem" x1="0" x2={x(rate)} y1="12" y2="12" />
                  {extendedRate !== null && (
                    <>
                      <line className="st-link" x1={x(rate)} x2={x(extendedRate)} y1="12" y2="12" />
                      <circle className="st-dot-hollow" cx={x(extendedRate)} cy="12" r="4" />
                    </>
                  )}
                  <circle className="st-dot" cx={x(rate)} cy="12" r="4" />
                </svg>
                <span className="st-rate-value">
                  <strong className="mono">{rate.toFixed(2)}%</strong>
                  <span className="mono st-muted">
                    {fmt(row.affected)} / {fmt(row.reachable)}
                  </span>
                  {extendedRate !== null && row.extended && (
                    <span className="mono st-muted">
                      <span className="st-hollow-mark" aria-hidden="true" />
                      {extendedRate.toFixed(2)}%<span className="sr-only"> {s.extendedShort}</span>
                    </span>
                  )}
                </span>
              </div>
            )
          })}
          {group.key === "listed" && total?.extended && (
            <p className="hint st-rate-legend">
              <span className="st-hollow-mark" aria-hidden="true" />
              {s.extendedLegend(
                `${affectedRate(total.extended).toFixed(2)}%`,
                fmt(total.extended.affected),
                fmt(total.extended.reachable),
                fmt(total.extended.total),
              )}
            </p>
          )}
        </div>
      ))}
    </ChartFigure>
  )
}

function WhereTable({ s, latest }: { s: StatsMessages; latest: SurveySnapshot }) {
  const rows = COMBINED_KEYS.map((key) => ({ key, ...latest.combined[key] })).toSorted(
    (a, b) => b.affectedHosts - a.affectedHosts,
  )
  const max = Math.max(1, ...rows.map((row) => row.affectedHosts))
  const top = rows[0]
  return (
    <section>
      <h2>{s.whereHeading}</h2>
      <p className="st-lead">
        {top && top.affectedHosts > 0
          ? s.whereLead(
              s.categories[top.key],
              fmt(top.affectedHosts),
              fmt(top.affectedOrgs),
              top.affectedOrgs > 0 ? (top.affectedHosts / top.affectedOrgs).toFixed(1) : "0",
            )
          : s.whereLeadEmpty}
      </p>
      <div className="table-card table-scroll" data-scroll-x="">
        <table className="data-table st-table">
          <thead>
            <tr>
              <th>{s.colCategory}</th>
              <th className="num">{s.colOrgs}</th>
              <th>{s.colHosts}</th>
              <th className="num">{s.colPerOrg}</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => (
              <tr key={row.key}>
                <td>{s.categories[row.key]}</td>
                <td className="num mono">{fmt(row.affectedOrgs)}</td>
                <td>
                  <InlineBar value={row.affectedHosts} max={max} />
                </td>
                <td className="num mono">
                  {row.affectedOrgs > 0 ? (row.affectedHosts / row.affectedOrgs).toFixed(1) : "0"}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  )
}

function InlineBar({ value, max }: { value: number; max: number }) {
  const style: CSSProperties = { width: pos((value / max) * 100) }
  return (
    <span className="st-inline">
      <span className="mono">{fmt(value)}</span>
      <span className="st-inline-track" aria-hidden="true">
        <span className="st-inline-bar" style={style} />
      </span>
    </span>
  )
}

function CaSection({ s, latest }: { s: StatsMessages; latest: SurveySnapshot }) {
  const ids = useFigureIds()
  const brandTotal = BRAND_ORDER.reduce((acc, brand) => acc + latest.brands[brand].affected, 0)
  const split = BRAND_ORDER.map((brand) => ({
    brand,
    value: latest.brands[brand].affected,
  }))
    .toSorted((a, b) => b.value - a.value)
    .map((entry) => ({
      ...entry,
      share: brandTotal > 0 ? (entry.value / brandTotal) * 100 : 0,
    }))
  let cursor = 0
  const placed = split.map((entry) => {
    const x = cursor
    cursor += entry.share
    return { ...entry, x }
  })
  const cas = latest.affectedByCa.toSorted((a, b) => b.count - a.count)
  const max = Math.max(1, ...cas.map((entry) => entry.count))
  return (
    <section>
      <h2>{s.caHeading}</h2>
      <p className="st-lead">{s.caLead}</p>
      <ChartFigure
        ids={ids}
        caption={s.splitCaption}
        summary={s.splitSummary(
          placed.map((entry) => `${entry.brand} ${entry.share.toFixed(1)}%`).join(", "),
        )}
      >
        <div role="img" aria-labelledby={`${ids.caption} ${ids.summary}`}>
          <div className="st-split-labels" aria-hidden="true">
            {placed.map((entry) => (
              <span key={entry.brand} style={{ left: pos(entry.x) }}>
                {entry.brand} <strong className="mono">{entry.share.toFixed(1)}%</strong>
              </span>
            ))}
          </div>
          <div className="st-bar">
            <svg width="100%" height="14" aria-hidden="true" focusable="false">
              {placed.map((entry) => (
                <rect
                  key={entry.brand}
                  className="st-seg st-fill-err"
                  x={pos(entry.x)}
                  y="0"
                  width={pos(entry.share)}
                  height="14"
                />
              ))}
              {placed.slice(1).map((entry) => (
                <line
                  key={entry.brand}
                  className="st-gap"
                  x1={pos(entry.x)}
                  x2={pos(entry.x)}
                  y1="0"
                  y2="14"
                  strokeWidth={2}
                />
              ))}
            </svg>
          </div>
        </div>
      </ChartFigure>
      <div className="table-card table-scroll" data-scroll-x="">
        <table className="data-table st-table">
          <thead>
            <tr>
              <th>{s.colCa}</th>
              <th>{s.colBrand}</th>
              <th>{s.colCount}</th>
            </tr>
          </thead>
          <tbody>
            {cas.map((entry) => (
              <tr key={entry.ca}>
                <td className="ca-name">{entry.ca}</td>
                <td>
                  <span className="chip">{CA_BRAND.get(entry.ca) ?? "-"}</span>
                </td>
                <td>
                  <InlineBar value={entry.count} max={max} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  )
}

function MethodSection({
  s,
  dataset,
  latest,
}: {
  s: StatsMessages
  dataset: SurveyDataset
  latest: SurveySnapshot
}) {
  return (
    <section>
      <h2>{s.methodHeading}</h2>
      <p className="st-lead">
        {s.methodLead(fmt(latest.totals.monitored), fmt(dataset.ctUniqueCerts))}
      </p>
      <div className="table-card table-scroll" data-scroll-x="">
        <table className="data-table st-table">
          <thead>
            <tr>
              <th>{s.colSource}</th>
              <th>{s.colUse}</th>
              <th>{s.colUnit}</th>
            </tr>
          </thead>
          <tbody>
            {SOURCE_ORDER.map((key) => (
              <tr key={key}>
                <td className="nowrap">
                  <Link
                    className="text-link"
                    href={SOURCE_URLS[key]}
                    target="_blank"
                    rel="noopener"
                  >
                    {s.sources[key].name}
                    <ExternalLink size={11} aria-hidden="true" />
                  </Link>
                </td>
                <td>{s.sources[key].use}</td>
                <td className="nowrap">{s.sources[key].unit}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p className="hint">
        <Link href={SNAPSHOT_URL} target="_blank" rel="noopener">
          {s.snapshotLink}
        </Link>
      </p>
      <h3 className="st-subheading">{s.caveatsHeading}</h3>
      <ul className="st-caveats">
        {s.caveats.map((caveat) => (
          <li key={caveat}>{caveat}</li>
        ))}
      </ul>
    </section>
  )
}

export function Stats({ t, dataset = DATASET }: { t: Messages; dataset?: SurveyDataset }) {
  const s = t.stats
  const latest = dataset.snapshots.at(-1)
  return (
    <div className="stats">
      <section>
        <div className="intro">
          <h1>{s.heading}</h1>
          <p>{s.lead}</p>
          {latest && <p className="hint">{s.scope(latest.dateJst)}</p>}
        </div>
        <StatusTiles s={s} dataset={dataset} />
      </section>
      {latest && (
        <>
          <section>
            <h2>{s.progressHeading}</h2>
            <p className="st-lead">{s.progressLead}</p>
            <div className="st-stack">
              <CompositionBar s={s} latest={latest} />
              <BrandProgress s={s} latest={latest} />
              <DailyChart s={s} dataset={dataset} />
            </div>
          </section>
          <section>
            <h2>{s.ratesHeading}</h2>
            <p className="st-lead">{s.ratesLead}</p>
            <RateChart s={s} latest={latest} />
          </section>
          <WhereTable s={s} latest={latest} />
          <CaSection s={s} latest={latest} />
          <MethodSection s={s} dataset={dataset} latest={latest} />
        </>
      )}
    </div>
  )
}
