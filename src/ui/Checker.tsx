import { useMemo, useRef, useState } from "react"
import { Check, Copy, Download, LoaderCircle, Zap } from "lucide-react"
import {
  Button,
  Checkbox,
  Label,
  TextArea,
  TextField,
  ToggleButton,
  ToggleButtonGroup,
} from "react-aria-components"
import type { CheckResultItem } from "../core/checker.ts"
import type { VerdictStatus } from "../core/revocation-rules.ts"
import type { Messages } from "../i18n.ts"
import { ResultRow } from "./ResultRow.tsx"
import { buildCsv, MAX_TARGETS, runCheck, type CheckRun } from "./run-check.ts"
import { useCopy } from "./shared.tsx"

const QUICK_TEST_HOSTS = ["jprs.jp", "certs.nii.ac.jp", "www.secomtrust.net", "github.com"]
const STATUSES: VerdictStatus[] = ["affected", "warning", "safe", "error"]
const FILTERS = ["all", ...STATUSES] as const
type Filter = (typeof FILTERS)[number]

function downloadCsv(results: readonly CheckResultItem[]) {
  const url = URL.createObjectURL(new Blob([buildCsv(results)], { type: "text/csv;charset=utf-8" }))
  const anchor = document.createElement("a")
  anchor.href = url
  anchor.download = `jprs-secom-revoke-${new Date().toISOString().slice(0, 19).replaceAll(":", "")}.csv`
  anchor.click()
  window.setTimeout(() => URL.revokeObjectURL(url), 1000)
}

export function Checker({ t }: { t: Messages }) {
  const [text, setText] = useState("")
  const [includeCt, setIncludeCt] = useState(false)
  const [running, setRunning] = useState(false)
  const [run, setRun] = useState<CheckRun | null>(null)
  const [emptyNotice, setEmptyNotice] = useState(false)
  const [filter, setFilter] = useState<Filter>("all")
  const [expanded, setExpanded] = useState<ReadonlySet<number>>(new Set())
  const [copied, copy] = useCopy()
  const runId = useRef(0)

  const results = run?.results
  const counts = useMemo(() => {
    const out: Record<VerdictStatus, number> = { affected: 0, warning: 0, safe: 0, error: 0 }
    for (const item of results ?? []) out[item.status] += 1
    return out
  }, [results])
  const visible = useMemo(
    () =>
      (results ?? [])
        .map((item, index) => ({ item, index }))
        .filter(({ item }) => filter === "all" || item.status === filter),
    [results, filter],
  )
  const opensslCommands = visible.flatMap(({ item }) =>
    item.opensslCommand ? [item.opensslCommand] : [],
  )

  async function start(input: string) {
    if (!input.trim()) {
      setEmptyNotice(true)
      return
    }
    setEmptyNotice(false)
    const id = ++runId.current
    setRunning(true)
    try {
      const next = await runCheck(input, includeCt)
      if (runId.current !== id) return
      setRun(next)
      setFilter("all")
      const firstFlagged = next.results.findIndex((item) => item.status !== "safe")
      setExpanded(
        new Set(next.results.length === 1 ? [0] : firstFlagged >= 0 ? [firstFlagged] : []),
      )
    } finally {
      if (runId.current === id) setRunning(false)
    }
  }

  return (
    <div className="checker">
      <div className="intro">
        <h1>{t.check.heading}</h1>
        <p>{t.check.lead}</p>
      </div>
      <div className="composer">
        <TextField
          className="composer-field"
          value={text}
          onChange={(value) => {
            setText(value)
            setEmptyNotice(false)
          }}
        >
          <Label className="sr-only">{t.check.inputLabel}</Label>
          <TextArea
            className="composer-input mono"
            rows={7}
            spellCheck={false}
            autoCapitalize="off"
            autoCorrect="off"
            placeholder={t.check.placeholder}
            onKeyDown={(event) => {
              if (event.key === "Enter" && (event.metaKey || event.ctrlKey)) {
                event.preventDefault()
                void start(text)
              }
            }}
          />
        </TextField>
        <div className="composer-bar">
          <Checkbox className="check" isSelected={includeCt} onChange={setIncludeCt}>
            <span className="checkbox-mark" aria-hidden="true" />
            {t.check.includeCt}
          </Checkbox>
          <div className="composer-actions">
            <Button
              className="btn"
              isDisabled={running}
              onPress={() => {
                const sample = QUICK_TEST_HOSTS.join("\n")
                setText(sample)
                void start(sample)
              }}
            >
              <Zap size={14} aria-hidden="true" />
              {t.check.quickTest}
            </Button>
            <Button
              className="btn btn-primary"
              isDisabled={running}
              onPress={() => void start(text)}
            >
              {running && <LoaderCircle className="spin" size={14} aria-hidden="true" />}
              {running ? t.check.running : t.check.run}
              {!running && <kbd>{t.check.shortcut}</kbd>}
            </Button>
          </div>
        </div>
      </div>
      <p className="hint">{t.check.hint}</p>
      <div className="notices" role="status">
        {emptyNotice && <p>{t.check.emptyInput}</p>}
        {run && run.dropped > 0 && <p>{t.check.dropped(run.dropped, MAX_TARGETS)}</p>}
        {run && run.ignoredBlocks > 0 && <p>{t.check.ignoredBlocks(run.ignoredBlocks)}</p>}
      </div>
      {results && results.length > 0 && (
        <section className="results" aria-label={t.check.resultsLabel} aria-busy={running}>
          <div className="results-bar">
            <ToggleButtonGroup
              className="filter"
              selectionMode="single"
              disallowEmptySelection
              selectedKeys={[filter]}
              onSelectionChange={(keys) => {
                const key = [...keys][0]
                const next = FILTERS.find((id) => id === key)
                if (next) setFilter(next)
              }}
              aria-label={t.check.filterLabel}
            >
              <ToggleButton id="all">
                {t.check.all}
                <span className="count">{results.length}</span>
              </ToggleButton>
              {STATUSES.map((status) => (
                <ToggleButton key={status} id={status} data-status={status}>
                  <span className="dot" aria-hidden="true" />
                  {t.status[status]}
                  <span className="count">{counts[status]}</span>
                </ToggleButton>
              ))}
            </ToggleButtonGroup>
            <div className="results-actions">
              <Button className="btn btn-small" onPress={() => downloadCsv(results)}>
                <Download size={13} aria-hidden="true" />
                {t.check.exportCsv}
              </Button>
              <Button
                className="btn btn-small"
                isDisabled={opensslCommands.length === 0}
                onPress={() => copy(opensslCommands.join("\n"))}
              >
                {copied ? (
                  <Check size={13} aria-hidden="true" />
                ) : (
                  <Copy size={13} aria-hidden="true" />
                )}
                {copied ? t.check.copied : t.check.copyOpenssl}
              </Button>
            </div>
          </div>
          <div className="results-card">
            {visible.length === 0 && <p className="empty">{t.check.noMatch}</p>}
            {visible.map(({ item, index }) => (
              <ResultRow
                key={`${index}:${item.input}`}
                item={item}
                t={t}
                expanded={expanded.has(index)}
                onExpandedChange={(open) => {
                  const next = new Set(expanded)
                  if (open) next.add(index)
                  else next.delete(index)
                  setExpanded(next)
                }}
              />
            ))}
          </div>
        </section>
      )}
      {!results && running && (
        <div className="results-card" aria-hidden="true">
          {QUICK_TEST_HOSTS.map((host) => (
            <div key={host} className="skeleton-row">
              <span />
              <div>
                <i />
                <i />
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  )
}
