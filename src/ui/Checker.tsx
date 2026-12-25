import {
  useMemo,
  useRef,
  useState,
  type Dispatch,
  type DragEvent,
  type RefObject,
  type SetStateAction,
} from "react"
import { Check, Copy, Download, Eraser, FilePlus, LoaderCircle, ListPlus } from "lucide-react"
import {
  Button,
  Checkbox,
  FileTrigger,
  InputContext,
  Label,
  Link,
  TextArea,
  TextField,
  ToggleButton,
  ToggleButtonGroup,
} from "react-aria-components"
import type { CheckResultItem } from "../core/checker.ts"
import { INCIDENT_REFERENCES, type VerdictStatus } from "../core/revocation-rules.ts"
import type { Messages } from "../i18n.ts"
import {
  ACCEPTED_EXTENSIONS,
  appendInput,
  readCertificateFiles,
  type CertificateFileIssue,
} from "./certificate-files.ts"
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

export type CheckerState = {
  text: string
  setText: Dispatch<SetStateAction<string>>
  includeCt: boolean
  setIncludeCt: (value: boolean) => void
  running: boolean
  setRunning: (value: boolean) => void
  run: CheckRun | null
  setRun: (value: CheckRun | null) => void
  emptyNotice: boolean
  setEmptyNotice: (value: boolean) => void
  filter: Filter
  setFilter: (value: Filter) => void
  expanded: ReadonlySet<number>
  setExpanded: (value: ReadonlySet<number>) => void
  runId: RefObject<number>
}

export function useCheckerState(): CheckerState {
  const [text, setText] = useState("")
  const [includeCt, setIncludeCt] = useState(false)
  const [running, setRunning] = useState(false)
  const [run, setRun] = useState<CheckRun | null>(null)
  const [emptyNotice, setEmptyNotice] = useState(false)
  const [filter, setFilter] = useState<Filter>("all")
  const [expanded, setExpanded] = useState<ReadonlySet<number>>(new Set())
  const runId = useRef(0)
  return {
    text,
    setText,
    includeCt,
    setIncludeCt,
    running,
    setRunning,
    run,
    setRun,
    emptyNotice,
    setEmptyNotice,
    filter,
    setFilter,
    expanded,
    setExpanded,
    runId,
  }
}

export function Checker({ t, state }: { t: Messages; state: CheckerState }) {
  const {
    text,
    setText,
    includeCt,
    setIncludeCt,
    running,
    setRunning,
    run,
    setRun,
    emptyNotice,
    setEmptyNotice,
    filter,
    setFilter,
    expanded,
    setExpanded,
    runId,
  } = state
  const [copied, copy] = useCopy()
  const inputRef = useRef<HTMLTextAreaElement>(null)
  const [fileIssues, setFileIssues] = useState<CertificateFileIssue[]>([])
  const [dropping, setDropping] = useState(false)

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
  const visibleResults = visible.map(({ item }) => item)
  const opensslCommands = visible.flatMap(({ item }) =>
    item.opensslCommand ? [item.opensslCommand] : [],
  )

  async function addFiles(files: Iterable<File> | null) {
    if (!files) return
    const added = await readCertificateFiles([...files])
    setFileIssues(added.issues)
    if (!added.text) return
    setText((current) => appendInput(current, added.text))
    setEmptyNotice(false)
    inputRef.current?.focus()
  }

  const onDragOver = (event: DragEvent) => {
    if (!event.dataTransfer.types.includes("Files")) return
    event.preventDefault()
    event.dataTransfer.dropEffect = running ? "none" : "copy"
    setDropping(!running)
  }
  const onDragLeave = (event: DragEvent) => {
    const next = event.relatedTarget
    if (!(next instanceof Node && event.currentTarget.contains(next))) setDropping(false)
  }
  const onDrop = (event: DragEvent) => {
    if (!event.dataTransfer.types.includes("Files")) return
    event.preventDefault()
    setDropping(false)
    if (!running) void addFiles(event.dataTransfer.files)
  }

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
      setExpanded(new Set())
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
      <div
        className="composer"
        data-dropping={dropping || undefined}
        onDragOver={onDragOver}
        onDragLeave={onDragLeave}
        onDrop={onDrop}
      >
        <TextField
          className="composer-field"
          value={text}
          onChange={(value) => {
            setText(value)
            setEmptyNotice(false)
          }}
        >
          <div className="composer-head">
            <Label className="composer-label">
              {dropping ? t.check.dropFiles : t.check.inputLabel}
            </Label>
            <div className="composer-helpers">
              {/* Keeps the hidden file input from inheriting the value of the TextField. */}
              <InputContext.Provider value={null}>
                <FileTrigger
                  allowsMultiple
                  acceptedFileTypes={ACCEPTED_EXTENSIONS}
                  onSelect={(files) => void addFiles(files)}
                >
                  <Button className="btn btn-small btn-ghost" isDisabled={running}>
                    <FilePlus size={13} aria-hidden="true" />
                    {t.check.addFiles}
                  </Button>
                </FileTrigger>
              </InputContext.Provider>
              <Button
                className="btn btn-small btn-ghost"
                isDisabled={running}
                onPress={() => {
                  setText(QUICK_TEST_HOSTS.join("\n"))
                  setEmptyNotice(false)
                  inputRef.current?.focus()
                }}
              >
                <ListPlus size={13} aria-hidden="true" />
                {t.check.insertSample}
              </Button>
              {text.length > 0 && (
                <Button
                  className="btn btn-small btn-ghost"
                  onPress={() => {
                    runId.current += 1
                    setRunning(false)
                    setText("")
                    setFileIssues([])
                    setEmptyNotice(false)
                    inputRef.current?.focus()
                  }}
                >
                  <Eraser size={13} aria-hidden="true" />
                  {t.check.clear}
                </Button>
              )}
            </div>
          </div>
          <TextArea
            ref={inputRef}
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
      <p className="hint">
        {t.check.dataNote.before}
        <Link href={INCIDENT_REFERENCES.bugzillaMain} target="_blank" rel="noopener">
          {t.check.dataNote.link}
        </Link>
        {t.check.dataNote.after}
      </p>
      <div className="notices" role="status">
        {fileIssues.map(({ name, error }, index) => (
          <p key={`${index}:${name}`}>{t.check.fileError(name, error)}</p>
        ))}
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
              <span
                className="action-tip"
                title={visible.length === 0 ? t.check.noMatch : undefined}
              >
                <Button
                  className="btn btn-small"
                  isDisabled={visible.length === 0}
                  onPress={() => downloadCsv(visibleResults)}
                >
                  <Download size={13} aria-hidden="true" />
                  {t.check.exportCsv}
                </Button>
              </span>
              <span
                className="action-tip"
                title={opensslCommands.length === 0 ? t.check.noOpenssl : undefined}
              >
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
              </span>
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
