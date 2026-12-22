import { useEffect, useMemo, useState } from "react"
import { Check, Clock, X } from "lucide-react"
import {
  Button,
  FieldError,
  Input,
  Label,
  TextField,
  ToggleButton,
  ToggleButtonGroup,
} from "react-aria-components"
import {
  generatePredictableSerialStream,
  longToJavaSeedBytes,
  type GeneratedSerial,
} from "../core/sha1prng.ts"
import type { Messages } from "../i18n.ts"
import {
  LAB_COUNTS,
  LAB_DEFAULTS,
  LAB_OFFSETS,
  parseLabQuery,
  PRESET_EPOCH_MS,
  serializeLabQuery,
  type LabQuery,
} from "./lab-query.ts"
import { Terminal } from "./shared.tsx"

function parseEpoch(text: string): number | null {
  const trimmed = text.trim()
  return /^\d{1,15}$/.test(trimmed) ? Number(trimmed) : null
}

function serialStream(epochMs: number, count: number): GeneratedSerial[] {
  return generatePredictableSerialStream(longToJavaSeedBytes(BigInt(epochMs)), count)
}

function isoOf(epochMs: number): string {
  const date = new Date(epochMs)
  return Number.isNaN(date.getTime()) ? "" : date.toISOString()
}

function javaSnippet(epochMs: number, count: number): string {
  return [
    "import java.math.BigInteger;",
    "import java.security.SecureRandom;",
    "public class Sha1PrngRepro {",
    "  public static void main(String[] args) throws Exception {",
    '    SecureRandom random = SecureRandom.getInstance("SHA1PRNG");',
    `    random.setSeed(${epochMs}L);`,
    `    for (int i = 0; i < ${count}; i++) {`,
    "      byte[] b = new byte[16];",
    "      random.nextBytes(b);",
    "      b[0] &= 0x7f;",
    '      System.out.printf("%032X%n", new BigInteger(1, b));',
    "    }",
    "  }",
    "}",
  ].join("\n")
}

function Stream({
  title,
  seedLabel,
  seed,
  serials,
  matches,
}: {
  title: string
  seedLabel: string
  seed: number
  serials: GeneratedSerial[]
  matches?: boolean[]
}) {
  return (
    <div className="term stream">
      <div className="term-bar">
        <span className="term-title">{title}</span>
        <span className="term-meta">
          {seedLabel} {seed}
        </span>
      </div>
      <ol className="term-body stream-list">
        {serials.map((serial, index) => (
          <li key={serial.index} data-match={matches ? String(matches[index] ?? false) : undefined}>
            <span className="stream-index">{String(serial.index).padStart(2, "0")}</span>
            <span className="stream-hex">{serial.serialHex}</span>
            {matches &&
              (matches[index] ? (
                <Check size={13} aria-label="=" />
              ) : (
                <X size={13} aria-label="≠" />
              ))}
          </li>
        ))}
      </ol>
    </div>
  )
}

export function Sha1PrngLab({ t }: { t: Messages }) {
  const [query, setQuery] = useState<LabQuery>(LAB_DEFAULTS)
  const { epochText, count, offset } = query

  useEffect(() => {
    const sync = () => setQuery(parseLabQuery(location.search))
    sync()
    window.addEventListener("popstate", sync)
    return () => window.removeEventListener("popstate", sync)
  }, [])

  const update = (patch: Partial<LabQuery>) => {
    setQuery((prev) => {
      const next = { ...prev, ...patch }
      history.replaceState(history.state, "", `${location.pathname}${serializeLabQuery(next)}`)
      return next
    })
  }
  const setEpochText = (value: string) => update({ epochText: value })
  const epoch = parseEpoch(epochText)
  const guess = epoch === null ? null : Math.max(0, epoch + offset)
  const caSerials = useMemo(
    () => (epoch === null ? [] : serialStream(epoch, count)),
    [epoch, count],
  )
  const attackerSerials = useMemo(
    () => (guess === null ? [] : serialStream(guess, count)),
    [guess, count],
  )
  const matches = attackerSerials.map(
    (serial, index) => serial.serialHex === caSerials[index]?.serialHex,
  )
  const matched = matches.filter(Boolean).length
  const allMatch = matched === count
  return (
    <div className="lab">
      <div className="intro">
        <h1>{t.lab.heading}</h1>
        <p>{t.lab.lead}</p>
      </div>
      <div className="lab-controls">
        <TextField
          className="field"
          value={epochText}
          onChange={setEpochText}
          isInvalid={epoch === null}
          inputMode="numeric"
        >
          <Label>{t.lab.epochLabel}</Label>
          <div className="field-row">
            <Input className="field-input mono" spellCheck={false} />
            <Button className="btn btn-small" onPress={() => setEpochText(String(PRESET_EPOCH_MS))}>
              {t.lab.preset}
            </Button>
            <Button className="btn btn-small" onPress={() => setEpochText(String(Date.now()))}>
              <Clock size={13} aria-hidden="true" />
              {t.lab.now}
            </Button>
          </div>
          <FieldError className="field-error">{t.lab.epochInvalid}</FieldError>
          {epoch !== null && <span className="field-note mono">{isoOf(epoch)}</span>}
        </TextField>
        <div className="field">
          <span className="field-label" id="lab-count">
            {t.lab.countLabel}
          </span>
          <ToggleButtonGroup
            className="segmented"
            selectionMode="single"
            disallowEmptySelection
            selectedKeys={[String(count)]}
            onSelectionChange={(keys) => {
              const next = Number([...keys][0])
              const value = LAB_COUNTS.find((id) => id === next)
              if (value !== undefined) update({ count: value })
            }}
            aria-labelledby="lab-count"
          >
            {LAB_COUNTS.map((value) => (
              <ToggleButton key={value} id={String(value)}>
                {value}
              </ToggleButton>
            ))}
          </ToggleButtonGroup>
        </div>
        <div className="field">
          <span className="field-label" id="lab-offset">
            {t.lab.guessLabel}
          </span>
          <ToggleButtonGroup
            className="segmented"
            selectionMode="single"
            disallowEmptySelection
            selectedKeys={[String(offset)]}
            onSelectionChange={(keys) => {
              const next = Number([...keys][0])
              const value = LAB_OFFSETS.find((id) => id === next)
              if (value !== undefined) update({ offset: value })
            }}
            aria-labelledby="lab-offset"
          >
            {LAB_OFFSETS.map((value) => (
              <ToggleButton key={value} id={String(value)}>
                {value === 0 ? `0 ms (${t.lab.guessExact})` : `${value > 0 ? "+" : "−"}1 ms`}
              </ToggleButton>
            ))}
          </ToggleButtonGroup>
        </div>
      </div>
      {epoch !== null && guess !== null && (
        <>
          <p className="lab-verdict" data-match={String(allMatch)} role="status">
            {allMatch ? <Check size={15} aria-hidden="true" /> : <X size={15} aria-hidden="true" />}
            {allMatch ? t.lab.matchAll(count) : t.lab.matchSome(matched, count)}
          </p>
          <div className="streams">
            <Stream
              title={t.lab.caStream}
              seedLabel={t.lab.seed}
              seed={epoch}
              serials={caSerials}
            />
            <Stream
              title={t.lab.attackerStream}
              seedLabel={t.lab.seed}
              seed={guess}
              serials={attackerSerials}
              matches={matches}
            />
          </div>
          <p className="hint">{t.lab.explain}</p>
          <Terminal
            title={`${t.lab.javaTitle}: Sha1PrngRepro.java`}
            code={javaSnippet(epoch, count)}
            copyLabel={t.detail.copy}
            copiedLabel={t.check.copied}
          />
          <p className="hint">{t.lab.javaNote}</p>
        </>
      )}
    </div>
  )
}
