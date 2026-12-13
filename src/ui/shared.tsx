import { useCallback, useEffect, useRef, useState } from "react"
import { Check, Copy } from "lucide-react"
import { Button } from "react-aria-components"

export function useCopy(): [boolean, (text: string) => void] {
  const [copied, setCopied] = useState(false)
  const timer = useRef<number | null>(null)
  useEffect(
    () => () => {
      if (timer.current !== null) window.clearTimeout(timer.current)
    },
    [],
  )
  const copy = useCallback((text: string) => {
    void navigator.clipboard.writeText(text).then(
      () => {
        setCopied(true)
        if (timer.current !== null) window.clearTimeout(timer.current)
        timer.current = window.setTimeout(() => setCopied(false), 1600)
      },
      () => setCopied(false),
    )
  }, [])
  return [copied, copy]
}

export function Terminal({
  title,
  code,
  copyLabel,
  copiedLabel,
  wrap = false,
}: {
  title: string
  code: string
  copyLabel: string
  copiedLabel: string
  wrap?: boolean
}) {
  const [copied, copy] = useCopy()
  return (
    <div className="term">
      <div className="term-bar">
        <span className="term-title">{title}</span>
        <Button className="term-copy" onPress={() => copy(code)}>
          {copied ? <Check size={12} aria-hidden="true" /> : <Copy size={12} aria-hidden="true" />}
          {copied ? copiedLabel : copyLabel}
        </Button>
      </div>
      <pre className={wrap ? "term-body term-wrap" : "term-body"} tabIndex={0}>
        <code>{code}</code>
      </pre>
    </div>
  )
}

export function GithubIcon({ size = 16 }: { size?: number }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.7"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d="M9 19c-4.3 1.3-4.3-2.2-6-2.7M15 22v-3.9a3.4 3.4 0 0 0-.9-2.7c3-.3 6.2-1.5 6.2-7A5.4 5.4 0 0 0 18.8 4a5 5 0 0 0-.1-3S17.5.7 15 2.4a13.4 13.4 0 0 0-7 0C5.5.7 4.3 1 4.3 1a5 5 0 0 0-.1 3 5.4 5.4 0 0 0-1.5 3.8c0 5.5 3.2 6.7 6.2 7A3.4 3.4 0 0 0 8 17.5V22" />
    </svg>
  )
}
