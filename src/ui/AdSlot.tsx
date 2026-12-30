import { useEffect, useRef } from "react"

export const ADSENSE_CLIENT = "ca-pub-6967466971667895"
export const ADSENSE_SLOT = "3903502127"

type AdsWindow = Window & { adsbygoogle?: unknown[] }

export function AdSlot({ label }: { label: string }) {
  const frameRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    const ins = frameRef.current?.querySelector<HTMLElement>("ins.adsbygoogle")
    if (!ins || ins.dataset.adsbygooglePushed === "true") return
    ins.dataset.adsbygooglePushed = "true"
    try {
      const w = window as AdsWindow
      w.adsbygoogle = w.adsbygoogle || []
      w.adsbygoogle.push({})
    } catch {
      // The ad script may be blocked; keep the rest of the page working.
    }
  }, [])

  return (
    <aside className="ad-slot">
      <p className="ad-slot-label">{label}</p>
      <div className="ad-slot-frame" ref={frameRef}>
        <ins
          className="adsbygoogle"
          style={{ display: "block" }}
          data-ad-client={ADSENSE_CLIENT}
          data-ad-slot={ADSENSE_SLOT}
          data-ad-format="auto"
          data-full-width-responsive="true"
        />
      </div>
    </aside>
  )
}
