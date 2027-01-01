// ===================
// ©AngelaMos | 2026
// BottomTicker.tsx
//
// Strip at the bottom of the page through which the newest events scroll
//
// The longer the text, the longer a round takes, so that it stays readable. If
// the text or the window changes its size, the strip goes on from the same point
// of its round. The items are rendered three times in a row. In presentation
// mode the strip is hidden.
//
// Connects to:
//   ticker.ts - the items, each with a source, a headline and a time
//   lifecycle.ts - adds an item when an event arrives
//   BottomTicker.module.scss - has the animation
//   Dashboard.tsx - renders the strip
// ===================

import { useTicker } from '@/stores/ticker'
import { useUIStore } from '@/stores/ui'
import styles from './BottomTicker.module.scss'

const MS_PER_SECOND = 1_000
const SECONDS_PER_MINUTE = 60
const SECONDS_PER_HOUR = 3_600
const COPY_COUNT = 3
const TICKER_PX_PER_SECOND = 90
const MIN_DURATION_S = 30

function measureDuration(el: HTMLDivElement): number {
  const w = el.scrollWidth
  const vw = window.innerWidth
  return Math.max(MIN_DURATION_S, (w + vw) / TICKER_PX_PER_SECOND)
}

function keepReadingSpeed(track: HTMLDivElement): () => void {
  const update = (): void => {
    const [animation] = track.getAnimations()
    const progress = animation?.effect?.getComputedTiming().progress ?? 0
    const seconds = measureDuration(track)
    track.style.animationDuration = `${seconds}s`
    if (animation) animation.currentTime = progress * seconds * MS_PER_SECOND
  }

  update()

  const ro = new ResizeObserver(update)
  ro.observe(track)
  window.addEventListener('resize', update)

  return () => {
    ro.disconnect()
    window.removeEventListener('resize', update)
  }
}

export function BottomTicker(): React.ReactElement | null {
  const items = useTicker((s) => s.items)
  const isPresentation = useUIStore((s) => s.presentationMode)

  if (isPresentation) return null
  if (items.length === 0) return <div className={styles.ticker} />

  return (
    <div className={styles.ticker}>
      <div ref={keepReadingSpeed} className={styles.track}>
        {Array.from({ length: COPY_COUNT }, (_, r) =>
          items.map((item, i) => (
            <span key={`${item.id}-${r}-${i}`} className={styles.item}>
              <span className={styles.source}>{item.source}</span>
              <span className={styles.headline}>{item.headline}</span>
              <span className={styles.ts}>{formatRel(item.ts)}</span>
            </span>
          ))
        )}
      </div>
    </div>
  )
}

BottomTicker.displayName = 'BottomTicker'

function formatRel(ts: number): string {
  const diff = (Date.now() - ts) / MS_PER_SECOND
  if (diff < SECONDS_PER_MINUTE) return `${Math.floor(diff)}s`
  if (diff < SECONDS_PER_HOUR) return `${Math.floor(diff / SECONDS_PER_MINUTE)}m`
  return `${Math.floor(diff / SECONDS_PER_HOUR)}h`
}
