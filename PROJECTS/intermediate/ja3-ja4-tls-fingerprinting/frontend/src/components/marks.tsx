// ===================
// ©AngelaMos | 2026
// marks.tsx
//
// Frame of the panels, and the decoration around them
//
// A frame with tone="hot" lights up, as that of the anomaly panel does for an
// alert. The ticker shows its items twice, because the animation in
// marks.module.scss moves them by half the width and then starts over. Screen
// readers skip everything but the frame.
//
// Key components:
//   CropFrame - Takes a label, an aside for the other end of the head, and tone
//   Ticker - Takes the items of the line at the bottom of the shell
//   RegMark, Reticle - A small cross, and a target with a crosshair
//
// Connects to:
//   alert-feed.tsx, search-panel.tsx and others - are built on CropFrame
//   anomaly.tsx - sets tone, and has the reticle while there is no alert
//   shell.tsx, index.tsx (landing) - have crosses, and the shell the ticker
// ===================

import type { ReactNode } from 'react'
import { cx } from './cx'
import styles from './marks.module.scss'

export function RegMark({
  className,
}: {
  className?: string
}): React.ReactElement {
  return (
    <svg
      className={cx(styles.reg, className)}
      viewBox="0 0 18 18"
      aria-hidden="true"
    >
      <path d="M9 0v6M9 12v6M0 9h6M12 9h6" />
      <circle cx="9" cy="9" r="2.4" />
    </svg>
  )
}

export function Reticle({
  className,
}: {
  className?: string
}): React.ReactElement {
  return (
    <svg
      className={cx(styles.reticle, className)}
      viewBox="0 0 80 80"
      aria-hidden="true"
    >
      <circle cx="40" cy="40" r="30" />
      <circle cx="40" cy="40" r="3" />
      <path d="M40 2v18M40 60v18M2 40h18M60 40h18" />
    </svg>
  )
}

export function CropFrame({
  label,
  aside,
  tone = 'cold',
  span,
  children,
  className,
}: {
  label?: string
  aside?: ReactNode
  tone?: 'cold' | 'hot'
  span?: boolean
  children: ReactNode
  className?: string
}): React.ReactElement {
  return (
    <section
      className={cx(
        styles.frame,
        tone === 'hot' && styles.hot,
        span && styles.span,
        className
      )}
    >
      {(label || aside) && (
        <header className={styles.frameHead}>
          {label && <span className={styles.frameLabel}>{label}</span>}
          {aside && <span className={styles.frameAside}>{aside}</span>}
        </header>
      )}
      <div className={styles.frameBody}>{children}</div>
    </section>
  )
}

export function Ticker({
  items,
  className,
}: {
  items: string[]
  className?: string
}): React.ReactElement {
  return (
    <div className={cx(styles.ticker, className)} aria-hidden="true">
      <div className={styles.tickerLane}>
        {(['a', 'b'] as const).map((pass) =>
          items.map((item) => (
            <span key={`${pass}-${item}`} className={styles.tickerItem}>
              {item}
            </span>
          ))
        )}
      </div>
    </div>
  )
}
