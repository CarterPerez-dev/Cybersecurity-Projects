// ===================
// ©AngelaMos | 2026
// Panel.tsx
//
// Frame that all panels of the dashboard share
//
// Draws the title with a link to the source of the data and a dot that tells
// whether the data is fresh, and puts the content of the panel below. The accent
// sets the color of the line at the left edge.
//
// Key components:
//   Panel - Takes title, source, rawHref, accent, children and what the dot needs
//
// Connects to:
//   StaleIndicator.tsx - draws the dot from isStale, lastTickAt and staleAfterMs
//   BTCPanel.tsx, KEVPanel.tsx and ten more panels - wrap their content in it
// ===================

import type { ReactNode } from 'react'
import { FiExternalLink } from 'react-icons/fi'
import styles from './Panel.module.scss'
import { StaleIndicator } from './shared/StaleIndicator'

export type PanelAccent =
  | 'bgp'
  | 'outage'
  | 'kev'
  | 'ransomware'
  | 'dshield'
  | 'quake'
  | 'iss'
  | 'spacewx'
  | 'cve'
  | 'wiki'
  | 'btc'
  | 'eth'

export interface PanelProps {
  title: string
  subtitle?: string
  source?: string
  accent?: PanelAccent
  rawHref?: string
  rawLabel?: string
  isStale?: boolean
  lastTickAt?: number
  staleAfterMs?: number
  batch?: boolean
  children: ReactNode
}

export function Panel({
  title,
  subtitle,
  source,
  accent,
  rawHref,
  rawLabel,
  isStale,
  lastTickAt,
  staleAfterMs,
  batch,
  children,
}: PanelProps): React.ReactElement {
  const ACCENT_CLASS: Record<PanelAccent, string> = {
    bgp: styles.accentBgp,
    outage: styles.accentOutage,
    kev: styles.accentKev,
    ransomware: styles.accentRansomware,
    dshield: styles.accentDshield,
    quake: styles.accentQuake,
    iss: styles.accentIss,
    spacewx: styles.accentSpacewx,
    cve: styles.accentCve,
    wiki: styles.accentWiki,
    btc: styles.accentBtc,
    eth: styles.accentEth,
  }
  const accentClass = accent ? ACCENT_CLASS[accent] : ''
  const panelClass = [styles.panel, accentClass].filter(Boolean).join(' ')

  return (
    <article className={panelClass}>
      <header className={styles.head}>
        <span className={styles.titleBlock}>
          <span className={styles.title}>
            {title}
            {subtitle && <span className={styles.subtitle}> · {subtitle}</span>}
          </span>
          {source && <span className={styles.source}>{source}</span>}
        </span>
        <span className={styles.meta}>
          <StaleIndicator
            stale={isStale}
            lastTickAt={lastTickAt}
            staleAfterMs={staleAfterMs}
            batch={batch}
          />
          {rawHref && (
            <a
              className={styles.rawLink}
              href={rawHref}
              target="_blank"
              rel="noreferrer noopener"
              aria-label={rawLabel ?? 'Raw source'}
            >
              <FiExternalLink aria-hidden />
            </a>
          )}
        </span>
      </header>
      <div className={styles.body}>{children}</div>
    </article>
  )
}

Panel.displayName = 'Panel'
