// ===================
// ©AngelaMos | 2026
// OutagePanel.tsx
//
// Panel with the newest internet outages and the countries they affect
//
// The outages come from Cloudflare Radar if the backend has a token for it, and
// from IODA if not. The credits and the second column follow the source: Radar
// names the cause, IODA measures the share of networks that is down. Fitting
// renders a long and a short text, and the stylesheet shows the one that fits.
//
// Connects to:
//   useOutageData.ts - the outages, newest first
//   useCollectors.ts - which source is on, and the age of its last poll
//   OutagePanel.module.scss - switches between the texts on phones in landscape
//   Panel.tsx - frame around the table, and the type of the credits
//   Dashboard.tsx - renders the panel
// ===================

import { useEffect, useRef, useState } from 'react'
import {
  type OutageSource,
  useCollectorStatus,
  useOutageData,
  useOutageSource,
} from '@/api/hooks'
import type { InternetOutage } from '@/api/types'
import { useNow } from '@/lib/useNow'
import styles from './OutagePanel.module.scss'
import { Panel, type PanelProps } from './Panel'

const OUTAGE_ROW_LIMIT = 6
const REGIME_CC = 'IR'
const PERSIA_LABEL = 'Persia'
const REGIME_LABEL = 'regime 👎'
const FLASH_DURATION_MS = 600
const MS_PER_HOUR = 3_600_000
const MS_PER_MINUTE = 60_000
const HOURS_PER_DAY = 24

const CREDITS: Record<
  OutageSource,
  Pick<PanelProps, 'subtitle' | 'source' | 'rawHref' | 'rawLabel'>
> = {
  cfradar: {
    subtitle: 'CF RADAR',
    source: 'cloudflare radar',
    rawHref: 'https://radar.cloudflare.com/outage-center',
    rawLabel: 'Cloudflare Radar Outage Center',
  },
  ioda: {
    subtitle: 'IODA',
    source: 'georgia tech',
    rawHref: 'https://ioda.inetintel.cc.gatech.edu/dashboard/country',
    rawLabel: 'IODA Outages Dashboard',
  },
}

const DETAIL_COLUMN: Record<OutageSource, string> = {
  cfradar: 'Cause',
  ioda: 'Down',
}

export function OutagePanel(): React.ReactElement {
  const { items } = useOutageData()
  const source = useOutageSource()
  const { isStale, lastTickAt } = useCollectorStatus(source)
  const seenIds = useRef<Set<string>>(new Set())
  const [flashIds, setFlashIds] = useState<Set<string>>(new Set())

  useEffect(() => {
    const isFirstSeed = seenIds.current.size === 0
    const newIds: string[] = []
    for (const o of items) {
      if (!seenIds.current.has(o.id)) {
        seenIds.current.add(o.id)
        if (!isFirstSeed) newIds.push(o.id)
      }
    }
    if (newIds.length > 0) setFlashIds(new Set(newIds))
  }, [items])

  useEffect(() => {
    if (flashIds.size === 0) return
    const t = setTimeout(() => setFlashIds(new Set()), FLASH_DURATION_MS)
    return () => clearTimeout(t)
  }, [flashIds])

  const recent = items.slice(0, OUTAGE_ROW_LIMIT)
  const now = useNow(MS_PER_MINUTE)

  return (
    <Panel
      title="OUTAGES"
      {...CREDITS[source]}
      accent="outage"
      isStale={isStale}
      lastTickAt={lastTickAt}
      batch
    >
      <table className={styles.table}>
        <thead>
          <tr>
            <th className={styles.cc}>CC</th>
            <th className={styles.info}>{DETAIL_COLUMN[source]}</th>
            <th className={styles.state}>State</th>
            <th className={styles.ago}>
              <Fitting wide="Started" narrow="Ago" />
            </th>
          </tr>
        </thead>
        <tbody>
          {recent.map((o) => {
            const isFlashing = flashIds.has(o.id)
            const detail = fmtDetail(o)
            return (
              <tr key={o.id} className={isFlashing ? styles.flash : undefined}>
                <td className={styles.cc}>
                  <Fitting
                    wide={fmtCC(o.locations, PERSIA_LABEL)}
                    narrow={fmtCC(o.locations, REGIME_CC)}
                  />
                </td>
                <td className={styles.info} title={detail}>
                  <Fitting
                    wide={isRegime(o.locations) ? REGIME_LABEL : detail}
                    narrow={detail}
                  />
                </td>
                <td className={styles.state}>{fmtState(o.endDate)}</td>
                <td className={styles.ago}>{fmtAgo(o.startDate, now)}</td>
              </tr>
            )
          })}
        </tbody>
      </table>
    </Panel>
  )
}

OutagePanel.displayName = 'OutagePanel'

interface FittingProps {
  wide: string
  narrow: string
}

function Fitting({ wide, narrow }: FittingProps): React.ReactElement {
  if (wide === narrow) return <>{wide}</>
  return (
    <>
      <span className={styles.wide}>{wide}</span>
      <span className={styles.narrow}>{narrow}</span>
    </>
  )
}

function isRegime(locations: string[] | undefined): boolean {
  return locations?.[0] === REGIME_CC
}

function fmtCC(locations: string[] | undefined, regimeLabel: string): string {
  if (!locations || locations.length === 0) return '—'
  const raw = locations[0] ?? '—'
  const first = raw === REGIME_CC ? regimeLabel : raw
  if (locations.length === 1) return first
  return `${first} +${locations.length - 1}`
}

function fmtDetail({
  networksDownPct,
  reason,
  outageType,
}: InternetOutage): string {
  if (networksDownPct !== undefined) return `${networksDownPct}%`
  const constant = reason || outageType
  if (!constant) return '—'
  const words = constant.toLowerCase().replaceAll('_', ' ')
  return words.charAt(0).toUpperCase() + words.slice(1)
}

function fmtState(endDate: string | null | undefined): string {
  if (endDate === null || endDate === undefined) return 'active'
  const t = new Date(endDate).getTime()
  if (!Number.isFinite(t)) return 'ended'
  return 'ended'
}

function fmtAgo(iso: string | undefined, now: number): string {
  if (!iso) return '—'
  const t = new Date(iso).getTime()
  if (!Number.isFinite(t)) return '—'
  const diff = now - t
  if (diff < 0) return '—'
  if (diff < MS_PER_HOUR) {
    return `${Math.max(Math.floor(diff / MS_PER_MINUTE), 0)}m`
  }
  if (diff < HOURS_PER_DAY * MS_PER_HOUR) {
    return `${Math.floor(diff / MS_PER_HOUR)}h`
  }
  return `${Math.floor(diff / (HOURS_PER_DAY * MS_PER_HOUR))}d`
}
