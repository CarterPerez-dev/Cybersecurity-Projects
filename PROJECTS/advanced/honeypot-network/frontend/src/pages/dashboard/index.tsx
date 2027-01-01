// ===================
// ©AngelaMos | 2026
// index.tsx
//
// Start page with the totals, the attack map, the live feed and rankings
//
// The numbers cover different times. Total Events, usernames and passwords
// count everything that is stored. The chart, the countries, Threat Actors and
// the map cover the last 24 hours, and the map has at most the 50 busiest
// attackers. Live Events begins at zero when the browser loads the dashboard.
//
// Key components:
//   DashboardPage, Ranking - the page, and each of its lists of values
//
// Connects to:
//   router.tsx - shows it under /
//   useStats.ts, useAttackers.ts - load the numbers and renew them
//   websocket.store.ts - counts the live events
//   attack-map.tsx, event-feed.tsx, stat-card.tsx - draw the parts
//   geo-credit.tsx - links to the sources of the locations
//   locations.test.tsx - checks those links
// ===================

import {
  Bar,
  BarChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import {
  useAttackers,
  useStatsCountries,
  useStatsCredentials,
  useStatsOverview,
} from '@/api/hooks'
import type { CredentialEntry } from '@/api/types'
import { AttackMap } from '@/components/attack-map'
import { EventFeed } from '@/components/event-feed'
import { GeoCredit } from '@/components/geo-credit'
import { LoadState } from '@/components/load-state'
import { StatCard } from '@/components/stat-card'
import { useWebSocketStore } from '@/core/lib/websocket.store'
import styles from './dashboard.module.scss'

const TOP_COUNTRIES_LIMIT = 10
const TOP_CREDS_LIMIT = 8

const TOOLTIP_STYLE = {
  background: 'oklch(22% 0.005 55)',
  border: '1px solid oklch(30% 0.005 55)',
  borderRadius: 0,
  fontSize: 12,
  fontFamily: 'var(--font-mono)',
} as const

interface RankingProps {
  title: string
  entries: CredentialEntry[] | undefined
  error: Error | null
}

function Ranking({ title, entries, error }: RankingProps) {
  return (
    <section className={styles.panel}>
      <h2 className={styles.panelLabel}>{title}</h2>
      {entries ? (
        <div className={styles.list}>
          {entries.map(({ value, count }) => (
            <div key={value} className={styles.listRow}>
              <span className={styles.listLabel}>
                {value.trim() ? value : '(blank)'}
              </span>
              <span className={styles.listValue}>{count.toLocaleString()}</span>
            </div>
          ))}
        </div>
      ) : (
        <LoadState error={error} />
      )}
    </section>
  )
}

export function DashboardPage() {
  const overview = useStatsOverview()
  const countries = useStatsCountries()
  const credentials = useStatsCredentials()
  const attackers = useAttackers()
  const wsEventCount = useWebSocketStore((s) => s.eventCount)

  const serviceData =
    overview.data &&
    Object.entries(overview.data.events_by_service).map(([name, count]) => ({
      name: name.toUpperCase(),
      count,
    }))

  const countryData =
    countries.data &&
    Object.entries(countries.data)
      .sort(([, a], [, b]) => b - a)
      .slice(0, TOP_COUNTRIES_LIMIT)
      .map(([value, count]) => ({ value, count }))

  return (
    <div className={styles.page}>
      <header className={styles.heading}>
        <h1 className={styles.title}>Dashboard</h1>
        <span className={styles.subtitle}>
          NETWORK OPERATIONS / LIVE OVERVIEW
        </span>
      </header>

      <div className={styles.metrics}>
        <StatCard label="Total Events" value={overview.data?.total_events} />
        <StatCard
          label="Active Sessions"
          value={overview.data?.active_sessions}
          accent="var(--active)"
        />
        <StatCard
          label="Live Events"
          value={wsEventCount}
          accent="var(--accent)"
        />
        <StatCard
          label="Threat Actors"
          value={attackers.data?.total}
          accent="var(--critical)"
        />
      </div>

      <div className={styles.rowWide}>
        <section className={styles.panel}>
          <h2 className={styles.panelLabel}>Attack Origins</h2>
          {attackers.data ? (
            <AttackMap attackers={attackers.data.data} />
          ) : (
            <LoadState error={attackers.failureReason} />
          )}
          <GeoCredit />
        </section>

        <section className={styles.panel}>
          <h2 className={styles.panelLabel}>Live Feed</h2>
          <EventFeed />
        </section>
      </div>

      <div className={styles.row}>
        <section className={styles.panel}>
          <h2 className={styles.panelLabel}>Events by Service</h2>
          {serviceData ? (
            <div className={styles.chart}>
              <ResponsiveContainer width="100%" height={250}>
                <BarChart data={serviceData}>
                  <XAxis
                    dataKey="name"
                    stroke="oklch(32% 0.005 55)"
                    tick={{ fill: 'oklch(52% 0.005 55)', fontSize: 11 }}
                    tickLine={false}
                    axisLine={{ strokeWidth: 2 }}
                  />
                  <YAxis
                    stroke="oklch(32% 0.005 55)"
                    tick={{ fill: 'oklch(52% 0.005 55)', fontSize: 11 }}
                    tickLine={false}
                    axisLine={false}
                  />
                  <Tooltip contentStyle={TOOLTIP_STYLE} cursor={false} />
                  <Bar dataKey="count" fill="oklch(70% 0.19 55)" radius={0} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <LoadState error={overview.failureReason} />
          )}
        </section>

        <Ranking
          title="Top Countries"
          entries={countryData}
          error={countries.failureReason}
        />
      </div>

      <div className={styles.row}>
        <Ranking
          title="Top Usernames"
          entries={credentials.data?.top_usernames.slice(0, TOP_CREDS_LIMIT)}
          error={credentials.failureReason}
        />
        <Ranking
          title="Top Passwords"
          entries={credentials.data?.top_passwords.slice(0, TOP_CREDS_LIMIT)}
          error={credentials.failureReason}
        />
      </div>
    </div>
  )
}
