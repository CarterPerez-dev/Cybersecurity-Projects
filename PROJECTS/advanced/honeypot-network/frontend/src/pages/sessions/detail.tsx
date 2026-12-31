// ===================
// ©AngelaMos | 2026
// detail.tsx
//
// Page about one session: its data, its replay and its events
//
// Only SSH sessions have a replay, and it is stored when they end. Without one
// its section is left out. React shows the captured fields as text, so markup
// from an attacker does nothing. An empty field is left out, so a login with a
// blank password shows no password.
//
// Key components:
//   SessionDetailPage - takes the id from the URL
//
// Connects to:
//   router.tsx - shows it under /sessions/:id
//   index.tsx (sessions) - links to it
//   useSessions.ts - loads the session, its events and its replay
//   session-player.tsx - plays the replay
// ===================

import { useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import { useSession, useSessionEvents, useSessionReplay } from '@/api/hooks'
import type { HoneypotEvent } from '@/api/types'
import { LoadState } from '@/components/load-state'
import { Pagination } from '@/components/pagination'
import { ServiceBadge } from '@/components/service-badge'
import { SessionPlayer } from '@/components/session-player'
import { PAGINATION } from '@/config'
import styles from './sessions.module.scss'

function capturedFields(event: HoneypotEvent): [string, string][] {
  return Object.entries(event.service_data ?? {})
    .filter(([, value]) => value !== '' && value !== null)
    .map(([name, value]) => [
      name,
      typeof value === 'string' ? value : JSON.stringify(value),
    ])
}

export function SessionDetailPage() {
  const { id } = useParams<{ id: string }>()
  const [offset, setOffset] = useState(0)
  const { data: session, failureReason } = useSession(id ?? '')
  const events = useSessionEvents(id ?? '', PAGINATION.DEFAULT_LIMIT, offset)
  const replay = useSessionReplay(id ?? '')

  if (!session) {
    return <LoadState error={failureReason} />
  }

  const rows = [
    { label: 'SERVICE', value: <ServiceBadge service={session.service_type} /> },
    { label: 'SOURCE', value: `${session.source_ip}:${session.source_port}` },
    { label: 'USERNAME', value: session.username || '\u2014' },
    { label: 'COMMANDS', value: String(session.command_count) },
    { label: 'STARTED', value: new Date(session.started_at).toLocaleString() },
    {
      label: 'ENDED',
      value: session.ended_at
        ? new Date(session.ended_at).toLocaleString()
        : 'Active',
    },
  ]

  if (session.mitre_techniques && session.mitre_techniques.length > 0) {
    rows.push({
      label: 'MITRE',
      value: session.mitre_techniques.join(', '),
    })
  }

  return (
    <div className={styles.page}>
      <Link to="/sessions" className={styles.back}>
        &#8592; SESSIONS
      </Link>

      <h1 className={styles.detailTitle}>SESSION {session.id.slice(0, 8)}</h1>

      <div className={styles.dossier}>
        {rows.map((row) => (
          <div key={row.label} className={styles.dossierRow}>
            <span className={styles.dossierLabel}>{row.label}</span>
            <span className={styles.dossierValue}>{row.value}</span>
          </div>
        ))}
      </div>

      {(replay.data || replay.failureReason) && (
        <>
          <h2 className={styles.sectionHeading}>Session Replay</h2>
          {replay.data ? (
            <SessionPlayer castData={replay.data} />
          ) : (
            <LoadState error={replay.failureReason} />
          )}
        </>
      )}

      <h2 className={styles.sectionHeading}>Captured Events</h2>
      {events.data ? (
        <>
          <table className={styles.table}>
            <thead>
              <tr>
                <th>Time</th>
                <th>Type</th>
                <th>Captured Data</th>
              </tr>
            </thead>
            <tbody>
              {events.data.data.map((ev) => (
                <tr key={ev.id}>
                  <td>{new Date(ev.timestamp).toLocaleTimeString()}</td>
                  <td>{ev.event_type}</td>
                  <td>
                    <dl className={styles.captured}>
                      {capturedFields(ev).map(([name, value]) => (
                        <div key={name} className={styles.capturedField}>
                          <dt>{name}</dt>
                          <dd>{value}</dd>
                        </div>
                      ))}
                    </dl>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>

          <Pagination
            offset={offset}
            limit={PAGINATION.DEFAULT_LIMIT}
            total={events.data.total}
            onChange={setOffset}
          />
        </>
      ) : (
        <LoadState error={events.failureReason} />
      )}
    </div>
  )
}
