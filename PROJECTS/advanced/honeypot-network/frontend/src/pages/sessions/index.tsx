// ===================
// ©AngelaMos | 2026
// index.tsx
//
// Page that lists the recorded sessions, the newest first
//
// A session is one connection, or one request to the web server. One without
// an end counts as active, also if hive crashed before it could store the end.
// The ID is cut to eight characters. They come from the start time and change
// about once a minute, so many sessions share them.
//
// Key components:
//   SessionsPage - the table, 50 rows at a time
//
// Connects to:
//   router.tsx - shows it under /sessions
//   detail.tsx (sessions) - the page behind each ID
//   useSessions.ts - loads the rows
// ===================

import { useState } from 'react'
import { Link } from 'react-router-dom'
import { useSessions } from '@/api/hooks'
import { LoadState } from '@/components/load-state'
import { Pagination } from '@/components/pagination'
import { ServiceBadge } from '@/components/service-badge'
import styles from './sessions.module.scss'

const PAGE_SIZE = 50

export function SessionsPage() {
  const [offset, setOffset] = useState(0)
  const { data, failureReason } = useSessions(PAGE_SIZE, offset)

  return (
    <div className={styles.page}>
      <header className={styles.heading}>
        <h1 className={styles.title}>Sessions</h1>
        <span className={styles.subtitle}>RECORDED ENCOUNTERS</span>
      </header>

      {data ? (
        <>
          <table className={styles.table}>
            <thead>
              <tr>
                <th>ID</th>
                <th>Service</th>
                <th>Source IP</th>
                <th>Username</th>
                <th>Commands</th>
                <th>Started</th>
                <th>Duration</th>
              </tr>
            </thead>
            <tbody>
              {data.data.map((s) => {
                const duration = s.ended_at
                  ? Math.round(
                      (new Date(s.ended_at).getTime() -
                        new Date(s.started_at).getTime()) /
                        1000
                    )
                  : null

                return (
                  <tr key={s.id}>
                    <td>
                      <Link to={`/sessions/${s.id}`} className={styles.link}>
                        {s.id.slice(0, 8)}
                      </Link>
                    </td>
                    <td>
                      <ServiceBadge service={s.service_type} />
                    </td>
                    <td>{s.source_ip}</td>
                    <td>{s.username || '\u2014'}</td>
                    <td>{s.command_count}</td>
                    <td>{new Date(s.started_at).toLocaleString()}</td>
                    <td>{duration !== null ? `${duration}s` : 'active'}</td>
                  </tr>
                )
              })}
            </tbody>
          </table>

          <Pagination
            offset={offset}
            limit={PAGE_SIZE}
            total={data.total}
            onChange={setOffset}
          />
        </>
      ) : (
        <LoadState error={failureReason} />
      )}
    </div>
  )
}
