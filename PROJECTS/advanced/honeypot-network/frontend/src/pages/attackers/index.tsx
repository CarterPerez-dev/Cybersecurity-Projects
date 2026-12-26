// ©AngelaMos | 2026
// index.tsx

import { useState } from 'react'
import { Link } from 'react-router-dom'
import { useAttackers } from '@/api/hooks'
import { GeoCredit } from '@/components/geo-credit'
import { LoadState } from '@/components/load-state'
import { Pagination } from '@/components/pagination'
import { PAGINATION } from '@/config'
import styles from './attackers.module.scss'

export function AttackersPage() {
  const [offset, setOffset] = useState(0)
  const { data, failureReason } = useAttackers(PAGINATION.DEFAULT_LIMIT, offset)

  return (
    <div className={styles.page}>
      <header className={styles.heading}>
        <h1 className={styles.title}>Attackers</h1>
        <span className={styles.subtitle}>THREAT ACTOR DATABASE</span>
      </header>

      {data ? (
        <>
          <table className={styles.table}>
            <thead>
              <tr>
                <th>IP</th>
                <th>Country</th>
                <th>Events</th>
                <th>Sessions</th>
                <th>Tool Family</th>
                <th>Last Seen</th>
              </tr>
            </thead>
            <tbody>
              {data.data.map((a) => (
                <tr key={a.id}>
                  <td>
                    <Link to={`/attackers/${a.id}`} className={styles.link}>
                      {a.ip}
                    </Link>
                  </td>
                  <td>
                    {a.geo.country_code || '\u2014'}
                    {a.geo.city ? ` \u2014 ${a.geo.city}` : ''}
                  </td>
                  <td>{a.total_events}</td>
                  <td>{a.total_sessions}</td>
                  <td>{a.tool_family || '\u2014'}</td>
                  <td>{new Date(a.last_seen).toLocaleString()}</td>
                </tr>
              ))}
            </tbody>
          </table>

          <Pagination
            offset={offset}
            limit={PAGINATION.DEFAULT_LIMIT}
            total={data.total}
            onChange={setOffset}
          />
        </>
      ) : (
        <LoadState error={failureReason} />
      )}

      <GeoCredit />
    </div>
  )
}
