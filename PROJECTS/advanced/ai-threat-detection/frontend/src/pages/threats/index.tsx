// ===================
// © AngelaMos | 2026
// index.tsx
//
// Threats table page with severity and IP filters,
// pagination, and detail modal
//
// Exports a lazy-loaded Component (displayName ThreatsPage)
// that manages offset, severity filter (ALL/HIGH/MEDIUM), and
// source IP text filter as local state. LOW is not offered,
// because the backend stores nothing below MEDIUM. The IP
// filter takes the beginning of an address, so it finds the
// client while the address is typed, and is applied after
// FILTERS.TYPING_PAUSE_MS without a new character. An address
// that is complete can still be the beginning of others. The
// API lists its own threats first, and a line in the table
// says where the others begin.
// Passes these as ThreatParams to useThreats with
// PAGINATION defaults. Renders a responsive table with the
// time of the request, source IP, MethodBadge, path with
// query string, score to 3 decimals, SeverityBadge, and
// status code columns. Rows are clickable to open
// ThreatDetail in a modal. Previous/Next pagination controls
// show the current range and total. Says that there are no
// threats only once the API has said so, and shows a
// LoadError if it cannot be asked.
// Connects to api/hooks/useThreats, api/types/threats.types,
// components/load-error, components/method-badge,
// components/severity-badge, components/threat-detail,
// config
// ===================

import { Fragment, useEffect, useState } from 'react'
import { useThreats } from '@/api/hooks'
import type { ThreatEvent } from '@/api/types'
import { LoadError, MethodBadge, SeverityBadge, ThreatDetail } from '@/components'
import { FILTERS, PAGINATION } from '@/config'
import { requestTarget } from '@/core/lib'
import styles from './threats.module.scss'

type SeverityFilter = 'ALL' | 'HIGH' | 'MEDIUM'

const COLUMNS = [
  'Time',
  'Source IP',
  'Method',
  'Path',
  'Score',
  'Severity',
  'Status',
]

function formatTime(dateStr: string): string {
  return new Date(dateStr).toLocaleString()
}

export function Component(): React.ReactElement {
  const [offset, setOffset] = useState(0)
  const [severity, setSeverity] = useState<SeverityFilter>('ALL')
  const [typedIp, setTypedIp] = useState('')
  const [sourceIp, setSourceIp] = useState('')
  const [selectedThreat, setSelectedThreat] = useState<ThreatEvent | null>(null)

  useEffect(() => {
    const timer = setTimeout(
      () => setSourceIp(typedIp.trim()),
      FILTERS.TYPING_PAUSE_MS
    )
    return () => clearTimeout(timer)
  }, [typedIp])

  const params = {
    limit: PAGINATION.DEFAULT_LIMIT,
    offset,
    ...(severity !== 'ALL' && { severity }),
    ...(sourceIp && { source_ip: sourceIp }),
  }

  const { data, error, refetch } = useThreats(params)

  const total = data?.total ?? 0
  const exact = data?.exact ?? null
  const firstOther = exact === null ? null : exact - offset
  const showing = Math.min(offset + PAGINATION.DEFAULT_LIMIT, total)
  const hasPrev = offset > 0
  const hasNext = offset + PAGINATION.DEFAULT_LIMIT < total

  return (
    <div className={styles.page}>
      <div className={styles.filters}>
        <select
          className={styles.select}
          value={severity}
          onChange={(e) => {
            setSeverity(e.target.value as SeverityFilter)
            setOffset(0)
          }}
        >
          <option value="ALL">All Severities</option>
          <option value="HIGH">High</option>
          <option value="MEDIUM">Medium</option>
        </select>

        <input
          className={styles.input}
          type="text"
          placeholder="Source IP or its beginning..."
          value={typedIp}
          onChange={(e) => {
            setTypedIp(e.target.value)
            setOffset(0)
          }}
        />
      </div>

      <div className={styles.tableWrapper}>
        <table className={styles.table}>
          <thead>
            <tr>
              {COLUMNS.map((name) => (
                <th key={name}>{name}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {data?.items.map((threat, i) => (
              <Fragment key={threat.id}>
                {i === firstOther && (
                  <tr>
                    <td colSpan={COLUMNS.length} className={styles.divider}>
                      Addresses that begin like {sourceIp}
                    </td>
                  </tr>
                )}
                <tr
                  className={styles.row}
                  onClick={() => setSelectedThreat(threat)}
                >
                  <td className={styles.timeCell}>
                    {formatTime(threat.requested_at)}
                  </td>
                  <td className={styles.monoCell}>{threat.source_ip}</td>
                  <td>
                    <MethodBadge method={threat.request_method} />
                  </td>
                  <td className={styles.pathCell}>
                    {requestTarget(threat.request_path, threat.query_string)}
                  </td>
                  <td className={styles.scoreCell}>
                    {threat.threat_score.toFixed(3)}
                  </td>
                  <td>
                    <SeverityBadge severity={threat.severity} />
                  </td>
                  <td>{threat.status_code}</td>
                </tr>
              </Fragment>
            ))}
          </tbody>
        </table>

        {!data &&
          (error ? (
            <LoadError subject="the threats" error={error} onRetry={refetch} />
          ) : (
            <p className={styles.message}>Loading threats...</p>
          ))}
        {data?.items.length === 0 && (
          <p className={styles.message}>No threats found matching your filters</p>
        )}
      </div>

      <div className={styles.pagination}>
        <span className={styles.paginationInfo}>
          {data &&
            (total === 0 ? 'No results' : `${offset + 1}–${showing} of ${total}`)}
        </span>
        <div className={styles.paginationButtons}>
          <button
            type="button"
            className={styles.pageBtn}
            disabled={!hasPrev}
            onClick={() => setOffset(offset - PAGINATION.DEFAULT_LIMIT)}
          >
            Previous
          </button>
          <button
            type="button"
            className={styles.pageBtn}
            disabled={!hasNext}
            onClick={() => setOffset(offset + PAGINATION.DEFAULT_LIMIT)}
          >
            Next
          </button>
        </div>
      </div>

      <ThreatDetail
        threat={selectedThreat}
        onClose={() => setSelectedThreat(null)}
      />
    </div>
  )
}

Component.displayName = 'ThreatsPage'
