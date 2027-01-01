// ===================
// ©AngelaMos | 2026
// index.tsx
//
// Log viewer page with source, severity, and event type filters and a detail panel
//
// Three dropdowns narrow the paginated log list. The one for the event type
// offers the types that exist. If there are too many for a list, or if the list
// could not be loaded, EventTypeFilter says so and takes a typed name instead.
// Clicking a table row fetches the full event via useLogDetail and renders a
// panel below the table showing its main fields and the normalized and raw JSON
// blobs. EventTypeFilter, LogDetail and DetailField are internal helpers.
//
// Key components:
//   Component - lazy-loaded log viewer page; displayName "LogViewer"
//
// Connects to:
//   useEventStream.ts - useLiveLogs refreshes the list as events arrive
//   useLogs.ts - paginated log list, single events, and the event types
//   stream.store.ts - reads whether the list is kept up to date
//   log.types.ts - LogEvent, LogQueryParams types
//   config.ts - SEVERITY_LABELS for display strings
//   page-state.tsx - Failure
// ===================

import { useState } from 'react'
import { LuChevronLeft, LuChevronRight, LuX } from 'react-icons/lu'
import { useEventTypes, useLiveLogs, useLogDetail, useLogs } from '@/api/hooks'
import type { LogEvent, LogQueryParams } from '@/api/types'
import { SEVERITY_LABELS } from '@/config'
import { Failure } from '@/core/app/page-state'
import { useStreamStore } from '@/core/stores'
import styles from './logs.module.scss'

const SOURCE_OPTIONS = [
  'firewall',
  'ids',
  'auth',
  'endpoint',
  'dns',
  'proxy',
  'generic',
]

const SEVERITY_OPTIONS = ['critical', 'high', 'medium', 'low', 'info']

export function Component(): React.ReactElement {
  const [page, setPage] = useState(1)
  const [sourceType, setSourceType] = useState('')
  const [severity, setSeverity] = useState('')
  const [eventType, setEventType] = useState('')
  const [selectedId, setSelectedId] = useState<string | null>(null)

  const params: LogQueryParams = {
    page,
    per_page: 25,
    ...(sourceType && { source_type: sourceType }),
    ...(severity && { severity }),
    ...(eventType && { event_type: eventType }),
  }

  useLiveLogs()
  const isLive = useStreamStore((s) => s.logConnected)
  const { data, error, isPending, isLoadingError, refetch } = useLogs(params)
  const detail = useLogDetail(selectedId ?? '')

  if (data && page > 1 && page > data.pages) {
    setPage(Math.max(1, data.pages))
  }

  return (
    <div className={styles.page}>
      <div className={styles.filters}>
        <div className={styles.filterGroup}>
          <select
            className={styles.select}
            aria-label="Source"
            value={sourceType}
            onChange={(e) => {
              setSourceType(e.target.value)
              setPage(1)
            }}
          >
            <option value="">All Sources</option>
            {SOURCE_OPTIONS.map((t) => (
              <option key={t} value={t}>
                {t}
              </option>
            ))}
          </select>
          <select
            className={styles.select}
            aria-label="Severity"
            value={severity}
            onChange={(e) => {
              setSeverity(e.target.value)
              setPage(1)
            }}
          >
            <option value="">All Severities</option>
            {SEVERITY_OPTIONS.map((s) => (
              <option key={s} value={s}>
                {SEVERITY_LABELS[s] ?? s}
              </option>
            ))}
          </select>
          <EventTypeFilter
            value={eventType}
            onChange={(name) => {
              setEventType(name)
              setPage(1)
            }}
          />
        </div>

        {!isLive && (
          <span className={styles.behind}>Waiting for live updates...</span>
        )}
      </div>

      {isLoadingError ? (
        <Failure
          title="The log events could not be loaded"
          error={error}
          onRetry={refetch}
        />
      ) : (
        <div className={styles.tableWrapper}>
          <table className={styles.table}>
            <thead>
              <tr>
                <th>Timestamp</th>
                <th>Severity</th>
                <th>Source</th>
                <th>Event Type</th>
                <th>Source IP</th>
                <th>Dest IP</th>
                <th>Username</th>
              </tr>
            </thead>
            <tbody>
              {isPending ? (
                Array.from({ length: 10 }, (_, i) => (
                  <tr key={`skel-${i}`}>
                    <td colSpan={7}>
                      <div className={styles.skeleton} />
                    </td>
                  </tr>
                ))
              ) : data.items.length === 0 ? (
                <tr>
                  <td colSpan={7} className={styles.empty}>
                    No log events found
                  </td>
                </tr>
              ) : (
                data.items.map((log) => (
                  <tr
                    key={log.id}
                    className={`${styles.row} ${selectedId === log.id ? styles.selected : ''}`}
                    onClick={() =>
                      setSelectedId(selectedId === log.id ? null : log.id)
                    }
                  >
                    <td className={styles.mono}>
                      {new Date(log.timestamp).toLocaleString([], {
                        month: 'short',
                        day: '2-digit',
                        hour: '2-digit',
                        minute: '2-digit',
                        second: '2-digit',
                      })}
                    </td>
                    <td>
                      <span className={`${styles.badge} ${styles[log.severity]}`}>
                        {log.severity}
                      </span>
                    </td>
                    <td>{log.source_type}</td>
                    <td>{log.event_type ?? '\u2014'}</td>
                    <td className={styles.mono}>{log.source_ip ?? '\u2014'}</td>
                    <td className={styles.mono}>{log.dest_ip ?? '\u2014'}</td>
                    <td>{log.username ?? '\u2014'}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      )}

      {selectedId && detail.data && (
        <LogDetail log={detail.data} onClose={() => setSelectedId(null)} />
      )}

      {selectedId && detail.isLoadingError && (
        <div className={styles.detail}>
          <Failure
            title="The event could not be loaded"
            error={detail.error}
            onRetry={detail.refetch}
          />
        </div>
      )}

      {data && data.pages > 1 && (
        <div className={styles.pagination}>
          <button
            type="button"
            className={styles.pageBtn}
            disabled={page <= 1}
            onClick={() => setPage(page - 1)}
          >
            <LuChevronLeft />
          </button>
          <span className={styles.pageInfo}>
            {page} / {data.pages}
          </span>
          <button
            type="button"
            className={styles.pageBtn}
            disabled={page >= data.pages}
            onClick={() => setPage(page + 1)}
          >
            <LuChevronRight />
          </button>
        </div>
      )}
    </div>
  )
}

Component.displayName = 'LogViewer'

function EventTypeFilter({
  value,
  onChange,
}: {
  value: string
  onChange: (name: string) => void
}): React.ReactElement {
  const { data, error, isLoadingError, refetch } = useEventTypes()
  const names = data?.event_types ?? []

  if (!isLoadingError && data?.is_complete !== false) {
    return (
      <select
        className={styles.select}
        aria-label="Event type"
        value={value}
        onChange={(e) => onChange(e.target.value)}
      >
        <option value="">All Event Types</option>
        {value !== '' && !names.includes(value) && (
          <option value={value}>{value}</option>
        )}
        {names.map((name) => (
          <option key={name} value={name}>
            {name}
          </option>
        ))}
      </select>
    )
  }

  const apply = (typed: string): void => {
    if (typed !== value) onChange(typed)
  }

  return (
    <>
      <input
        type="text"
        className={styles.input}
        aria-label="Event type"
        placeholder="Exact event type"
        list="event-types"
        defaultValue={value}
        onChange={({ target }) => {
          const isFinished = target.value === '' || names.includes(target.value)
          if (isFinished) apply(target.value)
        }}
        onKeyDown={({ key, currentTarget }) => {
          if (key === 'Enter') apply(currentTarget.value.trim())
        }}
        onBlur={({ target }) => apply(target.value.trim())}
      />
      <datalist id="event-types">
        {names.map((name) => (
          <option key={name} value={name} />
        ))}
      </datalist>
      {isLoadingError ? (
        <Failure
          isInline
          title="The event types could not be loaded"
          error={error}
          onRetry={refetch}
        />
      ) : (
        <span className={styles.note}>
          More than {names.length} event types exist. Type the full name of one
          and press Enter.
        </span>
      )}
    </>
  )
}

function LogDetail({
  log,
  onClose,
}: {
  log: LogEvent
  onClose: () => void
}): React.ReactElement {
  return (
    <div className={styles.detail}>
      <div className={styles.detailHeader}>
        <h3 className={styles.detailTitle}>Event Detail</h3>
        <button type="button" className={styles.closeBtn} onClick={onClose}>
          <LuX />
        </button>
      </div>
      <div className={styles.detailGrid}>
        <DetailField label="ID" value={log.id} />
        <DetailField
          label="Timestamp"
          value={new Date(log.timestamp).toLocaleString()}
        />
        <DetailField label="Source Type" value={log.source_type} />
        <DetailField label="Severity" value={log.severity} />
        <DetailField label="Event Type" value={log.event_type} />
        <DetailField label="Source IP" value={log.source_ip} />
        <DetailField label="Dest IP" value={log.dest_ip} />
        <DetailField label="Source Port" value={log.source_port?.toString()} />
        <DetailField label="Dest Port" value={log.dest_port?.toString()} />
        <DetailField label="Hostname" value={log.hostname} />
        <DetailField label="Username" value={log.username} />
        <DetailField label="MITRE Tactic" value={log.mitre_tactic} />
        <DetailField label="MITRE Technique" value={log.mitre_technique} />
      </div>
      {Object.keys(log.normalized).length > 0 && (
        <div className={styles.detailSection}>
          <h4 className={styles.detailSectionTitle}>Normalized</h4>
          <pre className={styles.detailPre}>
            {JSON.stringify(log.normalized, null, 2)}
          </pre>
        </div>
      )}
      {Object.keys(log.raw).length > 0 && (
        <div className={styles.detailSection}>
          <h4 className={styles.detailSectionTitle}>Raw</h4>
          <pre className={styles.detailPre}>
            {JSON.stringify(log.raw, null, 2)}
          </pre>
        </div>
      )}
    </div>
  )
}

function DetailField({
  label,
  value,
}: {
  label: string
  value: string | null | undefined
}): React.ReactElement | null {
  if (value === null || value === undefined) return null
  return (
    <div className={styles.detailField}>
      <span className={styles.detailLabel}>{label}</span>
      <span className={styles.detailValue}>{value}</span>
    </div>
  )
}
