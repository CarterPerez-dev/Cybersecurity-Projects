// ===================
// ©AngelaMos | 2026
// index.tsx
//
// Page with the indicators of compromise, and links to download them
//
// A download has every stored indicator, whatever page the table shows. The
// STIX bundle has all kinds, and the blocklists only have IP addresses. For a
// format that the backend does not know it sends the plain list, so a wrong
// name in BLOCKLIST_FORMATS would go unnoticed.
//
// Key components:
//   IntelPage - the table, 50 rows at a time, and the links above it
//
// Connects to:
//   router.tsx - shows it under /intel
//   useIOCs.ts - loads the rows
//   config.ts - has the paths and the formats of the downloads
//   api.config.ts - getBaseURL() is the start of each link
// ===================

import { useState } from 'react'
import { useIOCs } from '@/api/hooks'
import { LoadState } from '@/components/load-state'
import { Pagination } from '@/components/pagination'
import { API_ENDPOINTS, BLOCKLIST_FORMATS, PAGINATION } from '@/config'
import { getBaseURL } from '@/core/api'
import styles from './intel.module.scss'

const EXPORTS = [
  { label: 'STIX 2.1', path: API_ENDPOINTS.IOCS.EXPORT_STIX },
  ...BLOCKLIST_FORMATS.map((format) => ({
    label: format.toUpperCase(),
    path: `${API_ENDPOINTS.IOCS.EXPORT_BLOCKLIST}?format=${format}`,
  })),
]

export function IntelPage() {
  const [offset, setOffset] = useState(0)
  const { data, failureReason } = useIOCs(PAGINATION.DEFAULT_LIMIT, offset)

  return (
    <div className={styles.page}>
      <header className={styles.heading}>
        <div className={styles.headingLeft}>
          <h1 className={styles.title}>Intel</h1>
          <span className={styles.subtitle}>THREAT INTELLIGENCE PRODUCTS</span>
        </div>

        <div className={styles.exports}>
          <span className={styles.exportLabel}>EXPORT</span>
          {EXPORTS.map(({ label, path }) => (
            <a
              key={label}
              className={styles.exportBtn}
              href={`${getBaseURL()}${path}`}
              download
            >
              {label}
            </a>
          ))}
        </div>
      </header>

      {data ? (
        <>
          <table className={styles.table}>
            <thead>
              <tr>
                <th>Type</th>
                <th>Value</th>
                <th>Confidence</th>
                <th>Sightings</th>
                <th>Source</th>
                <th>First Seen</th>
                <th>Last Seen</th>
              </tr>
            </thead>
            <tbody>
              {data.data.map((ioc) => (
                <tr key={ioc.id}>
                  <td className={styles.iocType}>{ioc.type}</td>
                  <td>{ioc.value}</td>
                  <td>{ioc.confidence}%</td>
                  <td>{ioc.sight_count}</td>
                  <td>{ioc.source}</td>
                  <td>{new Date(ioc.first_seen).toLocaleDateString()}</td>
                  <td>{new Date(ioc.last_seen).toLocaleDateString()}</td>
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
    </div>
  )
}
