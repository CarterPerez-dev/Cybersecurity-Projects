// ===================
// ©AngelaMos | 2026
// KEVPanel.tsx
//
// Panel with the newest entries of the CISA KEV catalog
//
// Lists the six CVEs that CISA added last, with vendor, product and the day on
// which each was added.
//
// Connects to:
//   useKevData.ts - the entries, newest first
//   useCollectors.ts - age of the last successful poll
//   Panel.tsx - frame around the table
//   Dashboard.tsx - renders the panel
// ===================

import { useCollectorStatus, useKevData } from '@/api/hooks'
import styles from './KEVPanel.module.scss'
import { Panel } from './Panel'

const KEV_ROW_LIMIT = 6

export function KEVPanel(): React.ReactElement {
  const { items } = useKevData()
  const { isStale, lastTickAt } = useCollectorStatus('kev')
  const recent = items.slice(0, KEV_ROW_LIMIT)

  return (
    <Panel
      title="KEV"
      subtitle="CISA EXPLOITED"
      source="cisa.gov"
      accent="kev"
      rawHref="https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
      rawLabel="CISA KEV catalog"
      isStale={isStale}
      lastTickAt={lastTickAt}
      batch
    >
      <table className={styles.table}>
        <thead>
          <tr>
            <th className={styles.cveId}>CVE</th>
            <th className={styles.vp}>Vendor · Product</th>
            <th className={styles.date}>Added</th>
          </tr>
        </thead>
        <tbody>
          {recent.map((k) => (
            <tr key={k.cveID}>
              <td className={styles.cveId}>{k.cveID}</td>
              <td className={styles.vp}>
                {k.vendorProject} · {k.product}
              </td>
              <td className={styles.date}>{k.dateAdded}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </Panel>
  )
}

KEVPanel.displayName = 'KEVPanel'
