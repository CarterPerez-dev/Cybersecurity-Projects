// ===========================
// ©AngelaMos | 2025
// ScansList.tsx
//
// Table of the user's scans, each with a link to its results and a delete button
//
// The rows have the order of the backend, which sends the newest scan first. In
// place of the table it can say that the scans are loading, why they could not be
// loaded, with a button that tries again, or that there are none yet. It only
// says the last after an answer with an empty list.
//
// Connects to:
//   DashboardPage.tsx - shows it under Recent Scans
//   useScan.ts - useGetScans() loads the scans
//   DeleteScan.tsx - asks before it deletes one
//   errors.ts - describeApiError() has the reason
//   scanSummary.ts - has the text and the tone for the column Vulnerabilities
//   utils.ts - formatDate()
//   ScansList.css - has the colors of each tone, and shows data-label where the
//     screen is too narrow for a header
// ===========================

import { GiMagnifyingGlass } from 'react-icons/gi'
import { Link } from 'react-router-dom'
import { Button } from '@/components/common/Button'
import { DeleteScan } from '@/components/scan/DeleteScan'
import { useGetScans } from '@/hooks/useScan'
import { describeApiError } from '@/lib/errors'
import { summarizeScan } from '@/lib/scanSummary'
import { formatDate } from '@/lib/utils'
import './ScansList.css'

export const ScansList = (): React.ReactElement => {
  const { data: scans, isFetching, error, refetch } = useGetScans()

  if (error !== null) {
    return (
      <div className="scans-list__error">
        <p>{describeApiError(error, 'Failed to load scans.')}</p>
        <Button
          variant="secondary"
          size="sm"
          isLoading={isFetching}
          onClick={() => void refetch()}
        >
          Try Again
        </Button>
      </div>
    )
  }

  if (scans === undefined) {
    return (
      <div className="scans-list__loading">
        <p>Loading scans...</p>
      </div>
    )
  }

  if (scans.length === 0) {
    return (
      <div className="scans-list__empty">
        <GiMagnifyingGlass className="scans-list__empty-icon" />
        <h3 className="scans-list__empty-title">No Scans Yet</h3>
        <p className="scans-list__empty-text">
          Get started by running your first security scan above
        </p>
      </div>
    )
  }

  return (
    <div className="scans-list">
      <div className="scans-list__table">
        <div className="scans-list__header">
          <div className="scans-list__header-cell">Target URL</div>
          <div className="scans-list__header-cell">Date</div>
          <div className="scans-list__header-cell">Tests</div>
          <div className="scans-list__header-cell">Vulnerabilities</div>
          <div className="scans-list__header-cell">Actions</div>
        </div>

        <div className="scans-list__body">
          {scans.map((scan) => {
            const summary = summarizeScan(scan.test_results)
            const scanDate = formatDate(scan.scan_date)

            return (
              <div key={scan.id} className="scans-list__row">
                <div className="scans-list__cell" data-label="Target URL">
                  <span className="scans-list__url" title={scan.target_url}>
                    {scan.target_url}
                  </span>
                </div>
                <div className="scans-list__cell" data-label="Date">
                  {scanDate}
                </div>
                <div className="scans-list__cell" data-label="Tests">
                  {scan.test_results.length}
                </div>
                <div className="scans-list__cell" data-label="Vulnerabilities">
                  <span
                    className={`scans-list__vuln-badge scans-list__vuln-badge--${summary.tone}`}
                  >
                    {summary.text}
                  </span>
                </div>
                <div
                  className="scans-list__cell scans-list__cell--actions"
                  data-label="Actions"
                >
                  <Link
                    to={`/scans/${scan.id.toString()}`}
                    className="scans-list__view-link"
                  >
                    View Results
                  </Link>
                  <DeleteScan scanId={scan.id} />
                </div>
              </div>
            )
          })}
        </div>
      </div>
    </div>
  )
}
