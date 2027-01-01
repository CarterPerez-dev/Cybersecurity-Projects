// ===========================
// ©AngelaMos | 2025
// ScanResultsPage.tsx
//
// Page at /scans/:id, with the results of one scan
//
// It shows the target, the date and a summary, and below them a card for every
// test. If it cannot load the scan, it shows the reason that the server gave and
// a button that tries again. A scan that does not exist, belongs to somebody
// else or has an ID that cannot exist is not found, and trying again is no use.
//
// Connects to:
//   router.tsx - shows it to a user who is logged in
//   useScan.ts - useGetScan() loads the scan
//   errors.ts - readStatus(), and describeApiError() has the reason
//   TestResultCard.tsx - the card for one test
//   scanSummary.ts, utils.ts - the summary, and the date as text
//   ScanResultsPage.css - has the colors of each tone
// ===========================

import { Link, useParams } from 'react-router-dom'
import { Button } from '@/components/common/Button'
import { TestResultCard } from '@/components/scan/TestResultCard'
import { useGetScan } from '@/hooks/useScan'
import { describeApiError, readStatus } from '@/lib/errors'
import { summarizeScan } from '@/lib/scanSummary'
import { formatDateTime } from '@/lib/utils'
import './ScanResultsPage.css'

const NO_SUCH_SCAN = [404, 422]

export const ScanResultsPage = (): React.ReactElement => {
  const { id } = useParams<{ id: string }>()
  const scanId = id !== null && id !== undefined ? parseInt(id, 10) : 0

  const { data: scan, isFetching, error, refetch } = useGetScan(scanId)

  if (error !== null) {
    const isMissing = NO_SUCH_SCAN.includes(readStatus(error) ?? 0)

    return (
      <div className="scan-results__error">
        <p>
          {isMissing
            ? 'Scan not found.'
            : describeApiError(error, 'Failed to load scan results.')}
        </p>
        {isMissing ? null : (
          <Button
            variant="secondary"
            size="sm"
            isLoading={isFetching}
            onClick={() => void refetch()}
          >
            Try Again
          </Button>
        )}
        <Link to="/" className="scan-results__back-link">
          Back to Dashboard
        </Link>
      </div>
    )
  }

  if (scan === undefined) {
    return (
      <div className="scan-results__loading">
        <p>Loading scan results...</p>
      </div>
    )
  }

  const scanDate = formatDateTime(scan.scan_date)
  const summary = summarizeScan(scan.test_results)

  return (
    <div className="scan-results">
      <div className="scan-results__container">
        <header className="scan-results__header">
          <Link to="/" className="scan-results__back-link">
            ← Back to Dashboard
          </Link>
          <h1 className="scan-results__title">Scan Results</h1>
          <div className="scan-results__metadata">
            <div className="scan-results__meta-item">
              <span className="scan-results__meta-label">Target:</span>
              <span className="scan-results__meta-value">{scan.target_url}</span>
            </div>
            <div className="scan-results__meta-item">
              <span className="scan-results__meta-label">Date:</span>
              <span className="scan-results__meta-value">{scanDate}</span>
            </div>
            <div className="scan-results__meta-item">
              <span className="scan-results__meta-label">Tests Run:</span>
              <span className="scan-results__meta-value">
                {scan.test_results.length}
              </span>
            </div>
            <div className="scan-results__meta-item">
              <span className="scan-results__meta-label">Vulnerabilities:</span>
              <span
                className={`scan-results__vuln-count scan-results__vuln-count--${summary.tone}`}
              >
                {summary.text}
              </span>
            </div>
          </div>
        </header>

        <div className="scan-results__tests">
          {scan.test_results.map((result) => (
            <TestResultCard key={result.id} result={result} />
          ))}
        </div>
      </div>
    </div>
  )
}
