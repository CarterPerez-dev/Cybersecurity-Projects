// ===========================
// ©AngelaMos | 2025
// ScanResultsPage.tsx
//
// Page at /scans/:id, with the results of one scan
//
// It shows the target, the date and a summary, and below them a card for every
// test. If the scan does not exist or belongs to somebody else, the page only
// says that loading has failed, as it does after any refused request.
//
// Connects to:
//   router.tsx - shows it to a user who is logged in
//   useScan.ts - useGetScan() loads the scan
//   TestResultCard.tsx - the card for one test
//   scanSummary.ts, utils.ts - the summary, and the date as text
//   ScanResultsPage.css - has the colors of each tone
// ===========================

import { Link, useParams } from 'react-router-dom'
import { TestResultCard } from '@/components/scan/TestResultCard'
import { useGetScan } from '@/hooks/useScan'
import { summarizeScan } from '@/lib/scanSummary'
import { formatDateTime } from '@/lib/utils'
import './ScanResultsPage.css'

export const ScanResultsPage = (): React.ReactElement => {
  const { id } = useParams<{ id: string }>()
  const scanId = id !== null && id !== undefined ? parseInt(id, 10) : 0

  const { data: scan, isLoading, error } = useGetScan(scanId)

  if (isLoading) {
    return (
      <div className="scan-results__loading">
        <p>Loading scan results...</p>
      </div>
    )
  }

  if (error !== null && error !== undefined) {
    return (
      <div className="scan-results__error">
        <p>Failed to load scan results. Please try again.</p>
        <Link to="/" className="scan-results__back-link">
          Back to Dashboard
        </Link>
      </div>
    )
  }

  if (scan === null || scan === undefined) {
    return (
      <div className="scan-results__error">
        <p>Scan not found.</p>
        <Link to="/" className="scan-results__back-link">
          Back to Dashboard
        </Link>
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
