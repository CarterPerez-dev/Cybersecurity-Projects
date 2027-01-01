// ===================
// © AngelaMos | 2026
// dashboard.test.tsx
//
// Tests for the numbers and the latest reports on two pages of a researcher
//
// The whole app runs in jsdom, and serve answers in place of the backend. The
// dashboard and the list of reports load the same two things. How each of them
// is loaded again is tested in pages.test.tsx.
//
// Tests:
//   Earnings and bounties are shown with their cents
//   Numbers that are missing are no zeros, and the reports are still there
//   Reports that are missing are not taken for an empty list
//
// Connects to:
//   dashboard/index.tsx, reports/index.tsx - the pages under test
//   testing/app.tsx - renders the app, and has serve and the test data
// ===================
// @vitest-environment jsdom

import { screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { ReportStatus } from '@/api/types'
import { API_ENDPOINTS, HTTP_STATUS, ROUTES } from '@/config'
import {
  type ApiReply,
  createReportSummary,
  listPage,
  openPage,
  serve,
  signIn,
} from '@/testing/app'

const STATS = {
  total_reports: 12,
  accepted_reports: 7,
  total_earned: 123450,
  reputation_score: 90,
}

const report = createReportSummary(1, {
  status: ReportStatus.ACCEPTED,
  bounty_amount: 9950,
})

const refused: ApiReply = { status: HTTP_STATUS.TOO_MANY_REQUESTS }

const openWith = async (
  path: string,
  stats: () => ApiReply,
  reports: () => ApiReply
): Promise<void> => {
  signIn()
  serve(({ url }) => (url === API_ENDPOINTS.REPORTS.STATS ? stats() : reports()))
  await openPage(path)
}

const loadedStats = (): ApiReply => ({ data: STATS })
const loadedReports = (): ApiReply => listPage([report], { page: 1, size: 5 })

describe.each([ROUTES.DASHBOARD, ROUTES.REPORTS.LIST])('%s', (path) => {
  it('shows what was earned to the cent', async () => {
    await openWith(path, loadedStats, loadedReports)

    await screen.findByText('$1,234.50')
    expect(await screen.findByText('Report 1')).toBeDefined()
  })

  it('has the reports while the numbers are missing', async () => {
    await openWith(path, () => refused, loadedReports)

    await screen.findByText('Failed to load stats')
    await screen.findByText('Report 1')
    expect(screen.queryByText('$0')).toBeNull()
  })

  it('does not take reports that are missing for an empty list', async () => {
    await openWith(path, loadedStats, () => refused)

    await screen.findByText('Failed to load reports')
    expect(screen.queryByText(/^No reports/)).toBeNull()
  })
})

describe('list of reports', () => {
  it('has a bounty of 0 and no bounty as two things', async () => {
    const reports = [
      createReportSummary(1, { bounty_amount: 0 }),
      createReportSummary(2, { bounty_amount: 9950 }),
      createReportSummary(3),
    ]
    await openWith(ROUTES.REPORTS.LIST, loadedStats, () =>
      listPage(reports, { page: 1, size: 20 })
    )

    const rows = await screen.findAllByRole('link', { name: /^Report \d/ })

    expect(rows.map((row) => row.lastElementChild?.textContent)).toEqual([
      '$0',
      '$99.50',
      '-',
    ])
  })
})
