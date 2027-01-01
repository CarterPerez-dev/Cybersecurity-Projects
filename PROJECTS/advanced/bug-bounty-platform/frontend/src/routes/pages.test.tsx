// ===================
// © AngelaMos | 2026
// pages.test.tsx
//
// Tests for what a page shows when something cannot be loaded
//
// The whole app runs in jsdom, and serve answers in place of the backend. PAGES
// has every page that shows something it has loaded, once for each such thing, with
// the address that is asked for it and a text that shows it. The server answers
// as it does while its database is away.
//
// Tests:
//   What is missing is named with the reason, and it is loaded when asked
//   What is on the page stays there if it cannot be loaded again
//   Only an address without a program or a report behind it says not found
//   One that nothing can have is not asked for, whatever the API has there
//
// Connects to:
//   usePrograms.ts, useReports.ts, useAdmin.ts - load what the pages show
//   load-error.tsx - shown in place of what is missing
//   query.config.ts - has the toast for a page that keeps what it had
//   testing/app.tsx - renders the app, and has serve and the test data
// ===================
// @vitest-environment jsdom

import { fireEvent, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { UserRole } from '@/api/types'
import {
  API_ENDPOINTS,
  HTTP_STATUS,
  PROGRAM_CONSTRAINTS,
  QUERY_KEYS,
  ROUTES,
} from '@/config'
import { queryClient } from '@/core/api'
import {
  type ApiReply,
  type ApiRequest,
  createProgram,
  createProgramSummary,
  createReport,
  createReportSummary,
  createUser,
  listPage,
  openPage,
  serve,
  signIn,
} from '@/testing/app'

const { ADMIN, PROGRAMS, REPORTS } = API_ENDPOINTS

const NO_DATABASE = 'The database does not answer, please try again later'

const program = createProgram(1)
const report = createReport(1)

const DATA: Record<string, unknown> = {
  [PROGRAMS.LIST]: [createProgramSummary(1)],
  [PROGRAMS.MINE]: [createProgramSummary(1)],
  [PROGRAMS.BY_SLUG(program.slug)]: program,
  [REPORTS.LIST]: [createReportSummary(1)],
  [REPORTS.INBOX]: [createReportSummary(1)],
  [REPORTS.BY_ID(report.id)]: report,
  [REPORTS.COMMENTS(report.id)]: [
    {
      id: createReport(2).id,
      created_at: report.created_at,
      updated_at: null,
      report_id: report.id,
      author_id: report.researcher_id,
      content: 'Can you reproduce it?',
      is_internal: false,
    },
  ],
  [REPORTS.STATS]: {
    total_reports: 12,
    accepted_reports: 7,
    total_earned: 123450,
    reputation_score: 90,
  },
  [ADMIN.USERS.LIST]: [createUser(1)],
  [ADMIN.PROGRAMS.LIST]: [
    {
      ...createProgramSummary(1),
      company_email: 'acme@example.com',
      company_name: null,
      report_count: 1,
    },
  ],
  [ADMIN.REPORTS.LIST]: [
    {
      ...report,
      program_name: program.name,
      program_slug: program.slug,
      researcher_email: 'ann@example.com',
      researcher_name: null,
    },
  ],
  [ADMIN.STATS]: {
    total_users: 3,
    total_researchers: 1,
    total_companies: 1,
    total_programs: 2,
    active_programs: 1,
    total_reports: 6,
    reports_by_status: {},
    total_bounties_paid: 9950,
    reports_this_month: 5,
    new_users_this_month: 3,
  },
}

const PAGES = [
  [ROUTES.DASHBOARD, 'stats', REPORTS.STATS, '$1,234.50'],
  [ROUTES.DASHBOARD, 'reports', REPORTS.LIST, 'Report 1'],
  [ROUTES.PROGRAMS.LIST, 'programs', PROGRAMS.LIST, 'Program 1'],
  [
    ROUTES.PROGRAMS.DETAIL(program.slug),
    'program',
    PROGRAMS.BY_SLUG(program.slug),
    'Program 1',
  ],
  [
    ROUTES.PROGRAMS.SUBMIT(program.slug),
    'program',
    PROGRAMS.BY_SLUG(program.slug),
    'Back to Program 1',
  ],
  [ROUTES.REPORTS.LIST, 'stats', REPORTS.STATS, '$1,234.50'],
  [ROUTES.REPORTS.LIST, 'reports', REPORTS.LIST, 'Report 1'],
  [
    ROUTES.REPORTS.DETAIL(report.id),
    'report',
    REPORTS.BY_ID(report.id),
    'Report 1',
  ],
  [
    ROUTES.REPORTS.DETAIL(report.id),
    'comments',
    REPORTS.COMMENTS(report.id),
    'Can you reproduce it?',
  ],
  [ROUTES.COMPANY.PROGRAMS, 'programs', PROGRAMS.MINE, 'Program 1'],
  [
    ROUTES.COMPANY.EDIT_PROGRAM(program.slug),
    'program',
    PROGRAMS.BY_SLUG(program.slug),
    'Edit: Program 1',
  ],
  [ROUTES.COMPANY.INBOX, 'inbox', REPORTS.INBOX, 'Report 1'],
  [
    ROUTES.COMPANY.REPORT(report.id),
    'report',
    REPORTS.BY_ID(report.id),
    'Report 1',
  ],
  [
    ROUTES.COMPANY.REPORT(report.id),
    'comments',
    REPORTS.COMMENTS(report.id),
    'Can you reproduce it?',
  ],
  [ROUTES.ADMIN.DASHBOARD, 'platform statistics', ADMIN.STATS, '$99.50'],
  [ROUTES.ADMIN.USERS, 'users', ADMIN.USERS.LIST, 'user1@example.com'],
  [ROUTES.ADMIN.PROGRAMS, 'programs', ADMIN.PROGRAMS.LIST, 'Program 1'],
  [ROUTES.ADMIN.REPORTS, 'reports', ADMIN.REPORTS.LIST, 'Report 1'],
]

const load = ({ url }: ApiRequest): ApiReply => {
  const data = DATA[url]
  return Array.isArray(data) ? listPage(data, { page: 1, size: 20 }) : { data }
}

const openWith = async (
  path: string,
  handle: (request: ApiRequest) => ApiReply
): Promise<void> => {
  signIn(UserRole.ADMIN)
  serve(handle)
  await openPage(path)
}

describe.each(PAGES)('%s with its %s', (path, subject, url, text) => {
  const refuse = (request: ApiRequest): ApiReply =>
    request.url === url
      ? { status: HTTP_STATUS.UNAVAILABLE, data: { detail: NO_DATABASE } }
      : load(request)

  it('says why something is missing, and loads it when asked', async () => {
    let requests = 0
    await openWith(path, (request) => {
      if (request.url === url) requests += 1
      return refuse(request)
    })
    await screen.findByText(`Failed to load ${subject}`)
    expect(screen.getByText(NO_DATABASE)).toBeDefined()
    expect(screen.queryByText(/not found/i)).toBeNull()
    expect(requests).toBe(1)

    serve(load)
    fireEvent.click(screen.getByRole('button', { name: 'Try Again' }))

    await screen.findByText(text)
    expect(screen.queryByText(`Failed to load ${subject}`)).toBeNull()
  })

  it('keeps what it has when it cannot be loaded again', async () => {
    await openWith(path, load)
    await screen.findByText(text)

    serve(refuse)
    queryClient.invalidateQueries()

    await screen.findByText(NO_DATABASE)
    expect(screen.getByText(text)).toBeDefined()
  })
})

describe('address that nothing can have', () => {
  const { DETAIL, SUBMIT } = ROUTES.PROGRAMS
  const { EDIT_PROGRAM, REPORT } = ROUTES.COMPANY

  it.each([
    [DETAIL('mine'), 'Program'],
    [SUBMIT('mine'), 'Program'],
    [EDIT_PROGRAM('mine'), 'Program'],
    [DETAIL('My_Company'), 'Program'],
    [DETAIL('..%2Freports'), 'Program'],
    [DETAIL('a'.repeat(PROGRAM_CONSTRAINTS.SLUG_MAX_LENGTH + 1)), 'Program'],
    [ROUTES.REPORTS.DETAIL('inbox'), 'Report'],
    [ROUTES.REPORTS.DETAIL('stats'), 'Report'],
    [ROUTES.REPORTS.DETAIL('123'), 'Report'],
    [ROUTES.REPORTS.DETAIL(`${report.id}0`), 'Report'],
    [REPORT('inbox'), 'Report'],
    [REPORT('stats'), 'Report'],
  ])('%s names no such %s, and nobody asks for it', async (path, subject) => {
    const asked: string[] = []

    await openWith(path, (request) => {
      asked.push(request.url)
      return load(request)
    })

    await screen.findByText(`${subject} not found`)
    expect(screen.queryByRole('button', { name: 'Try Again' })).toBeNull()
    expect(asked).toEqual([])
  })

  it('is not that of a report whose ID was written in capitals', async () => {
    await openWith(ROUTES.REPORTS.DETAIL(report.id.toUpperCase()), load)

    await screen.findByText('Report 1')
    const copy = queryClient.getQueryData(QUERY_KEYS.REPORTS.BY_ID(report.id))
    expect(copy).toEqual(report)
  })
})

describe.each([HTTP_STATUS.NOT_FOUND, HTTP_STATUS.UNPROCESSABLE])(
  'address that the server answers with a %i',
  (status) => {
    const singles = PAGES.filter(([, subject]) =>
      ['program', 'report'].includes(subject)
    )

    it.each(singles)('%s names no such %s', async (path, subject) => {
      await openWith(path, () => ({ status }))

      await screen.findByText(new RegExp(`^${subject} not found$`, 'i'))
      expect(screen.queryByRole('button', { name: 'Try Again' })).toBeNull()
    })
  }
)
