// ===================
// © AngelaMos | 2026
// company.test.tsx
//
// Tests for the pages on which a company manages its programs and reports
//
// The whole app runs in jsdom, and serve answers in place of the backend. Some
// tests change the data behind an open page, as an admin or another tab would.
//
// Tests:
//   Both lists lead to the oldest entry, and one page alone has no buttons
//   A new program needs a name and a valid slug, and a refusal is explained
//   Edit and triage can clear a field, and undo nothing that others have saved
//   Triage offers the current status and what can follow it
//
// Connects to:
//   inbox/index.tsx, company/programs/index.tsx - the two lists
//   new.tsx, edit.tsx, company/reports/[id].tsx - the three forms
//   testing/app.tsx - renders the app, and has serve and the test data
// ===================
// @vitest-environment jsdom

import { cleanup, fireEvent, screen, waitFor } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import {
  type ProgramDetail,
  ProgramStatus,
  type ReportDetail,
  ReportStatus,
  Severity,
} from '@/api/types'
import { HTTP_STATUS, PAGINATION, ROUTES } from '@/config'
import { queryClient } from '@/core/api'
import {
  type ApiReply,
  createProgram,
  createProgramSummary,
  createReport,
  createReportSummary,
  listPage,
  openPage,
  serve,
  signIn,
} from '@/testing/app'

const TOTAL = PAGINATION.DEFAULT_SIZE + 3

const type = (label: string, value: string): void => {
  fireEvent.change(screen.getByLabelText(label), { target: { value } })
}

const press = (name: string): void => {
  fireEvent.click(screen.getByRole('button', { name }))
}

const reports = Array.from({ length: TOTAL }, (_, i) =>
  createReportSummary(i + 1)
)
const programs = Array.from({ length: TOTAL }, (_, i) =>
  createProgramSummary(i + 1)
)

const pageButton = (name: string): HTMLButtonElement =>
  screen.getByRole('button', { name })

describe('company lists', () => {
  it.each([
    [ROUTES.COMPANY.INBOX, reports, 'Report'],
    [ROUTES.COMPANY.PROGRAMS, programs, 'Program'],
  ])('%s reaches the oldest entry', async (path, entries, label) => {
    signIn()
    serve(({ params }) => listPage<unknown>(entries, params))
    await openPage(path)
    await screen.findByText(`${label} 1`)
    expect(pageButton('Previous').disabled).toBe(true)

    fireEvent.click(pageButton('Next'))

    await screen.findByText(`${label} ${TOTAL}`)
    expect(screen.queryByText(`${label} 1`)).toBeNull()
    expect(screen.getByText('Page 2 of 2')).toBeDefined()
    expect(pageButton('Next').disabled).toBe(true)
  })

  it.each([
    [ROUTES.COMPANY.INBOX, reports, 'Report 1'],
    [ROUTES.COMPANY.PROGRAMS, programs, 'Program 1'],
  ])('%s has no paging for a single page', async (path, entries, first) => {
    signIn()
    serve(({ params }) => listPage<unknown>(entries.slice(0, 2), params))

    await openPage(path)

    await screen.findByText(first)
    expect(screen.queryByRole('button', { name: 'Next' })).toBeNull()
  })
})

describe('new program page', () => {
  const openForm = async (reply: ApiReply = {}): Promise<void> => {
    signIn()
    serve(() => reply)
    await openPage(ROUTES.COMPANY.NEW_PROGRAM)
    await screen.findByLabelText('URL Slug')
  }

  it.each([
    ['my-company-2', true],
    ['My_Company', false],
    ['my company', false],
  ])('checks the slug %s before it is sent', async (slug, isValid) => {
    await openForm()

    type('URL Slug', slug)

    const field = screen.getByLabelText<HTMLInputElement>('URL Slug')
    expect(field.checkValidity()).toBe(isValid)
  })

  it('says why the server refuses a slug', async () => {
    const reason = "'mine' is reserved, choose another slug"
    await openForm({
      status: HTTP_STATUS.UNPROCESSABLE,
      data: { detail: [{ msg: reason, type: 'value_error' }] },
    })

    type('Program Name', 'Mine')
    press('Create Program')

    await screen.findByText(`Failed to create program: ${reason}`)
  })

  it('needs a name that is more than spaces', async () => {
    await openForm()

    type('Program Name', '   ')
    type('URL Slug', 'acme')

    expect(pageButton('Create Program').disabled).toBe(true)
  })
})

describe('edit program page', () => {
  const REWARD = {
    severity: Severity.CRITICAL,
    min_bounty: 100000,
    max_bounty: 500000,
  }

  const tier = {
    ...REWARD,
    id: '019b0000-0000-7000-8000-000000000050',
    created_at: '2026-01-06T01:01:22.847036Z',
    updated_at: null,
    program_id: createProgram(1).id,
    currency: 'USD',
  }

  const openProgram = async (
    current: () => ProgramDetail,
    sent: unknown[] = []
  ): Promise<void> => {
    signIn()
    serve(({ method, body }) => {
      if (method === 'GET') return { data: current() }
      sent.push(body)
      return { data: method === 'PUT' ? body : current() }
    })
    await openPage(ROUTES.COMPANY.EDIT_PROGRAM(current().slug))
    await screen.findByText(`Edit: ${current().name}`)
  }

  const firstReward = (): string[] =>
    ['Min', 'Max'].map(
      (label) => screen.getAllByPlaceholderText<HTMLInputElement>(label)[0].value
    )

  it('can empty the description and the rules', async () => {
    const program = createProgram(1, {
      description: 'All our domains',
      rules: 'No denial of service',
    })
    const sent: unknown[] = []
    await openProgram(() => program, sent)

    type('Description', '')
    type('Rules', '  ')
    press('Save Changes')

    await screen.findByText('Program "Program 1" updated successfully')
    expect(sent).toEqual([{ description: null, rules: null }])
  })

  it('does not reopen a program that an admin has closed meanwhile', async () => {
    let program = createProgram(1)
    const sent: unknown[] = []
    await openProgram(() => program, sent)

    program = { ...program, name: 'Moderated', status: ProgramStatus.CLOSED }
    queryClient.invalidateQueries()
    await screen.findByText('Edit: Moderated')
    type('Description', 'All our domains')
    press('Save Changes')

    await screen.findByText('Program "Moderated" updated successfully')
    expect(sent).toEqual([{ description: 'All our domains' }])
  })

  it('shows the rewards of the server after an earlier visit', async () => {
    let program = createProgram(1)
    const sent: unknown[] = []
    await openProgram(() => program)
    cleanup()
    queryClient.clear()
    program = { ...program, reward_tiers: [tier] }

    await openProgram(() => program, sent)
    const shown = firstReward()
    press('Save Rewards')

    await screen.findByText('Reward tiers updated successfully')
    expect(shown).toEqual(['1000', '5000'])
    expect(sent).toEqual([[REWARD]])
  })

  it('shows rewards that are saved elsewhere while it is open', async () => {
    let program = createProgram(1)
    await openProgram(() => program)

    program = { ...program, reward_tiers: [tier] }
    queryClient.invalidateQueries()

    await waitFor(() => expect(firstReward()).toEqual(['1000', '5000']))
  })
})

describe('triage page', () => {
  const openReport = async (
    status: ReportStatus,
    triage: () => ApiReply = () => ({})
  ): Promise<HTMLSelectElement> => {
    const report = createReport(1, { status })
    signIn()
    serve(({ method }) => (method === 'PATCH' ? triage() : { data: report }))
    await openPage(ROUTES.COMPANY.REPORT(report.id))
    return screen.findByLabelText<HTMLSelectElement>('Status')
  }

  it.each([
    [ReportStatus.NEW, ['New', 'Triaging']],
    [
      ReportStatus.TRIAGING,
      [
        'Triaging',
        'Needs More Info',
        'Accepted',
        'Duplicate',
        'Informative',
        'N/A',
      ],
    ],
    [ReportStatus.ACCEPTED, ['Accepted', 'Resolved']],
    [ReportStatus.DISCLOSED, ['Disclosed']],
  ])('offers what can follow %s', async (status, labels) => {
    const select = await openReport(status)

    expect(Array.from(select.options, (option) => option.text)).toEqual(labels)
  })

  it('forgets the chosen status once the report has moved on', async () => {
    const report = createReport(1, { status: ReportStatus.TRIAGING })
    const sent: unknown[] = []
    let current = report
    signIn()
    serve(({ method, body }) => {
      if (method === 'PATCH') sent.push(body)
      return { data: current }
    })
    await openPage(ROUTES.COMPANY.REPORT(report.id))
    fireEvent.change(await screen.findByLabelText('Status'), {
      target: { value: ReportStatus.DUPLICATE },
    })

    current = { ...report, status: ReportStatus.ACCEPTED }
    queryClient.invalidateQueries()
    await screen.findByRole('option', { name: 'Resolved' })
    fireEvent.click(screen.getByRole('button', { name: 'Update Triage' }))

    await screen.findByText('Report triaged successfully')
    expect(sent).toEqual([{}])
  })

  const openTriage = async (
    current: () => ReportDetail,
    save: (changes: Partial<ReportDetail>) => void
  ): Promise<void> => {
    signIn()
    serve(({ method, body }) => {
      if (method === 'PATCH') save(body)
      return { data: current() }
    })
    await openPage(ROUTES.COMPANY.REPORT(current().id))
    await screen.findByLabelText('Final Severity')
  }

  it('can take back an assessment', async () => {
    const report = createReport(1, {
      status: ReportStatus.TRIAGING,
      severity_final: Severity.CRITICAL,
      cvss_score: 9.8,
      cwe_id: 'CWE-79',
      bounty_amount: 0,
    })
    const sent: unknown[] = []
    await openTriage(
      () => report,
      (changes) => sent.push(changes)
    )

    type('Final Severity', '')
    type('CVSS Score', '')
    type('CWE ID', ' ')
    press('Update Triage')

    await screen.findByText('Report triaged successfully')
    expect(sent).toEqual([
      { severity_final: null, cvss_score: null, cwe_id: null },
    ])
  })

  it('can take back what was saved a moment ago', async () => {
    let report = createReport(1)
    const sent: unknown[] = []
    await openTriage(
      () => report,
      (changes) => {
        sent.push(changes)
        report = { ...report, ...changes }
      }
    )

    for (const [cwe, stored] of [
      ['CWE-79', 'CWE-79'],
      ['', null],
    ]) {
      type('CWE ID', cwe ?? '')
      press('Update Triage')
      await waitFor(() => expect(report.cwe_id).toBe(stored))
      await waitFor(() =>
        expect(pageButton('Update Triage').disabled).toBe(false)
      )
    }

    expect(sent).toEqual([{ cwe_id: 'CWE-79' }, { cwe_id: null }])
  })

  it('keeps the severity that an admin has set meanwhile', async () => {
    let report = createReport(1)
    const sent: unknown[] = []
    await openTriage(
      () => report,
      (changes) => sent.push(changes)
    )

    report = { ...report, severity_final: Severity.CRITICAL }
    queryClient.invalidateQueries()
    await screen.findByText('Critical', { selector: '[data-severity]' })
    type('CWE ID', 'CWE-79')
    press('Update Triage')

    await screen.findByText('Report triaged successfully')
    expect(sent).toEqual([{ cwe_id: 'CWE-79' }])
  })

  it('says why the server refuses a change', async () => {
    const reason = "Cannot transition from 'new' to 'triaging'"
    const select = await openReport(ReportStatus.NEW, () => ({
      status: HTTP_STATUS.UNPROCESSABLE,
      data: { detail: reason },
    }))

    fireEvent.change(select, { target: { value: ReportStatus.TRIAGING } })
    fireEvent.click(screen.getByRole('button', { name: 'Update Triage' }))

    await screen.findByText(`Failed to triage report: ${reason}`)
  })
})
