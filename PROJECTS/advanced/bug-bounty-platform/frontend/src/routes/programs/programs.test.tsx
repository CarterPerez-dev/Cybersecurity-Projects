// ===================
// © AngelaMos | 2026
// programs.test.tsx
//
// Tests for the pages on which a researcher finds a program and reports to it
//
// The whole app runs in jsdom, and serve answers in place of the backend. A
// failure to load one of these pages is tested in pages.test.tsx.
//
// Tests:
//   A card shows how the description starts, or says that there is none
//   A program shows the description of each asset, and rewards to the cent
//   A report is sent with its severity, and leads to the list of reports
//   The text of a report is kept for its program until the report is sent
//   A report that may have arrived, or that has, is not sent twice by mistake
//
// Connects to:
//   programs/index.tsx, programs/[slug]/index.tsx, submit.tsx - under test
//   testing/app.tsx - renders the app, and has serve and the test data
// ===================
// @vitest-environment jsdom

import {
  cleanup,
  fireEvent,
  screen,
  waitFor,
  within,
} from '@testing-library/react'
import { beforeEach, describe, expect, it } from 'vitest'
import { AssetType, type ReportSummary, Severity } from '@/api/types'
import { API_ENDPOINTS, HTTP_STATUS, ROUTES } from '@/config'
import { queryClient } from '@/core/api'
import { router } from '@/core/app/routers'
import {
  type ApiReply,
  createProgram,
  createProgramSummary,
  createReportSummary,
  listPage,
  loseAnswer,
  openPage,
  serve,
  signIn,
} from '@/testing/app'

const CREATED_AT = '2026-01-06T01:01:22.847036Z'

const type = (label: string, value: string): void => {
  fireEvent.change(screen.getByLabelText(label), { target: { value } })
}

const press = (name: string): void => {
  fireEvent.click(screen.getByRole('button', { name }))
}

describe('program list', () => {
  it('shows how each description starts', async () => {
    const programs = [
      createProgramSummary(1, { excerpt: 'All our domains' }),
      createProgramSummary(2),
    ]
    signIn()
    serve(({ params }) => listPage(programs, params))

    await openPage(ROUTES.PROGRAMS.LIST)

    await screen.findByText('All our domains')
    expect(screen.getByText('No description provided')).toBeDefined()
  })
})

describe('program page', () => {
  const program = createProgram(1)

  it.each([true, false])(
    'describes an asset whose place in the scope is %s',
    async (in_scope) => {
      const asset = {
        id: createProgram(2).id,
        created_at: CREATED_AT,
        updated_at: null,
        program_id: program.id,
        asset_type: AssetType.DOMAIN,
        identifier: 'legacy.example.com',
        in_scope,
        description: 'Belongs to a customer',
      }
      signIn()
      serve(() => ({ data: { ...program, assets: [asset] } }))

      await openPage(ROUTES.PROGRAMS.DETAIL(program.slug))

      await screen.findByText(in_scope ? 'In Scope' : 'Out of Scope')
      expect(screen.getByText('Belongs to a customer')).toBeDefined()
    }
  )

  it('shows rewards to the cent', async () => {
    const tier = {
      id: createProgram(2).id,
      created_at: CREATED_AT,
      updated_at: null,
      program_id: program.id,
      severity: Severity.HIGH,
      min_bounty: 9950,
      max_bounty: 100000,
      currency: 'USD',
    }
    signIn()
    serve(() => ({ data: { ...program, reward_tiers: [tier] } }))

    await openPage(ROUTES.PROGRAMS.DETAIL(program.slug))

    expect(await screen.findByText('$99.50 - $1,000')).toBeDefined()
  })
})

describe('report form', () => {
  const programs = [createProgram(1), createProgram(2)]
  let myReports: ReportSummary[] = []

  beforeEach(() => {
    myReports = []
  })

  const openForm = async (
    reply: () => ApiReply = () => ({ status: HTTP_STATUS.CREATED })
  ): Promise<unknown[]> => {
    const sent: unknown[] = []
    signIn()
    serve(({ method, url, params, body }) => {
      if (method === 'POST') {
        sent.push(body)
        return reply()
      }
      const program = programs.find(
        ({ slug }) => url === API_ENDPOINTS.PROGRAMS.BY_SLUG(slug)
      )
      return program
        ? { data: program }
        : listPage(myReports, { ...params, size: 20 })
    })
    await openPage(ROUTES.PROGRAMS.SUBMIT(programs[0].slug))
    await screen.findByLabelText('Title')
    return sent
  }

  const description = async (): Promise<string> =>
    (await screen.findByLabelText<HTMLTextAreaElement>('Description')).value

  it('sends what was typed, forgets it and leads to the reports', async () => {
    const sent = await openForm()
    type('Title', 'XSS in the search')
    type('Severity Assessment', Severity.HIGH)
    type('Description', 'The query is not escaped')
    type('Steps to Reproduce', '1. Search for a tag')

    press('Submit Report')

    await screen.findByText('No reports submitted yet')
    expect(sent).toEqual([
      {
        program_id: programs[0].id,
        title: 'XSS in the search',
        description: 'The query is not escaped',
        steps_to_reproduce: '1. Search for a tag',
        severity_submitted: Severity.HIGH,
      },
    ])
    expect(JSON.stringify({ ...localStorage })).not.toContain('not escaped')
    await router.navigate(ROUTES.PROGRAMS.SUBMIT(programs[0].slug))
    expect(await description()).toBe('')
  })

  it('keeps the text and names the reason if the server refuses it', async () => {
    const reason = 'This program is not accepting submissions'
    await openForm(() => ({
      status: HTTP_STATUS.UNPROCESSABLE,
      data: { detail: reason },
    }))
    type('Title', 'XSS in the search')
    type('Description', 'The query is not escaped')

    press('Submit Report')

    await screen.findByText(`Failed to submit report: ${reason}`)
    expect(await description()).toBe('The query is not escaped')
    expect(screen.queryByText(/may have arrived/)).toBeNull()
  })

  const submitWithoutAnswer = async (end: () => ApiReply): Promise<void> => {
    await openForm(end)
    type('Title', ' XSS in the search ')
    type('Description', 'The query is not escaped')
    press('Submit Report')
    await screen.findByText(/^(Unable to connect|Something went wrong)/)
  }

  const hrefIn = (notice: HTMLElement): string | null =>
    within(notice).getByRole('link').getAttribute('href')

  it.each([
    ['there is no answer', loseAnswer],
    ['the gateway gives up', () => ({ status: HTTP_STATUS.UNAVAILABLE })],
  ])('says if %s that the report may have arrived, and where', async (_, end) => {
    await submitWithoutAnswer(end)

    const notice = await screen.findByText(/^Your report may have arrived/)
    expect(hrefIn(notice)).toBe(ROUTES.REPORTS.LIST)
    expect(await description()).toBe('The query is not escaped')
  })

  it('leads to a report that has arrived without an answer, also later', async () => {
    const arrived = createReportSummary(3, {
      title: 'XSS in the search',
      program_id: programs[0].id,
    })
    await submitWithoutAnswer(() => {
      myReports = [arrived]
      return loseAnswer()
    })
    const notice = await screen.findByText(/^You have already sent a report/)
    expect(hrefIn(notice)).toBe(ROUTES.REPORTS.DETAIL(arrived.id))
    expect(screen.queryByText(/may have arrived/)).toBeNull()

    cleanup()
    queryClient.clear()
    await openForm()

    await screen.findByText(/^You have already sent a report/)
    type('Title', 'XSS in the comments')
    expect(screen.queryByText(/^You have already sent/)).toBeNull()
  })

  it('does not take a report to another program for the same one', async () => {
    myReports = [
      createReportSummary(3, {
        title: 'XSS in the search',
        program_id: programs[1].id,
      }),
    ]
    await openForm()

    type('Title', 'XSS in the search')

    await waitFor(() => expect(queryClient.isFetching()).toBe(0))
    expect(screen.queryByText(/^You have already sent/)).toBeNull()
  })

  it('has a text of its own for each program', async () => {
    await openForm()
    type('Description', 'For the first program')

    await router.navigate(ROUTES.PROGRAMS.SUBMIT(programs[1].slug))
    await screen.findByText('Back to Program 2')
    expect(await description()).toBe('')
    type('Description', 'For the second program')

    await router.navigate(ROUTES.PROGRAMS.SUBMIT(programs[0].slug))
    await screen.findByText('Back to Program 1')
    expect(await description()).toBe('For the first program')
  })

  it.each([
    [HTTP_STATUS.TOO_MANY_REQUESTS, /^Too many requests/],
    [HTTP_STATUS.NOT_FOUND, /^The requested resource was not found/],
  ])(
    'stays open when the program cannot be loaded again after a %i',
    async (status, toast) => {
      await openForm()
      type('Description', 'half a sentence')

      serve(() => ({ status }))
      queryClient.invalidateQueries()

      await screen.findByText(toast)
      expect(screen.getByDisplayValue('half a sentence')).toBeDefined()
    }
  )
})
