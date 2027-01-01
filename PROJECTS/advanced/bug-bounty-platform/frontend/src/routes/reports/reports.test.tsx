// ===================
// © AngelaMos | 2026
// reports.test.tsx
//
// Tests for a report: its comments, and the edit by its researcher
//
// Most tests of the comments run on the report pages of both sides. openThread
// serves comments as the backend does, 20 at a time and the newest first. post
// waits for its button, which can be used once the page knows of the text in the
// store.
//
// Tests:
//   Each comment says who wrote it, and a report without any says so
//   Pages start with the newest comments, and a new one leads back there
//   A new comment is shown, also if an older list arrives after it
//   Only the company is offered internal notes, and only on its own page
//   A report stays readable for both sides if its comments cannot be loaded
//   A comment is still there if the server refuses it, or the report is not
//   The researcher sees the bounty to the cent
//   A researcher can edit an open report, and sends only what was changed
//   The form stays open as long as something is not saved, and no longer
//   What was saved from another browser stays, and the own text is not lost
//   An own save is told from one of others, also if its answer was lost
//   What gave way to a change by others stays aside, whatever another tab writes
//
// Connects to:
//   comments.tsx, pagination.tsx, report-form.tsx - under test
//   reports/[id]/index.tsx, company/reports/[id].tsx - the pages around them
//   testing/app.tsx - renders the app, and has serve and the test data
// ===================
// @vitest-environment jsdom

import {
  act,
  cleanup,
  fireEvent,
  screen,
  waitFor,
  within,
} from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import {
  type Comment,
  type ReportDetail,
  ReportStatus,
  Severity,
  UserRole,
} from '@/api/types'
import { API_ENDPOINTS, HTTP_STATUS, PAGINATION, ROUTES } from '@/config'
import { queryClient } from '@/core/api'
import { router } from '@/core/app/routers'
import {
  type ApiReply,
  createReport,
  createUser,
  holdAnswer,
  listPage,
  openPage,
  serve,
  signIn,
  storeInOtherTab,
} from '@/testing/app'

const COMPANY = 1
const RESEARCHER = 2

const PER_PAGE = 20
const TOTAL = PER_PAGE + 3

const report = createReport(1, { researcher_id: createUser(RESEARCHER).id })

const createComment = (
  number: number,
  author: number,
  fields: Partial<Comment> = {}
): Comment => ({
  id: createUser(number).id,
  created_at: '2026-01-06T01:01:22.847036Z',
  updated_at: null,
  report_id: report.id,
  author_id: createUser(author).id,
  content: `Comment ${number}`,
  is_internal: false,
  ...fields,
})

const createThread = (length: number): Comment[] =>
  Array.from({ length }, (_, i) => createComment(i + 1, RESEARCHER))

const openThread = async (
  reader: number,
  path: (id: string) => string,
  thread: Comment[],
  lineOfFirstPage?: Promise<void>
): Promise<void> => {
  let comments = thread
  let line = lineOfFirstPage
  signIn(UserRole.USER, reader)
  serve(async ({ method, url, params, body }) => {
    if (url !== API_ENDPOINTS.REPORTS.COMMENTS(report.id)) return { data: report }
    if (method === 'GET') {
      const newestFirst = [...comments].reverse()
      const arrival = line
      line = undefined
      await arrival
      return listPage(newestFirst, { ...params, size: PER_PAGE })
    }
    const created = createComment(comments.length + 1, reader, body)
    comments = [...comments, created]
    return { status: HTTP_STATUS.CREATED, data: created }
  })
  await openPage(path(report.id))
}

const shown = (): (string | null)[] =>
  screen.getAllByText(/^Comment \d+$/).map((comment) => comment.textContent)

const names = (first: number, last: number): string[] =>
  Array.from({ length: last - first + 1 }, (_, i) => `Comment ${first + i}`)

const button = (name: string): HTMLButtonElement =>
  screen.getByRole('button', { name })

const commentField = (): HTMLTextAreaElement =>
  screen.getByPlaceholderText<HTMLTextAreaElement>('Add a comment...')

const write = (text: string): void => {
  fireEvent.change(commentField(), { target: { value: text } })
}

const post = async (text: string): Promise<void> => {
  write(text)
  await waitFor(() => expect(button('Post Comment').disabled).toBe(false))
  fireEvent.click(button('Post Comment'))
}

afterEach(() => {
  vi.unstubAllGlobals()
})

const READERS: [string, number, (id: string) => string][] = [
  ['researcher', RESEARCHER, ROUTES.REPORTS.DETAIL],
  ['company', COMPANY, ROUTES.COMPANY.REPORT],
]

describe.each(READERS)('comments on a report for the %s', (_, reader, path) => {
  it('tell who wrote them', async () => {
    const authors =
      reader === COMPANY ? ['Researcher', 'You'] : ['You', 'Program team']

    await openThread(reader, path, [
      createComment(1, RESEARCHER),
      createComment(2, COMPANY),
    ])

    const contents = await screen.findAllByText(/^Comment \d$/)
    contents.forEach((content, i) => {
      const comment = within(content.parentElement as HTMLElement)
      expect(comment.getByText(authors[i])).toBeDefined()
    })
    expect(contents).toHaveLength(authors.length)
    expect(screen.queryByRole('button', { name: 'Older' })).toBeNull()
  })

  it('start with the newest ones and lead back to the first', async () => {
    await openThread(reader, path, createThread(TOTAL))

    await screen.findByText(`Comment ${TOTAL}`)
    expect(screen.getByText(`Comments (${TOTAL})`)).toBeDefined()
    expect(shown()).toEqual(names(TOTAL - PER_PAGE + 1, TOTAL))
    expect(button('Newer').disabled).toBe(true)

    fireEvent.click(button('Older'))

    await screen.findByText('Comment 1')
    expect(shown()).toEqual(names(1, TOTAL - PER_PAGE))
    expect(button('Older').disabled).toBe(true)
  })

  it('show a new one wherever the reader was before', async () => {
    await openThread(reader, path, createThread(TOTAL))
    await screen.findByText(`Comment ${TOTAL}`)
    fireEvent.click(button('Older'))
    await screen.findByText('Comment 1')

    await post(`Comment ${TOTAL + 1}`)

    await screen.findByText(`Comments (${TOTAL + 1})`)
    expect(shown().at(-1)).toBe(`Comment ${TOTAL + 1}`)
    expect(screen.getByText(`Page ${PAGINATION.DEFAULT_PAGE} of 2`)).toBeDefined()
    expect(commentField().value).toBe('')
  })

  it('show one that is posted while the first page is still on its way', async () => {
    const slowLine = holdAnswer()
    await openThread(reader, path, [], slowLine.isGiven)
    await screen.findByText('Loading comments...')

    await post('Comment 1')
    await screen.findByText('Comment added successfully')
    slowLine.give()

    await waitFor(() => expect(queryClient.isFetching()).toBe(0))
    await screen.findByText('Comments (1)')
    expect(shown()).toEqual(['Comment 1'])
  })

  it('say so when there are none', async () => {
    await openThread(reader, path, [])

    await screen.findByText('No comments yet')
    expect(screen.getByText('Comments (0)')).toBeDefined()
  })

  it('can be missing while the report is readable, and are loaded when asked', async () => {
    let comments: ApiReply = { status: HTTP_STATUS.FORBIDDEN }
    signIn(UserRole.USER, reader)
    serve(({ url }) =>
      url === API_ENDPOINTS.REPORTS.COMMENTS(report.id)
        ? comments
        : { data: report }
    )
    await openPage(path(report.id))

    await screen.findByText('Failed to load comments')
    expect(screen.getByText(report.description)).toBeDefined()
    comments = listPage(createThread(1), { page: 1, size: PER_PAGE })
    fireEvent.click(button('Try Again'))

    await screen.findByText('Comment 1')
  })

  it('are kept until they are posted, whatever the server says', async () => {
    await openThread(reader, path, [])
    await screen.findByText('No comments yet')
    write('Can you send a screenshot?')

    serve(() => ({ status: HTTP_STATUS.TOO_MANY_REQUESTS }))
    await queryClient.invalidateQueries()
    fireEvent.click(button('Post Comment'))
    await waitFor(() => expect(button('Post Comment').disabled).toBe(false))

    expect(commentField().value).toBe('Can you send a screenshot?')
    expect(screen.getByText(report.description)).toBeDefined()
  })
})

describe('internal notes', () => {
  const NOTE = 'Internal note (hidden from researcher)'

  it('can be written by the company', async () => {
    await openThread(COMPANY, ROUTES.COMPANY.REPORT, [])
    await screen.findByText('No comments yet')

    fireEvent.click(screen.getByLabelText(NOTE))
    await post('Known since May')

    await screen.findByText('Internal')
    expect(screen.getByText('Known since May')).toBeDefined()
    expect(screen.getByLabelText<HTMLInputElement>(NOTE).checked).toBe(false)
  })

  it('are not offered to the researcher', async () => {
    await openThread(RESEARCHER, ROUTES.REPORTS.DETAIL, [])

    await screen.findByText('No comments yet')
    expect(screen.queryByLabelText(NOTE)).toBeNull()
  })

  it('stay on their page while the company writes to the researcher', async () => {
    await openThread(COMPANY, ROUTES.COMPANY.REPORT, [])
    await screen.findByText('No comments yet')
    write('Known since May')
    fireEvent.click(screen.getByLabelText(NOTE))

    await router.navigate(ROUTES.REPORTS.DETAIL(report.id))
    await waitFor(() => expect(screen.queryByLabelText(NOTE)).toBeNull())
    expect(commentField().value).toBe('')
    await post('We are looking into it')
    await screen.findByText('Comments (1)')
    expect(screen.queryByText('Internal')).toBeNull()

    await router.navigate(ROUTES.COMPANY.REPORT(report.id))
    const note = await screen.findByLabelText<HTMLInputElement>(NOTE)
    expect(note.checked).toBe(true)
    expect(commentField().value).toBe('Known since May')
  })
})

describe('report page of the researcher', () => {
  it.each([
    [0, '$0'],
    [9950, '$99.50'],
    [123405, '$1,234.05'],
  ])('shows a bounty of %i cents as %s', async (bounty_amount, amount) => {
    signIn(UserRole.USER, RESEARCHER)
    serve(() => ({ data: { ...report, bounty_amount } }))

    await openPage(ROUTES.REPORTS.DETAIL(report.id))

    expect(await screen.findByText(amount)).toBeDefined()
  })
})

describe('edit of a report by its researcher', () => {
  const written = createReport(1, {
    researcher_id: report.researcher_id,
    steps_to_reproduce: '1. Search for a tag',
    impact: 'Takes over a session',
  })

  const openReport = async (
    fields: Partial<ReportDetail> = {},
    refusal?: ApiReply
  ): Promise<unknown[]> => {
    let current: ReportDetail = { ...written, ...fields }
    const sent: unknown[] = []
    signIn(UserRole.USER, RESEARCHER)
    serve(({ method, url, params, body }) => {
      if (url === API_ENDPOINTS.REPORTS.COMMENTS(report.id)) {
        return listPage([], { ...params, size: PER_PAGE })
      }
      if (method === 'PATCH') {
        sent.push(body)
        if (refusal) return refusal
        current = { ...current, ...body }
      }
      return { data: current }
    })
    await openPage(ROUTES.REPORTS.DETAIL(report.id))
    await screen.findByText('No comments yet')
    return sent
  }

  const type = (label: string, value: string): void => {
    fireEvent.change(screen.getByLabelText(label), { target: { value } })
  }

  it('starts with the text of the report and sends what was changed', async () => {
    const sent = await openReport()
    fireEvent.click(button('Edit Report'))
    expect(screen.getByDisplayValue(written.title)).toBeDefined()
    expect(screen.getByDisplayValue(written.description)).toBeDefined()

    type('Severity Assessment', Severity.CRITICAL)
    type('Impact', 'Takes over any account')
    fireEvent.click(button('Save Changes'))

    await screen.findByText('Takes over any account')
    expect(sent).toEqual([
      {
        severity_submitted: Severity.CRITICAL,
        impact: 'Takes over any account',
      },
    ])
    expect(button('Edit Report')).toBeDefined()
  })

  it.each([
    ['Steps to Reproduce', 'steps_to_reproduce'],
    ['Impact', 'impact'],
  ])('takes away the %s when only spaces are left', async (heading, field) => {
    const sent = await openReport()
    fireEvent.click(button('Edit Report'))

    type(heading, '  ')
    fireEvent.click(button('Save Changes'))

    await waitFor(() => expect(button('Edit Report')).toBeDefined())
    expect(sent).toEqual([{ [field]: null }])
    expect(screen.queryByText(heading)).toBeNull()
  })

  it.each([
    [ReportStatus.NEW, true],
    [ReportStatus.TRIAGING, true],
    [ReportStatus.NEEDS_MORE_INFO, true],
    [ReportStatus.ACCEPTED, false],
    [ReportStatus.DUPLICATE, false],
    [ReportStatus.RESOLVED, false],
  ])('is offered for the status %s: %s', async (status, isOffered) => {
    await openReport({ status })

    const offered = screen.queryByRole('button', { name: 'Edit Report' })

    expect(offered !== null).toBe(isOffered)
  })

  it('is offered to nobody who has not written the report', async () => {
    await openReport({ researcher_id: createUser(COMPANY).id })

    expect(screen.queryByRole('button', { name: 'Edit Report' })).toBeNull()
  })

  it('keeps the text when the company has decided in the meantime', async () => {
    const reason = 'This report is closed, its text can no longer be changed'
    await openReport(
      {},
      { status: HTTP_STATUS.CONFLICT, data: { detail: reason } }
    )
    fireEvent.click(button('Edit Report'))

    type('Impact', 'Takes over any account')
    fireEvent.click(button('Save Changes'))
    await screen.findByText(`Failed to update report: ${reason}`)
    serve(() => ({ data: { ...written, status: ReportStatus.ACCEPTED } }))
    queryClient.invalidateQueries()

    await screen.findByText('Accepted')
    expect(screen.getByDisplayValue('Takes over any account')).toBeDefined()
  })

  const expectFormToClose = async (): Promise<void> => {
    await waitFor(() => expect(button('Edit Report')).toBeDefined())
  }

  describe('that is being saved', () => {
    let current: ReportDetail
    let sent: unknown[]
    let isAnswerLost: boolean
    let lineOfNextCopy: Promise<void> | undefined

    const openForm = async (): Promise<() => void> => {
      const answer = holdAnswer()
      current = written
      sent = []
      isAnswerLost = false
      lineOfNextCopy = undefined
      signIn(UserRole.USER, RESEARCHER)
      serve(async ({ method, url, params, body }) => {
        if (url === API_ENDPOINTS.REPORTS.COMMENTS(report.id)) {
          return listPage([], { ...params, size: PER_PAGE })
        }
        if (method === 'GET') {
          const line = lineOfNextCopy
          lineOfNextCopy = undefined
          await line
          return { data: current }
        }
        sent.push(body)
        current = { ...current, ...body }
        await answer.isGiven
        return isAnswerLost
          ? { status: HTTP_STATUS.UNAVAILABLE }
          : { data: current }
      })
      await openPage(ROUTES.REPORTS.DETAIL(report.id))
      fireEvent.click(await screen.findByRole('button', { name: 'Edit Report' }))
      return answer.give
    }

    const save = async (): Promise<void> => {
      fireEvent.click(button('Save Changes'))
      await screen.findByRole('button', { name: 'Saving...' })
    }

    const saveElsewhere = async (
      changes: Partial<ReportDetail>
    ): Promise<void> => {
      current = { ...current, ...changes }
      await queryClient.invalidateQueries()
    }

    const textIn = (label: string): string =>
      screen.getByLabelText<HTMLTextAreaElement>(label).value

    it('never shows the old text again', async () => {
      const giveAnswer = await openForm()
      type('Impact', 'Takes over any account')
      await save()
      const seen: string[] = []
      const observer = new MutationObserver(() => {
        seen.push(document.body.textContent ?? '')
      })
      observer.observe(document.body, { childList: true, subtree: true })

      giveAnswer()

      await expectFormToClose()
      observer.disconnect()
      expect(screen.getByText('Takes over any account')).toBeDefined()
      expect(seen.join()).not.toContain(written.impact)
    })

    it('is closed if the page is left before the answer', async () => {
      const giveAnswer = await openForm()
      type('Impact', 'Takes over any account')
      await save()
      await act(() => router.navigate(ROUTES.SETTINGS))
      giveAnswer()
      await screen.findByText('Report updated successfully')

      await act(() => router.navigate(ROUTES.REPORTS.DETAIL(report.id)))

      await expectFormToClose()
      expect(screen.getByText('Takes over any account')).toBeDefined()
    })

    it('stays closed if it is cancelled before the save fails', async () => {
      vi.stubGlobal('confirm', () => true)
      const giveAnswer = await openForm()
      type('Impact', 'Takes over any account')
      await save()
      fireEvent.click(button('Cancel'))
      await expectFormToClose()
      isAnswerLost = true

      giveAnswer()

      await screen.findByText(/went wrong on our end/)
      await waitFor(() => expect(queryClient.isFetching()).toBe(0))
      expect(button('Edit Report')).toBeDefined()
    })

    it('is closed if only the spaces around a text are removed', async () => {
      const giveAnswer = await openForm()
      type('Impact', '  Takes over any account ')
      await save()

      type('Impact', 'Takes over any account')
      giveAnswer()

      await expectFormToClose()
      expect(sent).toEqual([{ impact: 'Takes over any account' }])
    })

    const CHANGES = [
      {
        field: 'Impact',
        before: { impact: written.impact },
        saved: { impact: 'Takes over any account' },
        others: { impact: 'Reads every message' },
        ofOthers: 'Reads every message',
        old: 'Takes over a session',
        own: 'Takes over any account',
        longer: 'Takes over any account, admins included',
        findNotice: () =>
          screen.queryByText('Takes over any account, admins included', {
            selector: 'p',
          }),
      },
      {
        field: 'Severity Assessment',
        before: { severity_submitted: written.severity_submitted },
        saved: { severity_submitted: Severity.HIGH },
        others: { severity_submitted: Severity.MEDIUM },
        ofOthers: Severity.MEDIUM,
        old: Severity.LOW,
        own: Severity.HIGH,
        longer: Severity.CRITICAL,
        findNotice: () =>
          screen.queryByText(/^Changed in the meantime: Severity Assessment\./),
      },
    ]

    describe.each(CHANGES)('with another $field', (change) => {
      const loseAnswer = async (giveAnswer: () => void): Promise<void> => {
        isAnswerLost = true
        giveAnswer()
        await screen.findByText(/went wrong on our end/)
        isAnswerLost = false
        await queryClient.invalidateQueries()
      }

      it('shows the old one if others go back to it after a lost answer', async () => {
        const giveAnswer = await openForm()
        type(change.field, change.own)
        await save()
        await loseAnswer(giveAnswer)
        expect(textIn(change.field)).toBe(change.own)

        await saveElsewhere(change.before)

        expect(textIn(change.field)).toBe(change.old)
        expect(change.findNotice()).toBeNull()
      })

      it('says so if others go back to the old one after more was typed', async () => {
        const giveAnswer = await openForm()
        type(change.field, change.own)
        await save()
        type(change.field, change.longer)
        await loseAnswer(giveAnswer)
        expect(textIn(change.field)).toBe(change.longer)

        await saveElsewhere(change.before)

        expect(textIn(change.field)).toBe(change.old)
        expect(change.findNotice()).not.toBeNull()
      })

      const expectNoNotice = (): void =>
        expect(
          screen.queryByText(/^Changed in the meantime|Your text is not saved/)
        ).toBeNull()

      const expectLoaded = (): Promise<void> =>
        waitFor(() => expect(queryClient.isFetching()).toBe(0))

      it('gives way to others who go back to theirs after the save', async () => {
        const giveAnswer = await openForm()
        type(change.field, change.own)
        await save()
        await saveElsewhere(change.others)
        expect(textIn(change.field)).toBe(change.ofOthers)
        type(change.field, change.longer)
        current = { ...current, ...change.saved }
        giveAnswer()
        await screen.findByText('Report updated successfully')
        await expectLoaded()
        expect(textIn(change.field)).toBe(change.longer)

        await saveElsewhere(change.others)

        expect(textIn(change.field)).toBe(change.ofOthers)
        expect(change.findNotice()).not.toBeNull()
      })

      it('stays aside when another tab writes its drafts after that', async () => {
        await openForm()
        type(change.field, change.longer)
        await saveElsewhere(change.others)
        await saveElsewhere(change.before)
        expect(change.findNotice()).not.toBeNull()

        storeInOtherTab({ ...localStorage })

        expect(textIn(change.field)).toBe(change.old)
        expect(change.findNotice()).not.toBeNull()
      })

      it('gives way to others who save what did not reach the server', async () => {
        const giveAnswer = await openForm()
        type(change.field, change.own)
        await save()
        current = written
        await loseAnswer(giveAnswer)
        type(change.field, change.old)

        await saveElsewhere(change.saved)

        expect(textIn(change.field)).toBe(change.own)
        expectNoNotice()
      })

      it('knows its own save if something else is saved before that is loaded', async () => {
        const giveAnswer = await openForm()
        type(change.field, change.own)
        await save()
        lineOfNextCopy = holdAnswer().isGiven
        isAnswerLost = true
        giveAnswer()
        await screen.findByText(/went wrong on our end/)
        isAnswerLost = false
        type(change.field, change.old)

        type('Title', 'XSS in the search')
        fireEvent.click(button('Save Changes'))

        await screen.findByText('Report updated successfully')
        await waitFor(() => expect(queryClient.isFetching()).toBe(0))
        expect(textIn(change.field)).toBe(change.old)
        expectNoNotice()
      })
    })

    it('keeps what is typed if the new copy overtakes the answer', async () => {
      const giveAnswer = await openForm()
      type('Impact', 'Takes over any account')
      await save()
      type('Impact', 'Takes over any account, admins included')

      await queryClient.invalidateQueries()
      const impact = screen.getByLabelText<HTMLTextAreaElement>('Impact')
      expect(impact.value).toBe('Takes over any account, admins included')
      expect(impact.readOnly).toBe(false)
      giveAnswer()

      await screen.findByRole('button', { name: 'Save Changes' })
      expect(impact.value).toBe('Takes over any account, admins included')
    })

    it.each([
      ['Steps to Reproduce', '1. Search for a tag'],
      ['Impact', 'Takes over any account'],
    ])('is closed if what is typed in %s is undone', async (field, text) => {
      const giveAnswer = await openForm()
      type('Impact', 'Takes over any account')
      await save()

      type(field, `${text}, `)
      type(field, text)
      giveAnswer()

      await screen.findByText('Report updated successfully')
      await expectFormToClose()
    })

    it.each([
      ['Impact', 'Takes over accounts', 'Takes over any account'],
      ['Severity Assessment', Severity.HIGH, Severity.CRITICAL],
    ])('is closed by a save after a lost one (%s)', async (field, old, now) => {
      const giveAnswer = await openForm()
      type(field, old)
      await save()
      isAnswerLost = true
      type(field, now)
      giveAnswer()
      await screen.findByText(/went wrong on our end/)
      isAnswerLost = false
      await queryClient.invalidateQueries()

      fireEvent.click(button('Save Changes'))

      await expectFormToClose()
      expect(sent).toHaveLength(2)
    })

    it('keeps a severity that is entered again after it was overtaken', async () => {
      const giveAnswer = await openForm()
      type('Severity Assessment', Severity.HIGH)
      current = { ...current, severity_submitted: Severity.CRITICAL }
      await queryClient.invalidateQueries()
      await screen.findByText(/^Changed in the meantime: Severity Assessment\./)
      type('Title', 'XSS in the search')
      await save()

      type('Severity Assessment', Severity.HIGH)
      giveAnswer()

      await screen.findByRole('button', { name: 'Save Changes' })
      expect(screen.getByDisplayValue('High')).toBeDefined()
      expect(screen.queryByText(/^Changed in the meantime/)).toBeNull()
      fireEvent.click(button('Save Changes'))
      await expectFormToClose()
      expect(sent.at(-1)).toEqual({ severity_submitted: Severity.HIGH })
    })
  })

  describe('from two browsers', () => {
    const OWN = 'Takes over any account'
    const NEW = 'Written over a whole day in the other browser'

    const comeBackAfter = async (
      savedElsewhere: Partial<ReportDetail>
    ): Promise<unknown[]> => {
      cleanup()
      queryClient.clear()
      return openReport(savedElsewhere)
    }

    it('sends only what was changed in this one', async () => {
      await openReport()
      fireEvent.click(button('Edit Report'))

      const sent = await comeBackAfter({
        description: NEW,
        severity_submitted: Severity.CRITICAL,
      })
      expect(screen.getByDisplayValue(NEW)).toBeDefined()
      type('Title', 'XSS in the search')
      fireEvent.click(button('Save Changes'))

      await expectFormToClose()
      expect(sent).toEqual([{ title: 'XSS in the search' }])
    })

    it('shows and keeps the text of the other one, next to the own one', async () => {
      await openReport()
      fireEvent.click(button('Edit Report'))
      type('Impact', OWN)

      const sent = await comeBackAfter({ impact: NEW })
      const impact = screen.getByLabelText<HTMLTextAreaElement>('Impact')
      expect(impact.value).toBe(NEW)
      expect(impact.readOnly).toBe(true)
      type('Title', 'XSS in the search')
      fireEvent.click(button('Save Changes'))
      await screen.findByText('Report updated successfully')
      expect(sent).toEqual([{ title: 'XSS in the search' }])
      expect(screen.getByText(OWN)).toBeDefined()

      fireEvent.click(button('Use My Text'))
      expect(impact.value).toBe(OWN)
      expect(impact.readOnly).toBe(false)
      expect(document.activeElement).toBe(impact)
      fireEvent.click(button('Save Changes'))
      await expectFormToClose()
      expect(sent.at(-1)).toEqual({ impact: OWN })
    })

    it('can go on with the text of the other one', async () => {
      await openReport()
      fireEvent.click(button('Edit Report'))
      type('Impact', OWN)
      const sent = await comeBackAfter({ impact: NEW })

      fireEvent.click(button('Discard My Text'))
      expect(screen.queryByText(OWN)).toBeNull()
      type('Impact', `${NEW}, corrected`)
      fireEvent.click(button('Save Changes'))

      await expectFormToClose()
      expect(sent).toEqual([{ impact: `${NEW}, corrected` }])
    })

    it('shows and keeps the severity of the other one, and says so', async () => {
      await openReport()
      fireEvent.click(button('Edit Report'))
      type('Severity Assessment', Severity.HIGH)

      const sent = await comeBackAfter({ severity_submitted: Severity.CRITICAL })
      expect(screen.getByDisplayValue('Critical')).toBeDefined()
      expect(
        screen.getByText(/^Changed in the meantime: Severity Assessment\./)
      ).toBeDefined()
      type('Title', 'XSS in the search')
      fireEvent.click(button('Save Changes'))

      await expectFormToClose()
      expect(sent).toEqual([{ title: 'XSS in the search' }])
    })
  })

  it('asks before it drops a change', async () => {
    const answers = [false, true]
    vi.stubGlobal(
      'confirm',
      vi.fn(() => answers.shift())
    )
    const sent = await openReport()
    fireEvent.click(button('Edit Report'))
    type('Impact', 'Takes over any account')

    fireEvent.click(button('Cancel'))
    expect(screen.getByDisplayValue('Takes over any account')).toBeDefined()
    fireEvent.click(button('Cancel'))

    expect(await screen.findByText('Takes over a session')).toBeDefined()
    expect(sent).toEqual([])
  })

  it('is closed without a question if nothing was changed', async () => {
    const ask = vi.fn()
    vi.stubGlobal('confirm', ask)
    await openReport()
    fireEvent.click(button('Edit Report'))

    fireEvent.click(button('Cancel'))

    expect(await screen.findByText('Takes over a session')).toBeDefined()
    expect(ask).not.toHaveBeenCalled()
  })
})
