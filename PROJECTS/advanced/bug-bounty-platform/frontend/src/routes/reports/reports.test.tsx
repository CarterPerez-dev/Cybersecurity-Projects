// ===================
// © AngelaMos | 2026
// reports.test.tsx
//
// Tests for the comments on a report, for the researcher and for the company
//
// Most of them run on the report pages of both. openThread serves comments as
// the backend does, 20 at a time and the newest first.
//
// Tests:
//   Each comment says who wrote it, and a report without any says so
//   Pages start with the newest comments, and a new one leads back there
//   Only the company is offered internal notes
//   A report stays readable for the researcher if its comments cannot be loaded
//
// Connects to:
//   comments.tsx, pagination.tsx - under test
//   reports/[id]/index.tsx, company/reports/[id].tsx - the pages around them
//   testing/app.tsx - renders the app, and has serve and the test data
// ===================
// @vitest-environment jsdom

import { fireEvent, screen, within } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { type Comment, UserRole } from '@/api/types'
import { API_ENDPOINTS, HTTP_STATUS, PAGINATION, ROUTES } from '@/config'
import {
  createReport,
  createUser,
  listPage,
  openPage,
  serve,
  signIn,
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
  thread: Comment[]
): Promise<void> => {
  let comments = thread
  signIn(UserRole.USER, reader)
  serve(({ method, url, params, body }) => {
    if (url !== API_ENDPOINTS.REPORTS.COMMENTS(report.id)) return { data: report }
    if (method === 'GET') {
      return listPage([...comments].reverse(), { ...params, size: PER_PAGE })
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

const write = (text: string): void => {
  fireEvent.change(screen.getByPlaceholderText('Add a comment...'), {
    target: { value: text },
  })
}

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

    write(`Comment ${TOTAL + 1}`)
    fireEvent.click(button('Post Comment'))

    await screen.findByText(`Comments (${TOTAL + 1})`)
    expect(shown().at(-1)).toBe(`Comment ${TOTAL + 1}`)
    expect(screen.getByText(`Page ${PAGINATION.DEFAULT_PAGE} of 2`)).toBeDefined()
  })

  it('say so when there are none', async () => {
    await openThread(reader, path, [])

    await screen.findByText('No comments yet')
    expect(screen.getByText('Comments (0)')).toBeDefined()
  })
})

describe('internal notes', () => {
  const NOTE = 'Internal note (hidden from researcher)'

  it('can be written by the company', async () => {
    await openThread(COMPANY, ROUTES.COMPANY.REPORT, [])
    await screen.findByText('No comments yet')

    write('Known since May')
    fireEvent.click(screen.getByLabelText(NOTE))
    fireEvent.click(button('Post Comment'))

    await screen.findByText('Internal')
    expect(screen.getByText('Known since May')).toBeDefined()
    expect(screen.getByLabelText<HTMLInputElement>(NOTE).checked).toBe(false)
  })

  it('are not offered to the researcher', async () => {
    await openThread(RESEARCHER, ROUTES.REPORTS.DETAIL, [])

    await screen.findByText('No comments yet')
    expect(screen.queryByLabelText(NOTE)).toBeNull()
  })
})

describe('comments that cannot be loaded', () => {
  it('leave the report readable', async () => {
    signIn(UserRole.USER, RESEARCHER)
    serve(({ url }) =>
      url === API_ENDPOINTS.REPORTS.COMMENTS(report.id)
        ? { status: HTTP_STATUS.FORBIDDEN }
        : { data: report }
    )

    await openPage(ROUTES.REPORTS.DETAIL(report.id))

    await screen.findByText('Failed to load comments')
    expect(screen.getByText(report.description)).toBeDefined()
  })
})
