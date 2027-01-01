// ===================
// © AngelaMos | 2026
// copies.test.tsx
//
// Tests that no page goes on showing what a change has made obsolete
//
// The whole app runs in jsdom, and serve answers in place of the backend. stored has
// what the backend has, by the address that is asked for it. serveStored says what a
// change makes of that, and what the answer to it is. An address in slowLines is
// answered late, with what was stored when it was asked.
//
// Tests:
//   An old answer does not come back on a page that was left while it was loading
//   What a deletion takes along is not found any more, also if it was open before
//   An admin who changes the own account sees that on every page
//   A change loads the whole page again, and not only what it was made on
//   A change is on the page if its answer is lost, and the reason if it is refused
//
// Connects to:
//   query.config.ts - marks the copies after each change, and loads them again
//   usePrograms.ts, useAdmin.ts - forget what a deletion takes along
//   hooks.test.tsx - tests the marks for every hook and every kind of copy
//   testing/app.tsx - renders the app, and has serve and the test data
// ===================
// @vitest-environment jsdom

import { act, fireEvent, screen, waitFor } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import {
  type Comment,
  type ProgramDetail,
  ProgramStatus,
  ReportStatus,
  UserRole,
} from '@/api/types'
import { API_ENDPOINTS, HTTP_STATUS, ROUTES } from '@/config'
import { queryClient } from '@/core/api'
import { router } from '@/core/app/routers'
import {
  type ApiReply,
  type ApiRequest,
  createProgram,
  createProgramRow,
  createReport,
  createUser,
  holdAnswer,
  listPage,
  loseAnswer,
  openPage,
  serve,
  signIn,
} from '@/testing/app'

const { ADMIN, AUTH, PROGRAMS, REPORTS } = API_ENDPOINTS

type Stored = Record<string, unknown>

const admin = createUser(1, { full_name: 'Old Name', role: UserRole.ADMIN })
const acme = createProgram(1, { name: 'Acme', slug: 'acme' })
const beta = createProgram(2, { name: 'Beta', slug: 'beta' })
const report = createReport(3, { title: 'XSS in Acme', program_id: acme.id })
const reportToBeta = createReport(4, {
  title: 'XSS in Beta',
  program_id: beta.id,
})

const createRow = (program: ProgramDetail): object => ({
  ...createProgramRow(1),
  ...program,
})

const WITHOUT_ACME: Stored = {
  [PROGRAMS.LIST]: [beta],
  [PROGRAMS.MINE]: [beta],
  [PROGRAMS.BY_SLUG(acme.slug)]: undefined,
  [REPORTS.INBOX]: [reportToBeta],
  [REPORTS.BY_ID(report.id)]: undefined,
  [ADMIN.PROGRAMS.LIST]: [createRow(beta)],
}

let stored: Stored
let slowLines: Partial<Record<string, Promise<void>>>

const serveStored = (
  changes: Stored = {},
  reply: () => ApiReply = () => ({})
): void => {
  const handle = async ({ method, url }: ApiRequest): Promise<ApiReply> => {
    if (method !== 'GET') {
      stored = { ...stored, ...changes }
      return reply()
    }
    const data = stored[url]
    const line = slowLines[url]
    slowLines[url] = undefined
    await line
    if (data === undefined) return { status: HTTP_STATUS.NOT_FOUND }
    return Array.isArray(data) ? listPage(data, { page: 1, size: 20 }) : { data }
  }
  serve(handle, handle)
}

const visit = (path: string): Promise<void> => act(() => router.navigate(path))

const press = (name: string): void => {
  fireEvent.click(screen.getByRole('button', { name }))
}

const pressFirst = async (name: string): Promise<void> => {
  fireEvent.click((await screen.findAllByRole('button', { name }))[0])
}

const type = async (label: string, value: string): Promise<void> => {
  fireEvent.change(await screen.findByLabelText(label), { target: { value } })
}

const deleteAcme = async (): Promise<void> => {
  serveStored(WITHOUT_ACME)
  await visit(ROUTES.COMPANY.EDIT_PROGRAM(acme.slug))
  await pressFirst('Delete Program')
  await screen.findByText('Program deleted successfully')
}

const deleteAcmeInThePanel = async (): Promise<void> => {
  serveStored(WITHOUT_ACME)
  await visit(ROUTES.ADMIN.PROGRAMS)
  await pressFirst('Delete program')
  press('Delete')
  await screen.findByText('Program deleted successfully')
}

const deleteItsOwnerInThePanel = async (): Promise<void> => {
  serveStored(WITHOUT_ACME)
  await visit(ROUTES.ADMIN.USERS)
  await pressFirst('Delete user')
  press('Delete')
  await screen.findByText('User deleted successfully')
}

const closeAcmeInThePanel = async (): Promise<void> => {
  const data = createRow({ ...acme, status: ProgramStatus.CLOSED })
  serveStored({ [PROGRAMS.LIST]: [beta] }, () => ({ data }))
  await visit(ROUTES.ADMIN.PROGRAMS)
  await pressFirst('Edit program')
  await type('Status', ProgramStatus.CLOSED)
  press('Save')
  await screen.findByText('Program updated successfully')
}

const serveNewName = (): void => {
  const data = { ...admin, full_name: 'New Name' }
  serveStored({ [ADMIN.USERS.LIST]: [data], [AUTH.ME]: data }, () => ({ data }))
}

const renameYourself = async (): Promise<void> => {
  serveNewName()
  await visit(ROUTES.SETTINGS)
  await type('Full Name', 'New Name')
  press('Save Changes')
  await screen.findByText('Profile updated successfully')
}

beforeEach(() => {
  stored = {
    [AUTH.ME]: admin,
    [PROGRAMS.LIST]: [acme, beta],
    [PROGRAMS.MINE]: [acme, beta],
    [PROGRAMS.BY_SLUG(acme.slug)]: acme,
    [REPORTS.INBOX]: [report, reportToBeta],
    [REPORTS.BY_ID(report.id)]: report,
    [REPORTS.COMMENTS(report.id)]: [],
    [ADMIN.USERS.LIST]: [admin],
    [ADMIN.PROGRAMS.LIST]: [createRow(acme), createRow(beta)],
  }
  slowLines = {}
  vi.stubGlobal(
    'confirm',
    vi.fn(() => true)
  )
  signIn(UserRole.ADMIN)
  serveStored()
})

afterEach(() => {
  vi.unstubAllGlobals()
})

describe('page that is left while it is loading', () => {
  it.each([
    {
      page: 'inbox',
      path: ROUTES.COMPANY.INBOX,
      url: REPORTS.INBOX,
      event: 'a program was deleted with its reports',
      change: deleteAcme,
      old: report.title,
      now: reportToBeta.title,
    },
    {
      page: 'list of programs',
      path: ROUTES.PROGRAMS.LIST,
      url: PROGRAMS.LIST,
      event: 'an admin has deleted one of them',
      change: deleteAcmeInThePanel,
      old: acme.name,
      now: beta.name,
    },
    {
      page: 'list of programs',
      path: ROUTES.PROGRAMS.LIST,
      url: PROGRAMS.LIST,
      event: 'an admin has closed one of them',
      change: closeAcmeInThePanel,
      old: acme.name,
      now: beta.name,
    },
    {
      page: 'list of accounts',
      path: ROUTES.ADMIN.USERS,
      url: ADMIN.USERS.LIST,
      event: 'the admin has a new name',
      change: renameYourself,
      old: 'Old Name',
      now: 'New Name',
    },
  ])(
    '($page) shows no old answer after $event',
    async ({ path, url, change, old, now }) => {
      const slowLine = holdAnswer()
      slowLines[url] = slowLine.isGiven
      await openPage(path)
      await waitFor(() => expect(slowLines[url]).toBeUndefined())
      await change()
      await visit(path)

      slowLine.give()

      await waitFor(() => expect(queryClient.isFetching()).toBe(0))
      expect(screen.getByText(now)).toBeDefined()
      expect(screen.queryByText(old)).toBeNull()
    }
  )
})

describe('page that was open before a deletion', () => {
  it.each([
    [
      'report to a program',
      'Report',
      ROUTES.COMPANY.REPORT(report.id),
      deleteAcme,
    ],
    [
      'program that an admin deletes',
      'Program',
      ROUTES.PROGRAMS.DETAIL(acme.slug),
      deleteAcmeInThePanel,
    ],
    [
      'program of a deleted account',
      'Program',
      ROUTES.PROGRAMS.DETAIL(acme.slug),
      deleteItsOwnerInThePanel,
    ],
  ])('says that a %s is not there', async (_, subject, path, change) => {
    await openPage(path)
    await screen.findByRole('heading', { name: /Acme$/ })
    await change()

    await visit(path)

    await screen.findByText(`${subject} not found`)
    expect(screen.queryByText(/Acme/)).toBeNull()
  })
})

describe('own account that is changed in the admin panel', () => {
  it('has the new name in the settings, and everywhere else', async () => {
    serveNewName()
    await openPage(ROUTES.ADMIN.USERS)
    await pressFirst('Edit user')
    await type('Full Name', 'New Name')
    press('Save')
    await screen.findByText('User updated successfully')

    await visit(ROUTES.SETTINGS)

    expect(await screen.findByDisplayValue('New Name')).toBeDefined()
    await visit(ROUTES.DASHBOARD)
    expect(await screen.findByText('Welcome, New Name')).toBeDefined()
  })
})

describe('page on which something is changed', () => {
  const comment: Comment = {
    id: createReport(5).id,
    created_at: report.created_at,
    updated_at: null,
    report_id: report.id,
    author_id: admin.id,
    content: 'Thank you',
    is_internal: false,
  }
  const WITH_COMMENT = { [REPORTS.COMMENTS(report.id)]: [comment] }

  const postComment = async (): Promise<void> => {
    fireEvent.change(await screen.findByPlaceholderText('Add a comment...'), {
      target: { value: comment.content },
    })
    await waitFor(() =>
      expect(
        screen.getByRole<HTMLButtonElement>('button', { name: 'Post Comment' })
          .disabled
      ).toBe(false)
    )
    press('Post Comment')
  }

  it('has what others have saved in the report after a comment', async () => {
    await openPage(ROUTES.COMPANY.REPORT(report.id))
    await screen.findByText('No comments yet')
    serveStored({
      ...WITH_COMMENT,
      [REPORTS.BY_ID(report.id)]: { ...report, bounty_amount: 75000 },
    })

    await postComment()

    await screen.findByText('Comments (1)')
    expect(await screen.findByText('$750')).toBeDefined()
    expect(screen.getByDisplayValue('750')).toBeDefined()
  })

  it('has a comment whose answer is lost, and warns before it is sent again', async () => {
    await openPage(ROUTES.COMPANY.REPORT(report.id))
    await screen.findByText('No comments yet')
    serveStored(WITH_COMMENT, loseAnswer)

    await postComment()

    await screen.findByText(/^Unable to connect/)
    await screen.findByText('Comments (1)')
    expect(screen.getByText(/^Your comment may have been posted/)).toBeDefined()
  })

  it('has no warning after a comment that is refused', async () => {
    await openPage(ROUTES.COMPANY.REPORT(report.id))
    await screen.findByText('No comments yet')
    serveStored({}, () => ({ status: HTTP_STATUS.TOO_MANY_REQUESTS }))

    await postComment()

    await screen.findByText(/^Too many requests/)
    await screen.findByRole('button', { name: 'Post Comment' })
    expect(screen.queryByText(/may have been posted/)).toBeNull()
  })

  it('has an asset whose answer is lost, and warns before it is sent again', async () => {
    const asset = {
      ...comment,
      program_id: acme.id,
      asset_type: 'domain',
      identifier: '*.acme.example',
      in_scope: true,
      description: null,
    }
    await openPage(ROUTES.COMPANY.EDIT_PROGRAM(acme.slug))
    await pressFirst('Add Asset')
    await type('Identifier', asset.identifier)
    serveStored(
      { [PROGRAMS.BY_SLUG(acme.slug)]: { ...acme, assets: [asset] } },
      loseAnswer
    )

    press('Add Asset')

    await screen.findByText(/^Unable to connect/)
    await screen.findByText(asset.identifier)
    expect(screen.getByText(/^The asset may have been added/)).toBeDefined()
  })

  it('has the status in force after a triage that is refused for it', async () => {
    const reason = "Cannot transition from 'accepted' to 'triaging'"
    await openPage(ROUTES.COMPANY.REPORT(report.id))
    await type('Status', ReportStatus.TRIAGING)
    serveStored(
      {
        [REPORTS.BY_ID(report.id)]: { ...report, status: ReportStatus.ACCEPTED },
      },
      () => ({
        status: HTTP_STATUS.UNPROCESSABLE,
        data: { detail: reason },
      })
    )

    press('Update Triage')

    await screen.findByText(`Failed to triage report: ${reason}`)
    await screen.findByText(/^Changed in the meantime: Status\./)
    expect(screen.getByDisplayValue('Accepted')).toBeDefined()
  })
})
