// ===================
// © AngelaMos | 2026
// drafts.test.tsx
//
// Tests that no text gets lost, and that nobody else gets to see it
//
// The whole app runs in jsdom, and serve answers in place of the backend. FORMS
// has every form with a long text, and each test runs for all of them. serveData
// makes whoever is signed in the researcher of the report, so that everybody can
// open each of the forms. It stores the change of a program or a report and nothing
// else. So a field is empty once its draft is gone, unless the text was an edit.
//
// Tests:
//   A text survives the end of a session, but only for the same user
//   No logout in any tab leaves it behind
//   It is gone once the server has it, except for what was typed since then
//   What is written in two tabs is kept in both
//
// Connects to:
//   program.form.store.ts, report.form.store.ts, auth.store.ts - the drafts
//   share.between.tabs.ts - lets each tab know what the others have stored
//   usePrograms.ts, useReports.ts, edits.ts - clear what the server has
//   new.tsx, edit.tsx, submit.tsx, comments.tsx, reports/[id]/index.tsx - forms
//   testing/app.tsx - renders the app, and has serve and the test data
// ===================
// @vitest-environment jsdom

import { act, fireEvent, screen } from '@testing-library/react'
import { beforeEach, describe, expect, it } from 'vitest'
import { type Asset, AssetType } from '@/api/types'
import { API_ENDPOINTS, HTTP_STATUS, ROUTES, STORAGE_KEYS } from '@/config'
import { apiClient } from '@/core/api'
import { router } from '@/core/app/routers'
import { useAuthStore } from '@/core/lib'
import {
  type ApiReply,
  type ApiRequest,
  createProgram,
  createReport,
  createUser,
  holdAnswer,
  listPage,
  openPage,
  serve,
  signIn,
  storeInOtherTab,
} from '@/testing/app'

const TEXT = 'Start with staging.internal.example'
const LONGER_TEXT = `${TEXT}, and leave production alone`

const program = createProgram(1)
const report = createReport(1)
const asset: Asset = {
  id: createProgram(2).id,
  created_at: program.created_at,
  updated_at: null,
  program_id: program.id,
  asset_type: AssetType.DOMAIN,
  identifier: '*.shop.example.com',
  in_scope: true,
  description: null,
}

const type = (label: string, value: string): void => {
  fireEvent.change(screen.getByLabelText(label), { target: { value } })
}

const press = (name: string): void => {
  fireEvent.click(screen.getByRole('button', { name }))
}

const logIn = async (): Promise<void> => {
  await screen.findByRole('heading', { name: 'Login' })
  type('Email', 'ann@example.com')
  type('Password', 'ValidPass123')
  press('Login')
}

const accept = (number: number): ApiReply => ({
  data: {
    access_token: 'access-1',
    token_type: 'bearer',
    user: createUser(number),
  },
})

interface Form {
  name: string
  path: string
  button: string
  isEdit?: boolean
  findField: () => Promise<HTMLTextAreaElement>
  open?: () => Promise<void>
  fillTheRest?: () => void
}

const findByLabel = (label: string) => (): Promise<HTMLTextAreaElement> =>
  screen.findByLabelText<HTMLTextAreaElement>(label)

const findComment = (): Promise<HTMLTextAreaElement> =>
  screen.findByPlaceholderText<HTMLTextAreaElement>('Add a comment...')

const FORMS: Form[] = [
  {
    name: 'new program',
    path: ROUTES.COMPANY.NEW_PROGRAM,
    button: 'Create Program',
    findField: findByLabel('Program Rules'),
    fillTheRest: () => type('Program Name', 'Acme'),
  },
  {
    name: 'edit of a program',
    path: ROUTES.COMPANY.EDIT_PROGRAM(program.slug),
    button: 'Save Changes',
    isEdit: true,
    findField: findByLabel('Rules'),
  },
  {
    name: 'new asset',
    path: ROUTES.COMPANY.EDIT_PROGRAM(program.slug),
    button: 'Add Asset',
    findField: findByLabel('Description (optional)'),
    open: async () => {
      fireEvent.click(await screen.findByRole('button', { name: 'Add Asset' }))
    },
    fillTheRest: () => type('Identifier', '*.shop.example.com'),
  },
  {
    name: 'new report',
    path: ROUTES.PROGRAMS.SUBMIT(program.slug),
    button: 'Submit Report',
    findField: findByLabel('Impact'),
    fillTheRest: () => {
      type('Title', 'XSS in the search')
      type('Description', 'The query is not escaped')
    },
  },
  {
    name: 'edit of a report',
    path: ROUTES.REPORTS.DETAIL(report.id),
    button: 'Save Changes',
    isEdit: true,
    findField: findByLabel('Impact'),
    open: async () => {
      fireEvent.click(await screen.findByRole('button', { name: 'Edit Report' }))
    },
  },
  {
    name: 'comment of a researcher',
    path: ROUTES.REPORTS.DETAIL(report.id),
    button: 'Post Comment',
    findField: findComment,
  },
  {
    name: 'comment of a company',
    path: ROUTES.COMPANY.REPORT(report.id),
    button: 'Post Comment',
    findField: findComment,
  },
]

let changes: object = {}

const serveData = ({ method, url, params, body }: ApiRequest): ApiReply => {
  if (method === 'PATCH') changes = body

  if (
    url === API_ENDPOINTS.PROGRAMS.BY_SLUG(program.slug) ||
    url === API_ENDPOINTS.PROGRAMS.BY_ID(program.id) ||
    (url === API_ENDPOINTS.PROGRAMS.CREATE && method === 'POST')
  ) {
    return { data: { ...program, ...changes } }
  }
  if (url === API_ENDPOINTS.PROGRAMS.ASSETS(program.id)) return { data: asset }
  if (url === API_ENDPOINTS.REPORTS.BY_ID(report.id)) {
    const reader = useAuthStore.getState().user
    return { data: { ...report, ...changes, researcher_id: reader?.id } }
  }
  return listPage([], { ...params, size: 20 })
}

beforeEach(() => {
  changes = {}
})

const stored = (): string => JSON.stringify({ ...localStorage })

describe.each(FORMS)('unsent text ($name)', (form) => {
  const write = async (text = TEXT): Promise<void> => {
    fireEvent.change(await form.findField(), { target: { value: text } })
  }

  const openAndWrite = async (): Promise<Record<string, string>> => {
    signIn()
    serve(serveData)
    await openPage(form.path)
    const storedBefore = { ...localStorage }
    await form.open?.()
    await write()
    form.fillTheRest?.()
    return storedBefore
  }

  const loseSession = async (nextAccount: ApiReply): Promise<void> => {
    let isSignedIn = false
    serve((request) => {
      if (request.url === API_ENDPOINTS.AUTH.LOGIN) {
        isSignedIn = true
        return nextAccount
      }
      return isSignedIn
        ? serveData(request)
        : { status: HTTP_STATUS.UNAUTHORIZED }
    })
    await expect(apiClient.get(API_ENDPOINTS.REPORTS.LIST)).rejects.toThrow()
    await screen.findByRole('heading', { name: 'Login' })
  }

  const send = async (whileItIsSent?: () => Promise<void>): Promise<void> => {
    const answer = holdAnswer()
    serve(async (request) => {
      if (request.method !== 'GET') await answer.isGiven
      return serveData(request)
    })
    press(form.button)
    await whileItIsSent?.()
    answer.give()
    await screen.findByText(/successfully$/)
    await act(() => router.navigate(form.path))
  }

  it('is back for the same user once a new session has begun', async () => {
    await openAndWrite()
    await loseSession(accept(1))

    await logIn()

    expect((await form.findField()).value).toBe(TEXT)
  })

  it('is gone for anybody else who logs in', async () => {
    await openAndWrite()
    await loseSession(accept(2))
    expect(stored()).toContain(TEXT)

    await logIn()
    await form.open?.()

    expect((await form.findField()).value).toBe('')
    expect(stored()).not.toContain(TEXT)
  })

  it('is gone as soon as the user logs out', async () => {
    await openAndWrite()
    expect(stored()).toContain(TEXT)

    press('Logout')

    await screen.findByText('Logged out successfully')
    expect(stored()).not.toContain(TEXT)
  })

  it('is gone in this tab when the user logs out in another one', async () => {
    const storedBefore = await openAndWrite()
    expect(screen.getByDisplayValue(TEXT)).toBeDefined()

    storeInOtherTab(storedBefore)

    expect(screen.queryByDisplayValue(TEXT)).toBeNull()
  })

  it('is gone once the server has it', async () => {
    await openAndWrite()

    await send()
    await form.open?.()

    expect((await form.findField()).value).toBe(form.isEdit ? TEXT : '')
    expect(stored()).not.toContain(TEXT)
  })

  it('stays if somebody goes on typing while it is sent', async () => {
    await openAndWrite()

    await send(() => write(LONGER_TEXT))

    expect((await form.findField()).value).toBe(LONGER_TEXT)
  })
})

describe('text that is written in two tabs', () => {
  it('is kept in both', async () => {
    const other = { content: 'Written in the other tab', isInternal: false }
    const state = { reports: {}, comments: { other } }
    signIn()
    serve(serveData)
    await openPage(ROUTES.PROGRAMS.SUBMIT(program.slug))
    await screen.findByLabelText('Impact')
    storeInOtherTab({
      [STORAGE_KEYS.REPORT_FORM]: JSON.stringify({ state, version: 0 }),
    })

    type('Impact', TEXT)

    expect(stored()).toContain(TEXT)
    expect(stored()).toContain(other.content)
  })
})
