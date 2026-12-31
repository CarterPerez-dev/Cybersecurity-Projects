// ===================
// © AngelaMos | 2026
// index.test.tsx
//
// Tests for the three tables of the admin panel
//
// The whole app runs in jsdom. serveUsers stands in for the user routes of the
// backend and remembers who was created or deleted. Unusual addresses are tried
// in the list, one also in the edit form, none in the form for a new user.
//
// Tests:
//   Users can be created, edited and deleted
//   A broken password rule and a refusal by the server are explained
//   An admin can take back the severity and the bounty of a report
//   Each table says so when it cannot be loaded
//
// Connects to:
//   admin/index.tsx, admin/programs/index.tsx, admin/reports/index.tsx - tested
//   testing/app.tsx - renders the app, and has serve and the test data
// ===================
// @vitest-environment jsdom

import { fireEvent, screen, waitFor } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { Severity, UserRole } from '@/api/types'
import { API_ENDPOINTS, HTTP_STATUS, ROUTES } from '@/config'
import {
  createReport,
  createUser,
  listPage,
  openPage,
  serve,
  signIn,
} from '@/testing/app'

const serveUsers = (emails: string[]): void => {
  let users = emails.map((email, i) => createUser(i + 1, { email }))

  serve(({ method, url, params, body }) => {
    if (method === 'GET') return listPage(users, params)

    if (method === 'POST') {
      const created = createUser(users.length + 1, { email: String(body.email) })
      users = [created, ...users]
      return { status: HTTP_STATUS.CREATED, data: created }
    }

    const target = users.find(
      (user) => url === API_ENDPOINTS.ADMIN.USERS.BY_ID(user.id)
    )
    if (method === 'DELETE') {
      users = users.filter((user) => user !== target)
      return { status: HTTP_STATUS.NO_CONTENT }
    }
    return { data: { ...target, full_name: body.full_name } }
  })
}

const openUsers = async (emails: string[]): Promise<void> => {
  signIn(UserRole.ADMIN)
  serveUsers(emails)
  await openPage(ROUTES.ADMIN.USERS)
  await screen.findByText(emails[0])
}

const renameUser = async (row: number, name: string): Promise<void> => {
  fireEvent.click(screen.getAllByLabelText('Edit user')[row])
  fireEvent.change(screen.getByLabelText('Full Name'), {
    target: { value: name },
  })
  fireEvent.click(screen.getByRole('button', { name: 'Save' }))
  await screen.findByText('User updated successfully')
}

const expectDialogToClose = async (name: string): Promise<void> => {
  await waitFor(() => expect(screen.queryByRole('heading', { name })).toBeNull())
}

describe('admin users page', () => {
  it('confirms an edit, closes the dialog and shows the new name', async () => {
    await openUsers(['ann@example.com', 'bob@example.com'])

    await renameUser(1, 'Robert')

    await expectDialogToClose('Edit User')
    expect(screen.getByText('Robert')).toBeDefined()
  })

  it('confirms a deletion after another user was edited', async () => {
    await openUsers(['ann@example.com', 'bob@example.com'])
    await renameUser(0, 'Anna')

    fireEvent.click(screen.getAllByLabelText('Delete user')[1])
    fireEvent.click(screen.getByRole('button', { name: 'Delete' }))

    await screen.findByText('User deleted successfully')
    await expectDialogToClose('Delete User')
    expect(screen.queryByText('bob@example.com')).toBeNull()
  })

  it('confirms a new user after another one was edited', async () => {
    await openUsers(['ann@example.com'])
    await renameUser(0, 'Anna')

    fireEvent.click(screen.getByRole('button', { name: 'Create User' }))
    fireEvent.change(screen.getByLabelText('Email'), {
      target: { value: 'cid@example.com' },
    })
    fireEvent.change(screen.getByLabelText('Password'), {
      target: { value: 'ValidPass123' },
    })
    fireEvent.click(screen.getByRole('button', { name: 'Create' }))

    await screen.findByText('User created successfully')
    expect(screen.getByText('cid@example.com')).toBeDefined()
  })

  it('names the rule that a new password breaks', async () => {
    await openUsers(['ann@example.com'])

    fireEvent.click(screen.getByRole('button', { name: 'Create User' }))
    fireEvent.change(screen.getByLabelText('Email'), {
      target: { value: 'cid@example.com' },
    })
    fireEvent.change(screen.getByLabelText('Password'), {
      target: { value: 'ALLUPPERCASE1' },
    })
    fireEvent.click(screen.getByRole('button', { name: 'Create' }))

    await screen.findByText('Password must contain at least one lowercase letter')
    expect(screen.queryByText('cid@example.com')).toBeNull()
  })

  it('lists and edits every address the server accepts', async () => {
    const emails = [
      'müller@example.com',
      "o'neil!@example.com",
      'a/b@example.com',
    ]

    await openUsers(emails)
    await renameUser(0, 'Herr Müller')

    for (const email of emails) expect(screen.getByText(email)).toBeDefined()
    expect(screen.getByText('Herr Müller')).toBeDefined()
  })

  it('can clear the name of a user', async () => {
    await openUsers(['ann@example.com'])
    expect(screen.getByText('User 1')).toBeDefined()

    await renameUser(0, '')

    await expectDialogToClose('Edit User')
    expect(screen.queryByText('User 1')).toBeNull()
  })

  it('says why the last admin has to stay', async () => {
    const reason = 'The platform needs at least one active admin'
    await openUsers(['ann@example.com'])
    serve(() => ({ status: HTTP_STATUS.CONFLICT, data: { detail: reason } }))

    fireEvent.click(screen.getByLabelText('Delete user'))
    fireEvent.click(screen.getByRole('button', { name: 'Delete' }))

    await screen.findByText(`Failed to delete user: ${reason}`)
  })
})

describe('admin reports page', () => {
  it('can take back a severity and a bounty', async () => {
    const report = {
      ...createReport(1, {
        severity_final: Severity.HIGH,
        bounty_amount: 50000,
      }),
      program_name: 'Acme',
      program_slug: 'acme',
      researcher_email: 'ann@example.com',
      researcher_name: null,
    }
    const sent: unknown[] = []
    signIn(UserRole.ADMIN)
    serve(({ method, params, body }) => {
      if (method === 'GET') return listPage([report], params)
      sent.push(body)
      return { data: { ...report, severity_final: null, bounty_amount: null } }
    })
    await openPage(ROUTES.ADMIN.REPORTS)
    fireEvent.click(await screen.findByLabelText('Edit report'))

    fireEvent.change(screen.getByLabelText('Final Severity'), {
      target: { value: '' },
    })
    fireEvent.change(screen.getByLabelText('Bounty Amount ($)'), {
      target: { value: '' },
    })
    fireEvent.click(screen.getByRole('button', { name: 'Save Override' }))

    await screen.findByText('Report updated successfully')
    expect(sent).toEqual([{ severity_final: null, bounty_amount: null }])
  })
})

describe('admin lists', () => {
  it.each([
    [ROUTES.ADMIN.USERS, 'Failed to load users'],
    [ROUTES.ADMIN.PROGRAMS, 'Failed to load programs'],
    [ROUTES.ADMIN.REPORTS, 'Failed to load reports'],
  ])('%s says that loading failed', async (path, message) => {
    signIn(UserRole.ADMIN)
    serve(() => ({ status: HTTP_STATUS.FORBIDDEN }))

    await openPage(path)

    expect(await screen.findByText(message)).toBeDefined()
  })
})
