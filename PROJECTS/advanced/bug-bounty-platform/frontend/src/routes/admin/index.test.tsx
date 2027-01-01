// ===================
// © AngelaMos | 2026
// index.test.tsx
//
// Tests for the four pages of the admin panel
//
// The whole app runs in jsdom. serveRows stands in for the backend. It keeps the
// newest first, and answers each request for a page with what is on it at that
// time. A failure to load one of the pages is tested in pages.test.tsx.
//
// Tests:
//   Users can be created, edited and deleted, whatever their address looks like
//   A broken password rule and a refusal by the server are explained
//   An edit sends only what was changed, and never a role that is not known
//   After a change every list has what the server has, on every page and filter
//   A bounty is read to the cent, and what is no amount is not sent
//   The statistics have the names of the states and all cents
//   A dialog has the values of its own row, and only its own answer closes it
//   What may be stored although its answer was lost is sent again when it is changed
//     back, and nothing is after a refusal
//
// Connects to:
//   admin/index.tsx, admin/programs/index.tsx, admin/reports/index.tsx - tested
//   admin/stats/index.tsx, useAdmin.ts - tested too
//   modal.tsx - the frame of the dialogs, tested in modal.test.tsx
//   testing/app.tsx - renders the app, and has serve and the test data
// ===================
// @vitest-environment jsdom

import { fireEvent, screen, waitFor } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import {
  type AdminProgramResponse,
  type AdminReportResponse,
  type PlatformStatsResponse,
  ProgramStatus,
  ProgramVisibility,
  ReportStatus,
  Severity,
  type UserResponse,
  UserRole,
} from '@/api/types'
import { HTTP_STATUS, PAGINATION, ROUTES } from '@/config'
import { MONEY_HINT } from '@/core/lib'
import {
  type ApiReply,
  createProgramRow,
  createReportRow,
  createUser,
  holdAnswer,
  listPage,
  loseAnswer,
  openPage,
  serve,
  signIn,
} from '@/testing/app'

const PER_PAGE = PAGINATION.DEFAULT_SIZE

const press = (name: string): void => {
  fireEvent.click(screen.getByRole('button', { name }))
}

const type = (label: string, value: string): void => {
  fireEvent.change(screen.getByLabelText(label), { target: { value } })
}

const expectDialogToClose = async (name: string): Promise<void> => {
  await waitFor(() => expect(screen.queryByRole('heading', { name })).toBeNull())
}

const createTwoPages = <Row,>(createRow: (number: number) => Row): Row[] =>
  Array.from({ length: PER_PAGE + 1 }, (_, i) => createRow(i + 1))

const serveRows = (
  first: { id: string; status?: string }[],
  endsOfEdits: (() => ApiReply)[] = []
): unknown[] => {
  let rows = first
  const sent: unknown[] = []

  serve(({ method, url, params, body }) => {
    if (method === 'GET') {
      const { status } = params
      return listPage(
        rows.filter((row) => status === undefined || row.status === status),
        params
      )
    }

    if (method === 'POST') {
      const created = createUser(rows.length + 1, { email: String(body.email) })
      rows = [created, ...rows]
      return { status: HTTP_STATUS.CREATED, data: created }
    }

    const target = rows.find(({ id }) => url.endsWith(id))
    if (method === 'DELETE') {
      rows = rows.filter((row) => row !== target)
      return { status: HTTP_STATUS.NO_CONTENT }
    }
    sent.push(body)
    rows = rows.map((row) => (row === target ? { ...row, ...body } : row))
    const end = endsOfEdits[sent.length - 1]
    return end ? end() : { data: { ...target, ...body } }
  })
  return sent
}

const openUsers = async (
  emails: string[],
  fields: Partial<UserResponse> = {}
): Promise<unknown[]> => {
  signIn(UserRole.ADMIN)
  const sent = serveRows(
    emails.map((email, i) => createUser(i + 1, { email, ...fields }))
  )
  await openPage(ROUTES.ADMIN.USERS)
  await screen.findByText(emails[0])
  return sent
}

const openTwoPages = async (): Promise<void> => {
  await openUsers(createTwoPages((number) => `ann${number}@example.com`))
}

const createCid = async (
  password = 'ValidPass123',
  email = 'cid@example.com'
): Promise<void> => {
  press('Create User')
  type('Email', email)
  type('Password', password)
  press('Create')
}

const renameUser = async (row: number, name: string): Promise<void> => {
  fireEvent.click(screen.getAllByLabelText('Edit user')[row])
  type('Full Name', name)
  press('Save')
  await screen.findByText('User updated successfully')
}

const deleteUser = async (row: number): Promise<void> => {
  fireEvent.click(screen.getAllByLabelText('Delete user')[row])
  press('Delete')
  await screen.findByText('User deleted successfully')
}

describe('admin users page', () => {
  it('confirms an edit, closes the dialog and shows the new name', async () => {
    await openUsers(['ann@example.com', 'bob@example.com'])

    await renameUser(1, 'Robert')

    await expectDialogToClose('Edit User')
    expect(await screen.findByText('Robert')).toBeDefined()
  })

  it('confirms a deletion after another user was edited', async () => {
    await openUsers(['ann@example.com', 'bob@example.com'])
    await renameUser(0, 'Anna')

    await deleteUser(1)

    await expectDialogToClose('Delete User')
    await waitFor(() => expect(screen.queryByText('bob@example.com')).toBeNull())
  })

  it('confirms a new user after another one was edited', async () => {
    await openUsers(['ann@example.com'])
    await renameUser(0, 'Anna')

    await createCid()

    await screen.findByText('User created successfully')
    expect(await screen.findByText('cid@example.com')).toBeDefined()
    await expectDialogToClose('Create User')
  })

  it('names the rule that a new password breaks', async () => {
    await openUsers(['ann@example.com'])

    await createCid('ALLUPPERCASE1')

    await screen.findByText('Password must contain at least one lowercase letter')
    expect(screen.queryByText('cid@example.com')).toBeNull()
  })

  describe.each(['müller@example.com', "o'neil!@example.com", 'a/b@example.com'])(
    'account of %s',
    (email) => {
      it('can be created', async () => {
        await openUsers(['ann@example.com'])

        await createCid('ValidPass123', email)

        await screen.findByText('User created successfully')
        expect(await screen.findByText(email)).toBeDefined()
      })

      it('is listed, and gets a new address and a new name', async () => {
        const sent = await openUsers([email])

        fireEvent.click(screen.getByLabelText('Edit user'))
        type('Email', `new.${email}`)
        type('Full Name', 'Ann')
        press('Save')

        await screen.findByText('User updated successfully')
        expect(sent).toEqual([{ email: `new.${email}`, full_name: 'Ann' }])
        expect(await screen.findByText(`new.${email}`)).toBeDefined()
      })
    }
  )

  it('can clear the name of a user', async () => {
    await openUsers(['ann@example.com'])
    expect(screen.getByText('User 1')).toBeDefined()

    await renameUser(0, '')

    await expectDialogToClose('Edit User')
    await waitFor(() => expect(screen.queryByText('User 1')).toBeNull())
  })

  it('says why the last admin has to stay', async () => {
    const reason = 'The platform needs at least one active admin'
    await openUsers(['ann@example.com'])
    serve(() => ({ status: HTTP_STATUS.CONFLICT, data: { detail: reason } }))

    fireEvent.click(screen.getByLabelText('Delete user'))
    press('Delete')

    await screen.findByText(`Failed to delete user: ${reason}`)
  })

  it('sends a new name without spaces around it, the role and the status', async () => {
    const sent = await openUsers(['ann@example.com'], { role: UserRole.COMPANY })

    await renameUser(0, '  Anna ')

    expect(sent).toEqual([{ full_name: 'Anna' }])
  })
})

describe('role that is not known here', () => {
  const LABEL = 'Not known here, stays as it is'

  const roles = (): string[] =>
    Array.from(
      screen.getByLabelText<HTMLSelectElement>('Role').options,
      (option) => option.text
    )

  it('is named in the edit form and stays when a name is saved', async () => {
    const sent = await openUsers(['ann@example.com'], { role: UserRole.UNKNOWN })

    fireEvent.click(screen.getByLabelText('Edit user'))
    expect(roles()).toEqual([LABEL, 'User', 'Company', 'Admin'])
    expect(screen.getByLabelText<HTMLSelectElement>('Role').value).toBe('unknown')
    type('Full Name', 'Anna')
    press('Save')

    await screen.findByText('User updated successfully')
    expect(sent).toEqual([{ full_name: 'Anna' }])
  })

  it('can be replaced', async () => {
    const sent = await openUsers(['ann@example.com'], { role: UserRole.UNKNOWN })

    fireEvent.click(screen.getByLabelText('Edit user'))
    type('Role', UserRole.COMPANY)
    press('Save')

    await screen.findByText('User updated successfully')
    expect(sent).toEqual([{ role: UserRole.COMPANY }])
  })

  it.each(['Edit user', 'Create User'])(
    'is no choice in the form behind %s',
    async (button) => {
      await openUsers(['ann@example.com'])

      press(button)

      expect(roles()).toEqual(['User', 'Company', 'Admin'])
    }
  )
})

describe('list of users after a change', () => {
  it('has a new user on its page only', async () => {
    await openTwoPages()
    press('Next')
    await screen.findByText(`ann${PER_PAGE + 1}@example.com`)

    await createCid()

    await screen.findByText('User created successfully')
    await screen.findByText(`ann${PER_PAGE}@example.com`)
    expect(screen.queryByText('cid@example.com')).toBeNull()
  })

  it('has the user who moves up when another one is deleted', async () => {
    await openTwoPages()

    await deleteUser(0)

    await screen.findByText(`ann${PER_PAGE + 1}@example.com`)
    expect(screen.queryByText('ann1@example.com')).toBeNull()
  })

  it('goes back a page when the last one has become empty', async () => {
    await openTwoPages()
    press('Next')
    await screen.findByText(`ann${PER_PAGE + 1}@example.com`)

    await deleteUser(0)

    await screen.findByText('ann1@example.com')
    expect(screen.queryByText('No users found')).toBeNull()
  })
})

describe('admin programs page', () => {
  const openPrograms = async (
    programs: AdminProgramResponse[]
  ): Promise<unknown[]> => {
    signIn(UserRole.ADMIN)
    const sent = serveRows(programs)
    await openPage(ROUTES.ADMIN.PROGRAMS)
    await screen.findByText(programs[0].name)
    return sent
  }

  it('sends the visibility without the status that was not changed', async () => {
    const sent = await openPrograms([createProgramRow(1)])

    fireEvent.click(screen.getByLabelText('Edit program'))
    type('Visibility', ProgramVisibility.INVITE_ONLY)
    press('Save')

    await screen.findByText('Program updated successfully')
    expect(sent).toEqual([{ visibility: ProgramVisibility.INVITE_ONLY }])
    await expectDialogToClose('Edit Program')
    expect(await screen.findByText('Invite Only')).toBeDefined()
  })

  it('takes a program out of the filter that it does not fit any more', async () => {
    await openPrograms([createProgramRow(1), createProgramRow(2)])
    fireEvent.change(screen.getByRole('combobox'), {
      target: { value: ProgramStatus.ACTIVE },
    })
    await waitFor(() =>
      expect(screen.getAllByLabelText('Edit program')).toHaveLength(2)
    )

    fireEvent.click(screen.getAllByLabelText('Edit program')[0])
    type('Status', ProgramStatus.CLOSED)
    press('Save')

    await screen.findByText('Program updated successfully')
    await waitFor(() => expect(screen.queryByText('Program 1')).toBeNull())
    expect(screen.getByText('Program 2')).toBeDefined()
  })

  it('has the program that moves up when another one is deleted', async () => {
    await openPrograms(createTwoPages(createProgramRow))

    fireEvent.click(screen.getAllByLabelText('Delete program')[0])
    press('Delete')

    await screen.findByText('Program deleted successfully')
    await screen.findByText(`Program ${PER_PAGE + 1}`)
    expect(screen.queryByText('Program 1')).toBeNull()
  })
})

describe('admin reports page', () => {
  const openReport = async (
    fields: Partial<AdminReportResponse>
  ): Promise<unknown[]> => {
    signIn(UserRole.ADMIN)
    const sent = serveRows([createReportRow(1, fields)])
    await openPage(ROUTES.ADMIN.REPORTS)
    fireEvent.click(await screen.findByLabelText('Edit report'))
    return sent
  }

  it('can take back a severity and a bounty', async () => {
    const sent = await openReport({
      severity_final: Severity.HIGH,
      bounty_amount: 50000,
    })

    type('Final Severity', '')
    type('Bounty Amount ($)', '')
    press('Save Override')

    await screen.findByText('Report updated successfully')
    expect(sent).toEqual([{ severity_final: null, bounty_amount: null }])
  })

  it('shows and reads the cents of a bounty', async () => {
    const sent = await openReport({ bounty_amount: 9950 })
    const field = screen.getByLabelText<HTMLInputElement>('Bounty Amount ($)')
    expect(screen.getByText('$99.50')).toBeDefined()
    expect(field.value).toBe('99.50')

    type('Bounty Amount ($)', '1234,05')
    press('Save Override')

    await screen.findByText('Report updated successfully')
    expect(sent).toEqual([{ bounty_amount: 123405 }])
  })

  it('says at the field that a bounty is no amount, and sends nothing', async () => {
    const sent = await openReport({ bounty_amount: 9950 })

    type('Bounty Amount ($)', '1,000')
    press('Save Override')

    const message = await screen.findByText(MONEY_HINT)
    const field = screen.getByLabelText('Bounty Amount ($)')
    expect(field.getAttribute('aria-describedby')).toBe(message.id)
    expect(sent).toEqual([])
  })
})

describe('admin statistics', () => {
  it('name the states and show all cents', async () => {
    const stats: PlatformStatsResponse = {
      total_users: 3,
      total_researchers: 1,
      total_companies: 1,
      total_programs: 2,
      active_programs: 1,
      total_reports: 6,
      reports_by_status: { needs_more_info: 4, not_applicable: 2 },
      total_bounties_paid: 9950,
      reports_this_month: 5,
      new_users_this_month: 3,
    }
    signIn(UserRole.ADMIN)
    serve(() => ({ data: stats }))

    await openPage(ROUTES.ADMIN.DASHBOARD)

    await screen.findByText('Needs More Info')
    expect(screen.getByText('N/A')).toBeDefined()
    expect(screen.getByText('$99.50')).toBeDefined()
    expect(document.body.textContent).not.toContain('needs_more_info')
  })
})

describe('last page of a filter', () => {
  it.each([
    {
      path: ROUTES.ADMIN.PROGRAMS,
      name: 'Program',
      rows: createTwoPages(createProgramRow),
      before: ProgramStatus.ACTIVE,
      after: ProgramStatus.CLOSED,
      button: 'Save',
    },
    {
      path: ROUTES.ADMIN.REPORTS,
      name: 'Report',
      rows: createTwoPages(createReportRow),
      before: ReportStatus.NEW,
      after: ReportStatus.RESOLVED,
      button: 'Save Override',
    },
  ])(
    'of $path leads back a page when nothing on it fits any more',
    async ({ path, name, rows, before, after, button }) => {
      signIn(UserRole.ADMIN)
      serveRows(rows)
      await openPage(path)
      await screen.findByText(`${name} 1`)
      fireEvent.change(screen.getAllByRole('combobox')[0], {
        target: { value: before },
      })
      await screen.findByText(`${name} 1`)
      press('Next')
      await screen.findByText(`${name} ${PER_PAGE + 1}`)

      press(`Edit ${name.toLowerCase()}`)
      type('Status', after)
      press(button)

      await screen.findByText(`${name} 1`)
      expect(screen.queryByText(`${name} ${PER_PAGE + 1}`)).toBeNull()
    }
  )
})

describe('dialog', () => {
  const DIALOGS = [
    {
      opener: 'Create User',
      button: 'Create',
      path: ROUTES.ADMIN.USERS,
      rows: [createUser(1), createUser(2)],
      fill: () => {
        type('Email', 'cid@example.com')
        type('Password', 'ValidPass123')
      },
    },
    {
      opener: 'Edit user',
      button: 'Save',
      path: ROUTES.ADMIN.USERS,
      rows: [createUser(1), createUser(2, { role: UserRole.COMPANY })],
      field: 'Role',
      change: UserRole.ADMIN,
      ofTheSecond: UserRole.COMPANY,
      before: UserRole.USER,
      sent: { role: UserRole.ADMIN },
      sentBack: { role: UserRole.USER },
    },
    {
      opener: 'Delete user',
      button: 'Delete',
      path: ROUTES.ADMIN.USERS,
      rows: [createUser(1), createUser(2)],
    },
    {
      opener: 'Edit program',
      button: 'Save',
      path: ROUTES.ADMIN.PROGRAMS,
      rows: [
        createProgramRow(1),
        { ...createProgramRow(2), status: ProgramStatus.PAUSED },
      ],
      field: 'Status',
      change: ProgramStatus.CLOSED,
      ofTheSecond: ProgramStatus.PAUSED,
      before: ProgramStatus.ACTIVE,
      sent: { status: ProgramStatus.CLOSED },
      sentBack: { status: ProgramStatus.ACTIVE },
    },
    {
      opener: 'Delete program',
      button: 'Delete',
      path: ROUTES.ADMIN.PROGRAMS,
      rows: [createProgramRow(1), createProgramRow(2)],
    },
    {
      opener: 'Edit report',
      button: 'Save Override',
      path: ROUTES.ADMIN.REPORTS,
      rows: [
        createReportRow(1, { bounty_amount: 50000 }),
        createReportRow(2, { bounty_amount: 5000 }),
      ],
      field: 'Bounty Amount ($)',
      change: '750',
      ofTheSecond: '50',
      before: '500',
      sent: { bounty_amount: 75000 },
      sentBack: { bounty_amount: 50000 },
    },
  ]

  const EDITORS = DIALOGS.flatMap(
    ({ field, change, ofTheSecond, before, ...rest }) =>
      field && change && ofTheSecond && before
        ? [{ field, change, ofTheSecond, before, ...rest }]
        : []
  )

  const openRow = async (opener: string, row: number): Promise<void> => {
    const openers = await screen.findAllByRole('button', { name: opener })
    fireEvent.click(openers[row] ?? openers[0])
  }

  const isOpen = (): boolean => screen.queryByLabelText('Close modal') !== null

  const serveSlowly = (
    rows: { id: string }[],
    reply: ApiReply = { status: HTTP_STATUS.UNAVAILABLE }
  ): { give: () => void; sent: string[] } => {
    const answer = holdAnswer()
    const sent: string[] = []
    signIn(UserRole.ADMIN)
    serve(async ({ method, url, params }) => {
      if (method === 'GET') return listPage(rows, params)
      sent.push(url)
      await answer.isGiven
      return reply
    })
    return { give: answer.give, sent }
  }

  describe.each(DIALOGS)('behind "$opener"', (dialog) => {
    const save = async (): Promise<void> => {
      dialog.fill?.()
      press(dialog.button)
      await screen.findByRole('button', { name: /^(Creating|Saving|Deleting)/ })
    }

    it('can be closed while it is saved, and stays closed', async () => {
      const { give } = serveSlowly(dialog.rows)
      await openPage(dialog.path)
      await openRow(dialog.opener, 0)
      await save()

      fireEvent.click(screen.getByLabelText('Close modal'))
      expect(isOpen()).toBe(false)
      give()

      await screen.findByText(/went wrong on our end/)
      expect(isOpen()).toBe(false)
    })

    it('is not closed by the answer to the one before it', async () => {
      const { give } = serveSlowly(dialog.rows, { data: dialog.rows[0] })
      await openPage(dialog.path)
      await openRow(dialog.opener, 0)
      await save()
      fireEvent.click(screen.getByLabelText('Close modal'))

      await openRow(dialog.opener, 1)
      expect(screen.getByRole('button', { name: dialog.button })).toBeDefined()
      give()

      await screen.findByText(/successfully$/)
      expect(isOpen()).toBe(true)
    })
  })

  describe.each(EDITORS)('behind "$opener"', (dialog) => {
    const { path, rows, opener, button, field } = dialog

    it('has the values of its row, whatever was typed for another', async () => {
      const { give, sent } = serveSlowly(rows)
      await openPage(path)
      await openRow(opener, 0)
      type(field, dialog.change)
      press(button)
      give()
      await screen.findByText(/went wrong on our end/)

      await openRow(opener, 1)

      expect(screen.getByLabelText<HTMLInputElement>(field).value).toBe(
        dialog.ofTheSecond
      )
      press(button)
      await waitFor(() => expect(sent).toHaveLength(2))
      expect(sent[0]).toContain(rows[0].id)
      expect(sent[1]).toContain(rows[1].id)
    })

    const saveAndTakeBack = async (
      endOfFirstEdit: () => ApiReply
    ): Promise<unknown[]> => {
      signIn(UserRole.ADMIN)
      const sent = serveRows(rows, [endOfFirstEdit])
      await openPage(path)
      await openRow(opener, 0)
      type(field, dialog.change)
      press(button)
      await screen.findByText(/^(Unable to connect|Something went|Failed to)/)
      await screen.findByRole('button', { name: button })
      type(field, dialog.before)
      press(button)
      await screen.findByText(/updated successfully$/)
      return sent
    }

    it.each([
      ['its answer is lost', loseAnswer],
      ['the gateway gives up', () => ({ status: HTTP_STATUS.UNAVAILABLE })],
    ])('sends what is taken back after a save if %s', async (_, end) => {
      const sent = await saveAndTakeBack(end)

      expect(sent).toEqual([dialog.sent, dialog.sentBack])
    })

    it('sends nothing that is taken back after a refusal', async () => {
      const sent = await saveAndTakeBack(() => ({
        status: HTTP_STATUS.CONFLICT,
      }))

      expect(sent).toEqual([dialog.sent, {}])
    })
  })

  it('sends everything that is taken back after two saves without an answer', async () => {
    signIn(UserRole.ADMIN)
    const sent = serveRows([createUser(1)], [loseAnswer, loseAnswer])
    await openPage(ROUTES.ADMIN.USERS)
    await openRow('Edit user', 0)
    for (const [field, value] of [
      ['Role', UserRole.ADMIN],
      ['Full Name', 'Ann'],
    ]) {
      type(field, value)
      press('Save')
      await screen.findByRole('button', { name: 'Saving...' })
      await screen.findByRole('button', { name: 'Save' })
    }

    type('Role', UserRole.USER)
    type('Full Name', 'User 1')
    press('Save')

    await screen.findByText('User updated successfully')
    expect(sent.at(-1)).toEqual({ full_name: 'User 1', role: UserRole.USER })
  })
})
