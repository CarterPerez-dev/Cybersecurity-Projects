// ===================
// © AngelaMos | 2026
// account.test.tsx
//
// Tests for login, logout, sign-up, settings and the signed-in user
//
// The whole app runs in jsdom, and serve answers in place of the backend. With
// serveAccount it keeps the account of whoever is signed in, and the browser can
// know an older version of that. What becomes of an unsent text at a login and a
// logout is in drafts.test.tsx.
//
// Tests:
//   Login and sign-up take unusual addresses, and explain a refusal
//   A login leads back to the page that the visitor asked for
//   A reload leaves the user signed in, and public pages do not refresh the session
//   Every page has the name and the role that the server has, and loads them again
//   The next account does not see the name of the last one
//   A logout that fails is told, and the user stays signed in
//   The settings send a name only if it was typed, and they can clear it
//   They show what others have set for it meanwhile, and explain a refused password
//
// Connects to:
//   login/index.tsx, register/index.tsx, settings/index.tsx - the pages
//   useAuth.ts, useUsers.ts - send the forms, and load the signed-in user
//   auth.store.ts - who is signed in
//   shell.tsx - has the button for the logout, and keeps the user up to date
//   testing/app.tsx - renders the app, and has serve and the test data
// ===================
// @vitest-environment jsdom

import { act, cleanup, fireEvent, screen, waitFor } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { type UserResponse, UserRole } from '@/api/types'
import {
  API_ENDPOINTS,
  HTTP_STATUS,
  PASSWORD_HINT,
  ROUTES,
  STORAGE_KEYS,
} from '@/config'
import { queryClient } from '@/core/api'
import { router } from '@/core/app/routers'
import { useAuthStore } from '@/core/lib'
import {
  type ApiReply,
  type ApiRequest,
  createProgramSummary,
  createReport,
  createUser,
  listPage,
  loseAnswer,
  openPage,
  serve,
  signIn,
} from '@/testing/app'

const PASSWORD = 'ValidPass123'

const UNUSUAL_ADDRESSES = [
  "o'neil!@example.com",
  'müller@example.com',
  'a/b@example.com',
]

const type = (label: string, value: string): void => {
  fireEvent.change(screen.getByLabelText(label), { target: { value } })
}

const press = (name: string): void => {
  fireEvent.click(screen.getByRole('button', { name }))
}

const logIn = async (password = PASSWORD): Promise<void> => {
  await screen.findByRole('heading', { name: 'Login' })
  type('Email', 'ann@example.com')
  type('Password', password)
  press('Login')
}

const accept = (email: string, number = 1): ApiReply => ({
  data: {
    access_token: 'access-1',
    token_type: 'bearer',
    user: createUser(number, { email, full_name: null }),
  },
})

interface StoredAccount {
  sent: unknown[]
  saveElsewhere: (changes: Partial<UserResponse>) => Promise<void>
}

const serveAccount = (
  first: UserResponse,
  endOfEdit?: () => ApiReply
): StoredAccount => {
  let account = first
  const sent: unknown[] = []
  serve(
    ({ method, params, body }) => {
      if (method !== 'PATCH') return listPage([], { ...params, size: 20 })
      sent.push(body)
      account = { ...account, ...body }
      return endOfEdit ? endOfEdit() : { data: account }
    },
    () => ({ data: account })
  )
  return {
    sent,
    saveElsewhere: (changes) => {
      account = { ...account, ...changes }
      return queryClient.invalidateQueries()
    },
  }
}

const visit = (path: string): Promise<void> => act(() => router.navigate(path))

describe('login page', () => {
  it.each([
    [
      HTTP_STATUS.UNAUTHORIZED,
      { detail: 'Invalid email or password' },
      'Login failed: Invalid email or password',
    ],
    [
      HTTP_STATUS.TOO_MANY_REQUESTS,
      {
        detail: 'Rate limit exceeded: 20 per 1 minute',
        type: 'RateLimitExceeded',
      },
      'Too many requests. Please wait a moment and try again.',
    ],
  ])('stays open and says why after a %i', async (status, data, message) => {
    serve(() => ({ status, data }))
    await openPage(ROUTES.LOGIN)

    await logIn('WrongPass1')

    await screen.findByText(message)
    expect(screen.getByLabelText<HTMLInputElement>('Password').value).toBe(
      'WrongPass1'
    )
  })

  it.each(UNUSUAL_ADDRESSES)('accepts %s', async (email) => {
    serve(({ url }) =>
      url === API_ENDPOINTS.AUTH.LOGIN
        ? accept(email)
        : { status: HTTP_STATUS.NOT_FOUND }
    )
    await openPage(ROUTES.LOGIN)
    await screen.findByRole('heading', { name: 'Login' })

    type('Email', email)
    type('Password', PASSWORD)
    press('Login')

    await screen.findByText('Welcome back!')
  })

  it('still catches what is not an address', async () => {
    serve(() => ({ status: HTTP_STATUS.INTERNAL_SERVER }))
    await openPage(ROUTES.LOGIN)
    await screen.findByRole('heading', { name: 'Login' })

    type('Email', 'ann')
    type('Password', PASSWORD)
    press('Login')

    await screen.findByText('Invalid email address')
  })
})

describe('page behind the login', () => {
  const report = createReport(1)
  const path = `${ROUTES.COMPANY.REPORT(report.id)}?from=mail`

  const serveReport = (): void => {
    serve(({ url }) => {
      if (url === API_ENDPOINTS.AUTH.LOGIN) return accept('ann@example.com')
      if (url === API_ENDPOINTS.USERS.REGISTER) return { data: createUser(1) }
      return { data: report }
    })
  }

  it('opens once the visitor has logged in', async () => {
    serveReport()
    await openPage(path)

    await logIn()

    await screen.findByRole('heading', { name: report.title })
    expect(window.location.pathname + window.location.search).toBe(path)
  })

  it('also opens for a visitor who has to sign up first', async () => {
    serveReport()
    await openPage(path)
    fireEvent.click(await screen.findByRole('link', { name: 'Sign up' }))
    await screen.findByRole('heading', { name: 'Sign up' })

    type('Email', 'ann@example.com')
    type('Password', PASSWORD)
    type('Repeat Password', PASSWORD)
    press('Sign up')
    await logIn()

    await screen.findByRole('heading', { name: report.title })
  })

  it('is the dashboard for a visitor who asked for none', async () => {
    serveReport()
    await openPage(ROUTES.LOGIN)

    await logIn()

    await screen.findByText('Your security research dashboard')
  })
})

describe('sign-up page', () => {
  const signUp = async (
    password: string,
    reply: ApiReply = { status: HTTP_STATUS.CREATED, data: createUser(1) },
    email = 'ann@example.com'
  ): Promise<unknown[]> => {
    const sent: unknown[] = []
    serve(({ body }) => {
      sent.push(body)
      return reply
    })
    await openPage(ROUTES.REGISTER)
    await screen.findByRole('heading', { name: 'Sign up' })

    type('Email', email)
    type('Password', password)
    type('Repeat Password', password)
    press('Sign up')
    return sent
  }

  it.each(UNUSUAL_ADDRESSES)('accepts %s', async (email) => {
    const sent = await signUp(PASSWORD, undefined, email)

    await screen.findByText('Account created. You can log in now.')
    expect(sent).toEqual([{ email, password: PASSWORD }])
  })

  it('still catches what is not an address', async () => {
    const sent = await signUp(PASSWORD, undefined, 'ann')

    await screen.findByText('Invalid email address')
    expect(sent).toEqual([])
  })

  it('leads to the login page without promising an email', async () => {
    await signUp(PASSWORD)

    await screen.findByText('Account created. You can log in now.')
    await screen.findByRole('heading', { name: 'Login' })
    expect(document.body.textContent).not.toMatch(/check your email/i)
  })

  it('states the password rules and names the one that is broken', async () => {
    await signUp('ALLUPPERCASE1')

    await screen.findByText('Password must contain at least one lowercase letter')
    expect(screen.getByText(PASSWORD_HINT)).toBeDefined()
  })

  it.each([
    [HTTP_STATUS.CONFLICT, "Email 'ann@example.com' is already registered"],
    [HTTP_STATUS.UNPROCESSABLE, 'The email address is not valid'],
  ])('says why the server answers with a %i', async (status, reason) => {
    const detail =
      status === HTTP_STATUS.CONFLICT ? reason : [{ msg: reason, type: 'email' }]

    await signUp(PASSWORD, { status, data: { detail } })

    await screen.findByText(`Failed to create user: ${reason}`)
  })
})

describe('reload in the browser', () => {
  const reload = async (): Promise<void> => {
    const kept = { ...localStorage }
    useAuthStore.setState(useAuthStore.getInitialState())
    Object.assign(localStorage, kept)
    await useAuthStore.persist.rehydrate()
  }

  it('leaves the user signed in', async () => {
    signIn()
    await reload()
    serve(() => ({}))

    await openPage(ROUTES.SETTINGS)

    expect(await screen.findByDisplayValue('User 1')).toBeDefined()
  })

  it('does not refresh the session for a page with public data alone', async () => {
    const asked: string[] = []
    const answer = ({ url, params }: ApiRequest): ApiReply => {
      asked.push(url)
      return listPage([createProgramSummary(1)], params)
    }
    signIn()
    await reload()
    serve(answer, answer)

    await openPage(ROUTES.PROGRAMS.LIST)

    await screen.findByText('Program 1')
    await waitFor(() => expect(queryClient.isFetching()).toBe(0))
    expect(asked).toEqual([API_ENDPOINTS.PROGRAMS.LIST])
  })

  it.each([
    [ROUTES.DASHBOARD, () => screen.findByText('Welcome, New Name')],
    [ROUTES.SETTINGS, () => screen.findByDisplayValue('New Name')],
  ])('brings the new name on %s, which needs a token', async (path, findName) => {
    const needToken = (reply: ApiReply): ApiReply =>
      useAuthStore.getState().accessToken === null
        ? { status: HTTP_STATUS.UNAUTHORIZED }
        : reply
    signIn()
    await reload()
    serve(
      ({ url, params }) =>
        url === API_ENDPOINTS.AUTH.REFRESH
          ? { data: { access_token: 'access-2', token_type: 'bearer' } }
          : needToken(listPage([], params)),
      () => needToken({ data: createUser(1, { full_name: 'New Name' }) })
    )

    await openPage(path)

    expect(await findName()).toBeDefined()
  })
})

describe('name of the signed-in user', () => {
  const rename = async (endOfEdit?: () => ApiReply): Promise<unknown[]> => {
    signIn()
    const { sent } = serveAccount(createUser(1), endOfEdit)
    await openPage(ROUTES.SETTINGS)
    await screen.findByDisplayValue('User 1')
    type('Full Name', 'New Name')
    press('Save Changes')
    await screen.findByText(/^(Profile updated|Unable to connect)/)
    return sent
  }

  it.each([
    ['', undefined],
    [', also if the answer to that is lost', loseAnswer],
  ])('is the new one on every page after a change%s', async (_, endOfEdit) => {
    await rename(endOfEdit)

    await visit(ROUTES.DASHBOARD)

    await screen.findByText('Welcome, New Name')
    expect(screen.getByRole('link', { name: 'N' })).toBeDefined()
  })

  it('is the new one as well while the user cannot be loaded', async () => {
    signIn()
    serve(
      ({ body }) => ({ data: { ...createUser(1), ...body } }),
      () => ({ status: HTTP_STATUS.TOO_MANY_REQUESTS })
    )
    await openPage(ROUTES.SETTINGS)
    await screen.findByDisplayValue('User 1')
    type('Full Name', 'New Name')
    press('Save Changes')
    await screen.findByText('Profile updated successfully')

    await visit(ROUTES.DASHBOARD)

    expect(await screen.findByText('Welcome, New Name')).toBeDefined()
  })

  it('is not put back by a save without a change after a lost answer', async () => {
    const sent = await rename(loseAnswer)
    await visit(ROUTES.DASHBOARD)
    await visit(ROUTES.SETTINGS)
    await screen.findByDisplayValue('New Name')

    press('Save Changes')

    await waitFor(() => expect(sent).toEqual([{ full_name: 'New Name' }, {}]))
  })

  it('is the one of the server, and the browser keeps that from then on', async () => {
    signIn()
    serveAccount(createUser(1, { full_name: 'New Name' }))

    await openPage(ROUTES.DASHBOARD)

    await screen.findByText('Welcome, New Name')
    expect(localStorage.getItem(STORAGE_KEYS.AUTH)).toContain('New Name')
  })

  it('is the last one that is known if it cannot be loaded', async () => {
    const refuse = (): ApiReply => ({ status: HTTP_STATUS.TOO_MANY_REQUESTS })
    signIn()
    serve(refuse, refuse)

    await openPage(ROUTES.SETTINGS)

    expect(await screen.findByDisplayValue('User 1')).toBeDefined()
    await waitFor(() => expect(queryClient.isFetching()).toBe(0))
    expect(screen.getByDisplayValue('User 1')).toBeDefined()
    expect(screen.queryByText(/^Too many requests/)).toBeNull()
  })
})

describe('role of the signed-in user', () => {
  it('opens the admin panel as soon as the server has it', async () => {
    signIn()
    serveAccount(createUser(1, { role: UserRole.ADMIN }))

    await openPage(ROUTES.DASHBOARD)

    await screen.findByRole('link', { name: 'Statistics' })
  })

  it('leads out of the admin panel once it is taken away', async () => {
    signIn(UserRole.ADMIN)
    const { saveElsewhere } = serveAccount(
      createUser(1, { role: UserRole.ADMIN })
    )
    await openPage(ROUTES.ADMIN.USERS)
    await screen.findByText('No users found')

    await saveElsewhere({ role: UserRole.USER })

    await waitFor(() =>
      expect(window.location.pathname).toBe(ROUTES.UNAUTHORIZED)
    )
  })
})

describe('next account on the same browser', () => {
  it('starts with its own name on the settings page', async () => {
    signIn()
    serveAccount(createUser(1))
    await openPage(ROUTES.SETTINGS)
    await screen.findByDisplayValue('User 1')
    cleanup()
    useAuthStore.getState().logout()

    signIn(UserRole.USER, 2)
    serve(
      () => ({}),
      () => new Promise<ApiReply>(() => undefined)
    )
    await openPage(ROUTES.SETTINGS)

    expect(await screen.findByDisplayValue('User 2')).toBeDefined()
    expect(useAuthStore.getState().user).toMatchObject({ full_name: 'User 2' })
  })
})

describe('logout', () => {
  const logOut = async (reply: () => ApiReply): Promise<void> => {
    signIn()
    serve(({ url }) => (url === API_ENDPOINTS.AUTH.LOGOUT ? reply() : {}))
    await openPage(ROUTES.SETTINGS)
    await screen.findByDisplayValue('User 1')
    press('Logout')
  }

  it.each([
    [HTTP_STATUS.INTERNAL_SERVER, /^Something went wrong on our end/],
    [HTTP_STATUS.TOO_MANY_REQUESTS, /^Too many requests/],
  ])(
    'says after a %i that the user is still logged in',
    async (status, reason) => {
      await logOut(() => ({ status }))

      await screen.findByText('Logout failed, you are still logged in')
      expect(screen.getByText(reason)).toBeDefined()
      expect(screen.getByDisplayValue('User 1')).toBeDefined()
      expect(useAuthStore.getState().isAuthenticated).toBe(true)
    }
  )

  it.each([HTTP_STATUS.NO_CONTENT, HTTP_STATUS.UNAUTHORIZED])(
    'leads to the login page after a %i',
    async (status) => {
      await logOut(() => ({ status }))

      await screen.findByRole('heading', { name: 'Login' })
      expect(useAuthStore.getState().user).toBeNull()
    }
  )
})

describe('settings page', () => {
  const openSettings = async (
    endOfEdit?: () => ApiReply
  ): Promise<StoredAccount> => {
    signIn()
    const account = serveAccount(createUser(1), endOfEdit)
    await openPage(ROUTES.SETTINGS)
    await screen.findByDisplayValue('User 1')
    return account
  }

  const name = (): string =>
    screen.getByLabelText<HTMLInputElement>('Full Name').value

  it('can clear the name', async () => {
    const { sent } = await openSettings()

    type('Full Name', '')
    expect(name()).toBe('')
    press('Save Changes')

    await screen.findByText('Profile updated successfully')
    expect(sent).toEqual([{ full_name: null }])
    await waitFor(() => expect(queryClient.isFetching()).toBe(0))
    expect(name()).toBe('')
  })

  it('sends a name without the spaces around it, and none that was not typed', async () => {
    const { sent } = await openSettings()

    press('Save Changes')
    await screen.findByText('Profile updated successfully')
    type('Full Name', '  Ann ')
    press('Save Changes')

    await waitFor(() => expect(sent).toEqual([{}, { full_name: 'Ann' }]))
    expect(name()).toBe('Ann')
  })

  it('shows the name that an admin has set over an unsaved one, and says so', async () => {
    const { sent, saveElsewhere } = await openSettings()
    type('Full Name', 'Ann')

    await saveElsewhere({ full_name: 'Moderated' })
    await screen.findByText(/^Changed in the meantime: Full Name\./)
    expect(name()).toBe('Moderated')
    press('Save Changes')

    await screen.findByText('Profile updated successfully')
    expect(sent).toEqual([{}])
    await waitFor(() =>
      expect(screen.queryByText(/^Changed in the meantime/)).toBeNull()
    )
  })

  it('shows the old name if an admin goes back to it after a lost answer', async () => {
    const { saveElsewhere } = await openSettings(loseAnswer)
    type('Full Name', 'Ann')
    press('Save Changes')
    await screen.findByText(/^Unable to connect/)
    await waitFor(() => expect(queryClient.isFetching()).toBe(0))
    expect(name()).toBe('Ann')

    await saveElsewhere({ full_name: 'User 1' })

    await waitFor(() => expect(name()).toBe('User 1'))
    expect(screen.queryByText(/^Changed in the meantime/)).toBeNull()
  })

  it('shows the name that an admin has set after an own one was saved', async () => {
    const { saveElsewhere } = await openSettings()
    type('Full Name', 'Ann')
    press('Save Changes')
    await screen.findByText('Profile updated successfully')

    await saveElsewhere({ full_name: 'Moderated' })

    await waitFor(() => expect(name()).toBe('Moderated'))
    expect(screen.queryByText(/^Changed in the meantime/)).toBeNull()
  })

  const changePassword = async (
    current: string,
    replacement: string
  ): Promise<void> => {
    signIn()
    serve(({ url }) =>
      url === API_ENDPOINTS.AUTH.CHANGE_PASSWORD
        ? {
            status: HTTP_STATUS.UNPROCESSABLE,
            data: { detail: 'Current password is incorrect' },
          }
        : { status: HTTP_STATUS.NOT_FOUND }
    )
    await openPage(ROUTES.SETTINGS)
    await screen.findByLabelText('Current Password')

    type('Current Password', current)
    type('New Password', replacement)
    type('Confirm New Password', replacement)
    press('Change Password')
  }

  it('keeps the user signed in after a typo in the current password', async () => {
    await changePassword('typo', PASSWORD)

    await screen.findByText(
      'Failed to change password: Current password is incorrect'
    )
    expect(screen.getByLabelText('Current Password')).toBeDefined()
  })

  it('states the password rules and names the one that is broken', async () => {
    await changePassword(PASSWORD, 'NoDigitInHere')

    await screen.findByText('Password must contain at least one digit')
    await waitFor(() => expect(screen.getByText(PASSWORD_HINT)).toBeDefined())
  })
})
