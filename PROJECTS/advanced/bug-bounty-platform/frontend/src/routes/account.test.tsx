// ===================
// © AngelaMos | 2026
// account.test.tsx
//
// Tests for login, sign-up and settings, and for what a browser keeps of a user
//
// The whole app runs in jsdom, and serve answers in place of the backend.
//
// Tests:
//   Login explains a refusal, takes unusual addresses and leads back to a page
//   Sign-up leads to the login page and explains a refusal
//   The next account sees neither the name nor the draft of the last one
//   A draft survives the end of a session, but only for the same user
//   The settings can clear the name, and they explain a refused password
//
// Connects to:
//   login/index.tsx, register/index.tsx, settings/index.tsx - the pages
//   new.tsx, auth.store.ts - show and clear the draft of a program
//   testing/app.tsx - renders the app, and has serve and the test data
// ===================
// @vitest-environment jsdom

import { cleanup, fireEvent, screen, waitFor } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { UserRole } from '@/api/types'
import { API_ENDPOINTS, HTTP_STATUS, PASSWORD_HINT, ROUTES } from '@/config'
import { useAuthStore } from '@/core/lib'
import {
  type ApiReply,
  createReport,
  createUser,
  openPage,
  serve,
  signIn,
} from '@/testing/app'

const PASSWORD = 'ValidPass123'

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

describe('login page', () => {
  it.each([
    [
      HTTP_STATUS.UNAUTHORIZED,
      { detail: 'Invalid email or password' },
      'Login failed: Invalid email or password',
    ],
    [
      HTTP_STATUS.TOO_MANY_REQUESTS,
      { error: 'Rate limit exceeded: 20 per 1 minute' },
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

  it.each(["o'neil!@example.com", 'müller@example.com'])(
    'accepts %s',
    async (email) => {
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
    }
  )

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
    reply: ApiReply = { status: HTTP_STATUS.CREATED, data: createUser(1) }
  ): Promise<void> => {
    serve(() => reply)
    await openPage(ROUTES.REGISTER)
    await screen.findByRole('heading', { name: 'Sign up' })

    type('Email', 'ann@example.com')
    type('Password', password)
    type('Repeat Password', password)
    press('Sign up')
  }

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

describe('next account on the same browser', () => {
  it('starts with its own name on the settings page', async () => {
    const sent: unknown[] = []
    serve(({ body }) => {
      sent.push(body)
      return { data: createUser(2) }
    })
    signIn()
    await openPage(ROUTES.SETTINGS)
    await screen.findByDisplayValue('User 1')
    cleanup()
    useAuthStore.getState().logout()

    signIn(UserRole.USER, 2)
    await openPage(ROUTES.SETTINGS)
    await screen.findByDisplayValue('User 2')
    press('Save Changes')

    await screen.findByText('Profile updated successfully')
    expect(sent).toEqual([{ full_name: 'User 2' }])
  })

  it('does not see the program somebody else was about to create', async () => {
    serve(() => ({}))
    signIn()
    await openPage(ROUTES.COMPANY.NEW_PROGRAM)
    await screen.findByLabelText('Program Rules')
    type('Program Rules', 'Start with staging.internal.example')
    cleanup()
    useAuthStore.getState().logout()

    signIn(UserRole.USER, 2)
    await openPage(ROUTES.COMPANY.NEW_PROGRAM)

    const rules =
      await screen.findByLabelText<HTMLTextAreaElement>('Program Rules')
    expect(rules.value).toBe('')
    expect(JSON.stringify({ ...localStorage })).not.toContain('staging.internal')
  })
})

describe('session that ends while a program is being written', () => {
  const RULES = 'Start with staging.internal.example'

  const rules = (): Promise<HTMLTextAreaElement> =>
    screen.findByLabelText<HTMLTextAreaElement>('Program Rules')

  const loseSession = async (nextAccount: ApiReply): Promise<void> => {
    signIn()
    serve(({ url }) =>
      url === API_ENDPOINTS.AUTH.LOGIN
        ? nextAccount
        : { status: HTTP_STATUS.UNAUTHORIZED }
    )
    await openPage(ROUTES.COMPANY.NEW_PROGRAM)
    await rules()
    type('Program Name', 'Acme')
    type('Program Rules', RULES)
    press('Create Program')
    await screen.findByRole('heading', { name: 'Login' })
  }

  it('leaves the text for the same user', async () => {
    await loseSession(accept('user1@example.com'))
    expect(JSON.stringify({ ...localStorage })).toContain(RULES)

    await logIn()

    expect((await rules()).value).toBe(RULES)
  })

  it('leaves nothing for anybody else', async () => {
    await loseSession(accept('user2@example.com', 2))

    await logIn()

    expect((await rules()).value).toBe('')
    expect(JSON.stringify({ ...localStorage })).not.toContain(RULES)
  })
})

describe('settings page', () => {
  it('can clear the name', async () => {
    const sent: unknown[] = []
    serve(({ body }) => {
      sent.push(body)
      return { data: createUser(1, { full_name: null }) }
    })
    signIn()
    await openPage(ROUTES.SETTINGS)
    await screen.findByDisplayValue('User 1')

    type('Full Name', '')
    expect(screen.getByLabelText<HTMLInputElement>('Full Name').value).toBe('')
    press('Save Changes')

    await screen.findByText('Profile updated successfully')
    expect(sent).toEqual([{ full_name: null }])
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
