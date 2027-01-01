// ===========================
// ©AngelaMos | 2026
// DashboardPage.test.tsx
//
// Tests for the dashboard, with the whole app around it
//
// In the first group two users log in one after the other in the same browser,
// also without a logout in between.
//
// Tests:
//   The next user finds neither the scans nor the scan form of the last one
//   A scan that ends after its user has left tells the next user nothing
//   The scan form: its ticks, the longest token, and the reason of a refusal
//   A scan with a test that ended in an error is never shown as clean
//
// Connects to:
//   app.tsx - opens the app and answers its requests
//   DashboardPage.tsx, NewScanForm.tsx, ScansList.tsx - under test
//   authStore.ts, useScan.ts - forget the last user, and stay silent
// ===========================
// @vitest-environment jsdom

import { act, fireEvent, screen, waitFor } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { STORAGE_KEYS } from '@/config/constants'
import {
  type ApiReply,
  type ApiRequest,
  createScan,
  fill,
  openApp,
  press,
  readField,
} from '@/testing/app'

const TARGET = 'https://api.example.com/users'

const openDashboard = async (
  answer: (request: ApiRequest) => ApiReply
): Promise<void> => {
  localStorage.setItem(STORAGE_KEYS.AUTH_TOKEN, 'token')
  localStorage.setItem(
    STORAGE_KEYS.USER,
    JSON.stringify({ email: 'me@example.com' })
  )
  await openApp('/', answer)
  await screen.findByLabelText('Target URL')
}

describe('for the next user', () => {
  const ALICE = 'alice@example.com'
  const BOB = 'bob@example.com'
  const TARGET_TOKEN = 'token-of-the-target'

  const targetOf = (email: string): string => `https://${email}/`

  const readToasts = (): string[] =>
    [...document.querySelectorAll('[data-sonner-toast]')].map(
      (toast) => toast.textContent
    )

  const serveEverybody =
    (requests: ApiRequest[]) =>
    (request: ApiRequest): ApiReply => {
      requests.push(request)
      if (request.url === '/auth/login') {
        const token = request.body.email
        return { data: { access_token: token, token_type: 'bearer' } }
      }
      if (request.method === 'POST') return { status: 504 }
      return { data: [createScan(1, ['safe'], targetOf(request.token))] }
    }

  const signIn = async (email: string): Promise<void> => {
    await screen.findByRole('button', { name: 'Sign In' })
    fill('Email', email)
    fill('Password', 'Sup3rSecretPw')
    press('Sign In')
    await screen.findByText(email)
  }

  it.each([
    ['a logout', (): void => press('Logout')],
    ['a step back to the login page', (): void => window.history.back()],
  ])('loads the scans anew after %s', async (_way, leave) => {
    const requests: ApiRequest[] = []
    await openApp('/login', serveEverybody(requests))
    await signIn(ALICE)
    await screen.findByText(targetOf(ALICE))

    leave()
    await signIn(BOB)

    await screen.findByText(targetOf(BOB))
    expect(screen.queryByText(targetOf(ALICE))).toBeNull()
    expect(requests.map(({ url, token }) => [url, token])).toEqual([
      ['/auth/login', ''],
      ['/scans/', ALICE],
      ['/auth/login', expect.anything()],
      ['/scans/', BOB],
    ])
  })

  it('starts with an empty scan form', async () => {
    const requests: ApiRequest[] = []
    await openApp('/login', serveEverybody(requests))
    await signIn(ALICE)
    fill('Target URL', TARGET)
    fill('Auth Token (Optional)', TARGET_TOKEN)
    press('Start Scan')
    await waitFor(() => {
      expect(requests.at(-1)?.body.auth_token).toBe(TARGET_TOKEN)
    })
    expect(JSON.stringify(localStorage)).not.toContain(TARGET_TOKEN)

    press('Logout')
    expect(JSON.stringify(localStorage)).not.toContain(TARGET)
    await signIn(BOB)

    expect(readField('Target URL')).toBe('')
    expect(readField('Auth Token (Optional)')).toBe('')
  })

  it.each<[string, ApiReply]>([
    ['is done', { data: createScan(7, ['safe']) }],
    ['has failed', { status: 503, data: { detail: `${ALICE} has to wait` } }],
  ])('says nothing when a scan of the last user %s', async (_end, reply) => {
    let finish = (_reply: ApiReply): void => undefined
    const running = new Promise<ApiReply>((resolve) => {
      finish = resolve
    })
    const requests: ApiRequest[] = []
    const serve = serveEverybody(requests)
    await openApp('/login', (request) => {
      const answered = serve(request)
      return request.body.target_url === TARGET ? running : answered
    })

    await signIn(ALICE)
    fill('Target URL', TARGET)
    press('Start Scan')
    await waitFor(() => {
      expect(requests.at(-1)?.body.target_url).toBe(TARGET)
    })
    press('Logout')
    await signIn(BOB)
    await screen.findByText(targetOf(BOB))
    const earlier = readToasts()

    finish(reply)
    await act(() => new Promise((resolve) => setTimeout(resolve, 50)))

    const later = readToasts().filter((text) => !earlier.includes(text))
    expect(later).toEqual([])
    expect(window.location.pathname).toBe('/')
  })
})

describe('scan form', () => {
  const isTicked = (label: string): boolean =>
    screen.getByLabelText<HTMLInputElement>(label).checked

  it('lets the preselected test be unticked and then asks for one', async () => {
    await openDashboard(() => ({ data: [] }))
    expect(isTicked('Rate Limiting')).toBe(true)

    fireEvent.click(screen.getByLabelText('Rate Limiting'))
    expect(isTicked('Rate Limiting')).toBe(false)
    fill('Target URL', TARGET)
    press('Start Scan')

    await screen.findByText('Select at least one test')
  })

  it.each([
    [8192, true],
    [8193, false],
  ])('takes a token of %i characters: %s', async (length, accepted) => {
    const requests: ApiRequest[] = []
    await openDashboard((request) => {
      requests.push(request)
      return request.method === 'POST' ? { status: 504 } : { data: [] }
    })
    fill('Target URL', TARGET)
    fill('Auth Token (Optional)', 'e'.repeat(length))
    press('Start Scan')

    if (accepted) {
      await waitFor(() => {
        expect(requests.at(-1)?.body.auth_token).toHaveLength(length)
      })
    } else {
      await screen.findByText('Token too long')
    }
  })

  it('says why the backend refused a scan', async () => {
    const reason = 'Input should be a valid URL, empty host'
    await openDashboard(({ method }) =>
      method === 'POST'
        ? { status: 422, data: { detail: [{ msg: reason }] } }
        : { data: [] }
    )
    fill('Target URL', TARGET)
    press('Start Scan')

    await screen.findByText(reason)
  })

  it('does not announce a scan without a verdict as a success', async () => {
    await openDashboard(({ method }) => ({
      data: method === 'POST' ? createScan(1, ['error']) : [],
    }))
    fill('Target URL', TARGET)
    press('Start Scan')

    await screen.findByText('Scan finished: 1 not tested')
    expect(screen.queryByText('Scan completed successfully!')).toBeNull()
  })
})

describe('list of scans', () => {
  it('shows green only for a scan in which every test was clean', async () => {
    await openDashboard(() => ({
      data: [
        createScan(1, ['safe', 'safe']),
        createScan(2, ['vulnerable', 'error']),
        createScan(3, ['safe', 'error']),
        createScan(4, ['error', 'error']),
        createScan(5, []),
      ],
    }))
    await screen.findByText('https://target-1.example.com/')

    const badges = [...document.querySelectorAll('.scans-list__vuln-badge')]
    expect(badges.map((badge) => badge.textContent)).toEqual([
      '0',
      '1',
      '1 not tested',
      '2 not tested',
      'No result',
    ])
    expect(badges.map((badge) => badge.className.split('--')[1])).toEqual([
      'safe',
      'danger',
      'unknown',
      'unknown',
      'unknown',
    ])
  })
})
