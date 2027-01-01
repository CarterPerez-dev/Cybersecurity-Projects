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
//   The scan form: its ticks, the longest token, what it says while a scan
//     runs, and the reason of a refusal
//   A scan with a test that ended in an error is never shown as clean
//   Every value in the list has a label for screens without room for a header
//   The list is loaded again if it is older than five minutes, and not before
//   A scan is deleted after a question that a double click does not answer, and
//     its results are gone as well
//
// Connects to:
//   app.tsx - opens the app and answers its requests
//   DashboardPage.tsx, NewScanForm.tsx, ScansList.tsx - under test
//   DeleteScan.tsx - asks before it deletes a scan
//   authStore.ts, useScan.ts - forget the last user, and stay silent
//   queryClient.ts - how long a list counts as fresh
// ===========================
// @vitest-environment jsdom

import {
  act,
  createEvent,
  fireEvent,
  screen,
  waitFor,
  within,
} from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import {
  type ApiReply,
  type ApiRequest,
  createScan,
  fill,
  logIn,
  openApp,
  press,
  readField,
} from '@/testing/app'

const TARGET = 'https://api.example.com/users'

afterEach(() => {
  vi.restoreAllMocks()
})

const openDashboard = async (
  answer: (request: ApiRequest) => ApiReply | Promise<ApiReply>
): Promise<void> => {
  logIn()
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

  it('asks for an address that can be scanned', async () => {
    const requests: ApiRequest[] = []
    await openDashboard((request) => {
      requests.push(request)
      return { data: [] }
    })
    fill('Target URL', 'ftp://api.example.com/')
    press('Start Scan')

    await screen.findByText('Enter a URL with http:// or https://')
    expect(requests.map(({ method }) => method)).toEqual(['GET'])
  })

  it('says that a scan is running until the answer comes', async () => {
    await openDashboard(({ method }) =>
      method === 'POST' ? new Promise<ApiReply>(() => undefined) : { data: [] }
    )
    fill('Target URL', TARGET)
    press('Start Scan')

    const button = await screen.findByRole<HTMLButtonElement>('button', {
      name: 'Running Scan...',
    })
    expect(button.disabled).toBe(true)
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

  it('gives every value a label for screens without room for a header', async () => {
    await openDashboard(() => ({ data: [createScan(1, ['safe'])] }))
    await screen.findByText('https://target-1.example.com/')

    const headers = [...document.querySelectorAll('.scans-list__header-cell')]
    const cells = [...document.querySelectorAll('.scans-list__cell')]
    expect(cells.map((cell) => cell.getAttribute('data-label'))).toEqual(
      headers.map((header) => header.textContent)
    )
  })

  it.each([
    [4, []],
    [6, ['GET /scans/']],
  ])('that is %i minutes old is loaded again: %j', async (minutes, again) => {
    const scan = createScan(1, ['safe'])
    const requests: string[] = []
    await openDashboard(({ method, url }) => {
      requests.push(`${method} ${url}`)
      if (method === 'POST') return { status: 504 }
      return { data: url === '/scans/' ? [scan] : scan }
    })
    fireEvent.click(await screen.findByText('View Results'))
    const back = await screen.findByText('← Back to Dashboard')

    vi.spyOn(Date, 'now').mockReturnValue(Date.now() + minutes * 60 * 1000)
    fireEvent.click(back)
    await screen.findByText(scan.target_url)
    fill('Target URL', TARGET)
    press('Start Scan')
    await waitFor(() => {
      expect(requests).toContain('POST /scans/')
    })

    expect(requests).toEqual([
      'GET /scans/',
      'GET /scans/1',
      ...again,
      'POST /scans/',
    ])
  })
})

describe('deleting a scan', () => {
  const FIRST = createScan(1, ['safe'])
  const SECOND = createScan(2, ['safe'])

  const openList = async (
    requests: string[],
    refusal?: ApiReply
  ): Promise<void> => {
    let scans = [FIRST, SECOND]
    await openDashboard(({ method, url }) => {
      requests.push(`${method} ${url}`)
      if (url === '/scans/') return { data: scans }

      const scan = scans.find(({ id }) => url === `/scans/${id.toString()}`)
      if (scan === undefined) return { status: 404 }
      if (method === 'GET') return { data: scan }
      if (refusal !== undefined) return refusal
      scans = scans.filter((other) => other !== scan)
      return { status: 204 }
    })
    await screen.findByText(FIRST.target_url)
  }

  const SECOND_HALF_OF_A_DOUBLE_CLICK_MS = 300
  const TIME_TO_READ_MS = 1000
  let now = 0

  const pressInRow = (
    scan: typeof FIRST,
    name: string,
    sinceLastPress = TIME_TO_READ_MS
  ): void => {
    const row = screen.getByText(scan.target_url).closest('.scans-list__row')
    const button = within(row as HTMLElement).getByRole('button', { name })
    const click = createEvent.click(button)
    now += sinceLastPress
    Object.defineProperty(click, 'timeStamp', { value: now })
    fireEvent(button, click)
  }

  it('does not take a double click for an answer to the question', async () => {
    const requests: string[] = []
    await openList(requests)

    pressInRow(FIRST, 'Delete')
    for (let press = 0; press < 3; press += 1) {
      pressInRow(FIRST, 'Delete for good', SECOND_HALF_OF_A_DOUBLE_CLICK_MS)
    }
    pressInRow(SECOND, 'Delete')
    pressInRow(SECOND, 'Keep', SECOND_HALF_OF_A_DOUBLE_CLICK_MS)
    pressInRow(SECOND, 'Delete for good')

    await waitFor(() => {
      expect(screen.queryByText(SECOND.target_url)).toBeNull()
    })
    expect(screen.getByText(FIRST.target_url)).toBeDefined()
    expect(requests).toEqual(['GET /scans/', 'DELETE /scans/2', 'GET /scans/'])
  })

  it('can be called off', async () => {
    const requests: string[] = []
    await openList(requests)

    pressInRow(FIRST, 'Delete')
    pressInRow(FIRST, 'Keep')

    expect(screen.queryByRole('button', { name: 'Delete for good' })).toBeNull()
    expect(requests).toEqual(['GET /scans/'])
  })

  it('takes this scan off the list and no other', async () => {
    const requests: string[] = []
    await openList(requests)

    pressInRow(FIRST, 'Delete')
    pressInRow(FIRST, 'Delete for good')

    await waitFor(() => {
      expect(screen.queryByText(FIRST.target_url)).toBeNull()
    })
    expect(screen.getByText(SECOND.target_url)).toBeDefined()
    expect(requests).toEqual(['GET /scans/', 'DELETE /scans/1', 'GET /scans/'])
  })

  it('leaves no copy of the results behind', async () => {
    await openList([])
    fireEvent.click(screen.getAllByText('View Results')[0])
    fireEvent.click(await screen.findByText('← Back to Dashboard'))
    await screen.findByText(FIRST.target_url)

    pressInRow(FIRST, 'Delete')
    pressInRow(FIRST, 'Delete for good')
    await waitFor(() => {
      expect(screen.queryByText(FIRST.target_url)).toBeNull()
    })
    window.history.back()

    expect(await screen.findByText('Scan not found.')).toBeDefined()
  })

  it('says why it failed, and loads the list again', async () => {
    const requests: string[] = []
    await openList(requests, { status: 503, data: { detail: 'No database' } })

    pressInRow(SECOND, 'Delete')
    pressInRow(SECOND, 'Delete for good')

    await screen.findByText('No database')
    await waitFor(() => {
      expect(requests).toEqual(['GET /scans/', 'DELETE /scans/2', 'GET /scans/'])
    })
    expect(screen.getByText(SECOND.target_url)).toBeDefined()
  })
})
