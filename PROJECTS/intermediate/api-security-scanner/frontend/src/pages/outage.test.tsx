// ===========================
// ©AngelaMos | 2026
// outage.test.tsx
//
// Tests what a page shows while it gets no data, and that it loads on demand
//
// The list and the results of a scan are opened in the whole app, and only the
// server is a stand-in. Here "offline" is what the browser says about its
// network, which tells nothing about a server on the same machine.
//
// Tests:
//   A page is loading until there is an answer, and not empty
//   A database that is away is asked twice and named, and a button loads again
//   An API out of reach is a failure and not an empty list
//   A browser that is offline still asks the API, and sends it a login
//
// Connects to:
//   ScansList.tsx, ScanResultsPage.tsx - show the reason and the button
//   queryClient.ts - when a request is sent, and when it is sent again
//   app.tsx (testing) - opens the app with the answers of a test
//   outage.py - has the text of the answer
// ===========================
// @vitest-environment jsdom

import { onlineManager } from '@tanstack/react-query'
import { screen } from '@testing-library/react'
import { AxiosError } from 'axios'
import { afterEach, describe, expect, it } from 'vitest'
import {
  type ApiReply,
  createScan,
  fill,
  logIn,
  openApp,
  press,
} from '@/testing/app'

const OUTAGE = 'The database cannot be reached, please try again in a moment'
const SCAN = createScan(1, ['safe'])

afterEach(() => {
  onlineManager.setOnline(true)
})

describe.each<[string, string, unknown, string]>([
  ['the list of scans', '/', [SCAN], 'scans'],
  ['the results of a scan', '/scans/1', SCAN, 'scan results'],
])('%s', (_what, path, data, name) => {
  it('says that it is loading until there is an answer', async () => {
    logIn()
    await openApp(path, () => new Promise<ApiReply>(() => undefined))

    expect(await screen.findByText(`Loading ${name}...`)).toBeDefined()
    expect(screen.queryByText('No Scans Yet')).toBeNull()
  })

  it('asks twice, says why it is missing, and loads on demand', async () => {
    let asked = 0
    let reply: ApiReply = { status: 503, data: { detail: OUTAGE } }
    logIn()
    await openApp(path, () => {
      asked += 1
      return reply
    })
    await screen.findByText(OUTAGE)
    expect(asked).toBe(2)

    reply = { data }
    press('Try Again')

    expect(await screen.findByText(SCAN.target_url)).toBeDefined()
    expect(screen.queryByText(OUTAGE)).toBeNull()
  })

  it.each([
    ['online', true],
    ['offline', false],
  ])('fails without the API in a browser that is %s', async (_state, online) => {
    onlineManager.setOnline(online)
    logIn()
    await openApp(path, () => {
      throw new AxiosError('Network Error')
    })
    await screen.findByText(`Failed to load ${name}.`)

    expect(screen.getByRole('button', { name: 'Try Again' })).toBeDefined()
  })

  it('comes from an API on this machine without a network', async () => {
    onlineManager.setOnline(false)
    logIn()
    await openApp(path, () => ({ data }))

    expect(await screen.findByText(SCAN.target_url)).toBeDefined()
  })
})

it('sends a login to an API on this machine without a network', async () => {
  onlineManager.setOnline(false)
  await openApp('/login', ({ url }) => ({
    data:
      url === '/auth/login'
        ? { access_token: 'token', token_type: 'bearer' }
        : [SCAN],
  }))
  await screen.findByRole('button', { name: 'Sign In' })
  fill('Email', 'me@example.com')
  fill('Password', 'Sup3rSecretPw')
  press('Sign In')

  expect(await screen.findByText(SCAN.target_url)).toBeDefined()
})
