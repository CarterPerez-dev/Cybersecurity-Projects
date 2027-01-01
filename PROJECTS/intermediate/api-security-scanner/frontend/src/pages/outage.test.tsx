// ===========================
// ©AngelaMos | 2026
// outage.test.tsx
//
// Tests that a page names a database that is away, and loads again on demand
//
// The list and the results of a scan are opened in the whole app, and only the
// server is a stand-in.
//
// Connects to:
//   ScansList.tsx, ScanResultsPage.tsx - show the reason and the button
//   app.tsx (testing) - opens the app with the answers of a test
//   outage.py - has the text of the answer
// ===========================
// @vitest-environment jsdom

import { screen } from '@testing-library/react'
import { expect, it } from 'vitest'
import { STORAGE_KEYS } from '@/config/constants'
import { type ApiReply, createScan, openApp, press } from '@/testing/app'

const OUTAGE = 'The database cannot be reached, please try again in a moment'
const SCAN = createScan(1, ['safe'])
const AFTER_THE_AUTOMATIC_RETRY = { timeout: 4000 }

it.each<[string, string, unknown]>([
  ['the list of scans', '/', [SCAN]],
  ['the results of a scan', '/scans/1', SCAN],
])('says why %s is missing and loads it on demand', async (_what, path, data) => {
  let reply: ApiReply = { status: 503, data: { detail: OUTAGE } }
  localStorage.setItem(STORAGE_KEYS.AUTH_TOKEN, 'token')
  localStorage.setItem(
    STORAGE_KEYS.USER,
    JSON.stringify({ email: 'me@example.com' })
  )
  await openApp(path, () => reply)
  await screen.findByText(OUTAGE, {}, AFTER_THE_AUTOMATIC_RETRY)

  reply = { data }
  press('Try Again')

  expect(await screen.findByText(SCAN.target_url)).toBeDefined()
  expect(screen.queryByText(OUTAGE)).toBeNull()
})
