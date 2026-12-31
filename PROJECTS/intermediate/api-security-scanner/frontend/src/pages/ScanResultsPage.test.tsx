// ===========================
// ©AngelaMos | 2026
// ScanResultsPage.test.tsx
//
// Tests for the summary at the top of a scan's results
//
// Tests:
//   Clean results alone are a 0 in the tone "safe"
//   One finding is "danger", even next to a test that ended in an error
//   Without a finding, such a test is "unknown", and so is having no result
//
// Connects to:
//   app.tsx - opens the app and answers its requests
//   ScanResultsPage.tsx - the page under test
//   scanSummary.ts - makes the text and the tone
//   constants.ts - STORAGE_KEYS for a user who is logged in
// ===========================
// @vitest-environment jsdom

import { screen } from '@testing-library/react'
import { expect, it } from 'vitest'
import { type ScanStatus, STORAGE_KEYS } from '@/config/constants'
import { createScan, openApp } from '@/testing/app'

const openResults = async (statuses: ScanStatus[]): Promise<Element> => {
  localStorage.setItem(STORAGE_KEYS.AUTH_TOKEN, 'token')
  localStorage.setItem(
    STORAGE_KEYS.USER,
    JSON.stringify({ email: 'me@example.com' })
  )
  await openApp('/scans/1', () => ({ data: createScan(1, statuses) }))

  const label = await screen.findByText('Vulnerabilities:')
  return label.nextElementSibling ?? label
}

it.each<[ScanStatus[], string, string]>([
  [['safe', 'safe'], '0', 'safe'],
  [['vulnerable', 'error'], '1', 'danger'],
  [['safe', 'error'], '1 not tested', 'unknown'],
  [[], 'No result', 'unknown'],
])('sums the results %j up as "%s" in %s', async (statuses, text, tone) => {
  const summary = await openResults(statuses)

  expect(summary.textContent).toBe(text)
  expect(summary.className).toContain(`--${tone}`)
})
