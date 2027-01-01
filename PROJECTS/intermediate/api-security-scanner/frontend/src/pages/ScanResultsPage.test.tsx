// ===========================
// ©AngelaMos | 2026
// ScanResultsPage.test.tsx
//
// Tests for the page with the results of a scan
//
// Tests:
//   Clean results alone are a 0 in the tone "safe"
//   One finding is "danger", even next to a test that ended in an error
//   Without a finding, such a test is "unknown", and so is having no result
//   A scan that does not exist is asked for once, and not offered again
//   Evidence that was opened is open after a reload, but not for the next user
//     and not after seven days
//
// Connects to:
//   app.tsx - opens the app and answers its requests
//   ScanResultsPage.tsx, TestResultCard.tsx - under test
//   scanSummary.ts - makes the text and the tone
//   queryClient.ts - does not repeat a request that was refused
//   uiStore.ts, authStore.ts - keep and forget what is open
// ===========================
// @vitest-environment jsdom

import { fireEvent, screen } from '@testing-library/react'
import { afterEach, expect, it, vi } from 'vitest'
import type { ScanStatus } from '@/config/constants'
import { createScan, logIn, openApp, press } from '@/testing/app'

const EVIDENCE = /"status_code": 401/

afterEach(() => {
  vi.restoreAllMocks()
})

const openResults = async (statuses: ScanStatus[]): Promise<Element> => {
  logIn()
  await openApp('/scans/1', () => ({ data: createScan(1, statuses) }))

  const label = await screen.findByText('Vulnerabilities:')
  return label.nextElementSibling ?? label
}

const openEvidence = async (): Promise<void> => {
  logIn()
  await openApp('/scans/1', ({ url }) => ({
    data: url === '/scans/1' ? createScan(1, ['safe']) : [],
  }))
  await screen.findByText(/Technical Evidence/)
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

it.each([
  ['nobody has made', '/scans/99', 404],
  ['cannot exist', '/scans/abc', 422],
])('asks once for a scan that %s', async (_why, path, status) => {
  const asked: string[] = []
  logIn()
  await openApp(path, ({ url }) => {
    asked.push(url)
    return { status, data: { detail: 'What the backend says' } }
  })

  expect(await screen.findByText('Scan not found.')).toBeDefined()
  expect(screen.queryByRole('button', { name: 'Try Again' })).toBeNull()
  expect(asked).toHaveLength(1)
})

it('keeps the evidence open after a reload, until somebody logs out', async () => {
  await openEvidence()
  expect(screen.queryByText(EVIDENCE)).toBeNull()
  fireEvent.click(screen.getByText(/Technical Evidence/))

  await openEvidence()
  expect(screen.getByText(EVIDENCE)).toBeDefined()

  fireEvent.click(screen.getByText('← Back to Dashboard'))
  await screen.findByText('Recent Scans')
  press('Logout')
  await openEvidence()
  expect(screen.queryByText(EVIDENCE)).toBeNull()
})

it.each([
  [6, true],
  [8, false],
])('remembers after %i days what was open: %s', async (days, isOpen) => {
  await openEvidence()
  fireEvent.click(screen.getByText(/Technical Evidence/))

  const later = Date.now() + days * 24 * 60 * 60 * 1000
  vi.spyOn(Date, 'now').mockReturnValue(later)
  await openApp('/', () => ({ data: [] }))
  await screen.findByText('No Scans Yet')
  await openEvidence()

  expect(screen.queryByText(EVIDENCE) !== null).toBe(isOpen)
})
