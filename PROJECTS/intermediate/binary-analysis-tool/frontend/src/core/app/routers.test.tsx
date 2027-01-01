// ===================
// © AngelaMos | 2026
// routers.test.tsx
//
// Tests that a page that breaks takes no other along
//
// Tests:
//   A page that throws - its message in the place of the
//     page, a button that loads again, and the next page as
//     if nothing had happened
//   The first page - a line of text until its file is there
//
// Connects to:
//   core/app/routers.tsx, shell.tsx - PageError
//   testing/app.tsx                 - openPage
// ===================
// @vitest-environment jsdom

import { act, fireEvent, render, screen } from '@testing-library/react'
import { RouterProvider } from 'react-router-dom'
import { afterEach, expect, it, vi } from 'vitest'
import { ROUTES } from '@/config'
import { router } from '@/core/app/routers'
import { openPage, SLUG } from '@/testing/app'

const BROKEN = 'this page broke'

vi.mock('@/pages/analysis', () => ({
  Component: () => {
    throw new Error(BROKEN)
  },
}))

afterEach(() => {
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

it('says that the first page is loading', async () => {
  vi.resetModules()
  vi.doMock('@/pages/landing', () => new Promise(() => undefined))
  const { router: starting } = await import('@/core/app/routers')
  render(<RouterProvider router={starting} />)

  await screen.findByText('Loading...')
  vi.doUnmock('@/pages/landing')
})

it('a page that breaks can be loaded again', async () => {
  const reload = vi.fn()
  vi.spyOn(console, 'error').mockImplementation(() => undefined)
  await openPage(`/analysis/${SLUG}`)
  const button = await screen.findByRole('button', { name: 'LOAD AGAIN' })
  vi.stubGlobal('location', { ...window.location, reload })

  fireEvent.click(button)

  expect(reload).toHaveBeenCalledOnce()
})

it('a page that breaks says so, and the next one works', async () => {
  vi.spyOn(console, 'error').mockImplementation(() => undefined)
  await openPage(`/analysis/${SLUG}`)
  await screen.findByText(BROKEN)

  await act(() => router.navigate(ROUTES.HOME))

  await screen.findByText('AWAITING SUBJECT')
  expect(screen.queryByText(BROKEN)).toBeNull()
})
