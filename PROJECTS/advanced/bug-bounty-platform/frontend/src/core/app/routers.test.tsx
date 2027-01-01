// ===================
// © AngelaMos | 2026
// routers.test.tsx
//
// Tests for a page that breaks
//
// Two real pages are replaced by ones that throw while they are drawn, one in
// the Shell and one outside of it. React and the router write such an error to
// the console, which is kept quiet here.
//
// Tests:
//   The menu still works, and the next page is shown without a trace of the error
//   A page outside of the Shell says what has happened as well
//   The button reloads the document
//
// Connects to:
//   routers.tsx, shell.tsx - under test, with PageError
//   testing/app.tsx - renders the app, and has serve and the test data
// ===================
// @vitest-environment jsdom

import { fireEvent, screen } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { ROUTES } from '@/config'
import { listPage, openPage, serve, signIn } from '@/testing/app'

vi.mock('@/routes/company/inbox', () => ({
  Component: () => {
    throw new Error('The inbox is broken')
  },
}))

vi.mock('@/routes/register', () => ({
  Component: () => {
    throw new Error('The sign-up is broken')
  },
}))

beforeEach(() => {
  vi.spyOn(console, 'error').mockReturnValue(undefined)
})

afterEach(() => {
  vi.unstubAllGlobals()
})

describe('page that breaks', () => {
  it('leaves the menu and every other page alone', async () => {
    signIn()
    serve(({ params }) => listPage([], params))
    await openPage(ROUTES.COMPANY.INBOX)

    await screen.findByText('Failed to load this page')
    expect(screen.getByText('The inbox is broken')).toBeDefined()
    expect(screen.getByRole('button', { name: 'Try Again' })).toBeDefined()
    fireEvent.click(screen.getByRole('link', { name: 'My Programs' }))

    await screen.findByText("You haven't created any programs yet")
    expect(screen.queryByText('The inbox is broken')).toBeNull()
  })

  it('says so outside of the menu too', async () => {
    await openPage(ROUTES.REGISTER)

    await screen.findByText('Failed to load this page')
    expect(screen.getByText('The sign-up is broken')).toBeDefined()
  })

  it('is loaded anew by its button', async () => {
    const reload = vi.fn()
    await openPage(ROUTES.REGISTER)
    const button = await screen.findByRole('button', { name: 'Try Again' })
    vi.stubGlobal('location', { ...window.location, reload })

    fireEvent.click(button)

    expect(reload).toHaveBeenCalledOnce()
  })
})
