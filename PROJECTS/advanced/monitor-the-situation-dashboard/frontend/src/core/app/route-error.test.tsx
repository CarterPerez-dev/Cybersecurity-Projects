// ===================
// ©AngelaMos | 2026
// route-error.test.tsx
//
// Tests for a page that cannot be loaded or shown
//
// Tests:
//   A page whose file is gone leaves a message that speaks of an update
//   A page that fails while it is drawn leaves the reason
//   Both have a button that reloads the tab
//
// Connects to:
//   route-error.tsx, routers.tsx - under test
//   harness.tsx - renders the router
// ===================

import { act } from 'react'
import { RouterProvider } from 'react-router-dom'
import { beforeEach, expect, it, vi } from 'vitest'
import { ROUTES } from '@/config'
import { press, render } from '@/test/harness'
import { router } from './routers'

const fileIsGone = vi.hoisted(() => (): never => {
  throw new Error('404')
})
vi.mock('@/pages/admin', fileIsGone)
vi.mock('@/pages/dashboard', fileIsGone)
vi.mock('@/pages/login', fileIsGone)
vi.mock('@/pages/settings', fileIsGone)
vi.mock('@/pages/register', () => ({
  Component: () => {
    throw new Error('out of order')
  },
}))

const open = async (address: string): Promise<HTMLElement> => {
  const page = await render(<RouterProvider router={router} />)
  await act(async () => router.navigate(address))
  return page
}

beforeEach(() => {
  vi.useFakeTimers()
  vi.spyOn(console, 'error').mockImplementation(() => undefined)
})

it.each([
  ROUTES.HOME,
  ROUTES.DASHBOARD,
  ROUTES.LOGIN,
  ROUTES.SETTINGS,
  ROUTES.ADMIN.USERS,
])('speaks of an update when the file for %s is gone', async (address) => {
  const page = await open(address)
  expect(page.textContent).toContain('could not be loaded')
  expect(page.textContent).toContain('may have been updated')
  expect(page.textContent).not.toContain('cannot be shown')
})

it('names the reason when a page fails while it is drawn', async () => {
  const page = await open(ROUTES.REGISTER)
  expect(page.textContent).toContain('cannot be shown')
  expect(page.textContent).toContain('out of order')
  expect(page.textContent).not.toContain('updated')
})

it.each([ROUTES.LOGIN, ROUTES.REGISTER])(
  'offers to reload the tab in place of %s',
  async (address) => {
    const reload = vi.spyOn(window.location, 'reload').mockClear()
    reload.mockImplementation(() => undefined)
    const page = await open(address)
    expect(reload).not.toHaveBeenCalled()

    await press(page, 'Reload')
    expect(reload).toHaveBeenCalledOnce()
  }
)
