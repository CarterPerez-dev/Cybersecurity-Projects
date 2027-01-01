// ===================
// ©AngelaMos | 2026
// register.test.tsx
//
// Tests for what follows after the form of the register page was sent
//
// Tests:
//   A new user comes to the login page and reads that the account is ready, also
//     with an address that has unusual signs
//   Somebody whose address is known already stays and reads why
//
// Connects to:
//   index.tsx - the register page, under test
//   harness.tsx - fakeBackend() answers the requests, render() shows the page
// ===================

import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { toast } from 'sonner'
import { beforeEach, expect, it, vi } from 'vitest'
import { ROUTES } from '@/config'
import { fakeBackend, fill, press, render, USER } from '@/test/harness'
import { Component as Register } from '.'

const PASSWORD = 'correct horse'

async function register(email = USER.email): Promise<HTMLElement> {
  const page = await render(
    <MemoryRouter initialEntries={[ROUTES.REGISTER]}>
      <Routes>
        <Route path={ROUTES.REGISTER} element={<Register />} />
        <Route path={ROUTES.LOGIN} element="login page" />
      </Routes>
    </MemoryRouter>
  )
  await fill(page, 'name', USER.name)
  await fill(page, 'email', email)
  await fill(page, 'password', PASSWORD)
  await fill(page, 'confirmPassword', PASSWORD)
  await press(page, 'Sign up')
  return page
}

beforeEach(() => {
  vi.useFakeTimers()
  vi.spyOn(toast, 'success')
  vi.spyOn(toast, 'error')
})

it('sends a new user to the login page', async () => {
  const requests = fakeBackend(() => ({ status: 201 }))
  const page = await register()
  expect(requests).toEqual(['post /v1/auth/register'])
  expect(page.textContent).toBe('login page')
  expect(toast.success).toHaveBeenLastCalledWith(
    'Account created. You can log in now.'
  )
})

it('takes an address with unusual signs', async () => {
  const requests = fakeBackend(() => ({ status: 201 }))
  await register('r&d@example.com')
  expect(requests).toEqual(['post /v1/auth/register'])
})

it('says that an address is known already', async () => {
  fakeBackend(() => ({
    status: 409,
    data: { code: 'DUPLICATE', message: 'email already exists' },
  }))
  const page = await register()
  expect(page.querySelector('h1')?.textContent).toBe('Sign up')
  expect(toast.error).toHaveBeenLastCalledWith(
    'Failed to create user: email already exists'
  )
})
