// ===================
// © AngelaMos | 2026
// PasskeyButton.test.tsx
//
// Tests for what the passkey button says about the browser and the device
//
// Tests:
//   A device that can check its user is announced without a promise about how,
//   because the browser does not tell a fingerprint from a PIN
//   Nothing is announced without such a device
//   Without WebAuthn the button is disabled and says why
//
// Connects to:
//   PasskeyButton.tsx - under test
//   auth.service.ts - isWebAuthnSupported(), isPlatformAuthenticatorAvailable()
// ===================
// @vitest-environment happy-dom

import { render } from 'solid-js/web'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { PasskeyButton } from './PasskeyButton'

const browser = vi.hoisted(() => ({
  isWebAuthnSupported: vi.fn<() => boolean>(),
  isPlatformAuthenticatorAvailable: vi.fn<() => Promise<boolean>>(),
}))

vi.mock('../../services', () => browser)

const press = vi.fn()
let leave: () => void

function show(): void {
  leave = render(
    () => <PasskeyButton mode="login" onClick={press} />,
    document.body
  )
}

function isDisabled(): boolean | undefined {
  return document.querySelector('button')?.disabled
}

function text(): string {
  return document.body.textContent
}

beforeEach(() => {
  vi.resetAllMocks()
  browser.isWebAuthnSupported.mockReturnValue(true)
})

afterEach(() => {
  leave()
})

it('names every way in which a device may check its user', async () => {
  browser.isPlatformAuthenticatorAvailable.mockResolvedValue(true)
  show()

  await vi.waitFor(() =>
    expect(text()).toContain('WORKS WITH FINGERPRINT, FACE OR PIN')
  )
  expect(isDisabled()).toBe(false)
})

it('announces nothing on a device that cannot check its user', async () => {
  browser.isPlatformAuthenticatorAvailable.mockResolvedValue(false)
  show()
  await browser.isPlatformAuthenticatorAvailable.mock.results[0]?.value

  expect(text()).toBe('LOGIN WITH PASSKEY')
  expect(isDisabled()).toBe(false)
})

it('is disabled in a browser without passkeys, and says so', () => {
  browser.isWebAuthnSupported.mockReturnValue(false)
  show()

  expect(text()).toContain('YOUR BROWSER DOES NOT SUPPORT PASSKEYS')
  expect(isDisabled()).toBe(true)
  expect(browser.isPlatformAuthenticatorAvailable).not.toHaveBeenCalled()
})
