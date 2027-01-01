// ===================
// ©AngelaMos | 2026
// sessions.test.ts
//
// Tests for the names of devices and for the session behind an access token
//
// Tests:
//   Common browsers and systems are recognized, although they imitate others
//   Anything else is shown as it is, or as unknown if there is nothing
//   The ID of the session is read from a token, and from nothing else
//
// Connects to:
//   sessions.ts - describeDevice() and sessionIdOf() are under test
// ===================

import { expect, it } from 'vitest'
import { describeDevice, sessionIdOf } from './sessions'

const WEBKIT = 'AppleWebKit/537.36 (KHTML, like Gecko)'
const IPHONE =
  'Mozilla/5.0 (iPhone; CPU iPhone OS 26_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko)'

it.each([
  [
    'Chrome on Linux',
    `Mozilla/5.0 (X11; Linux x86_64) ${WEBKIT} Chrome/143.0.0.0 Safari/537.36`,
  ],
  [
    'Edge on Windows',
    `Mozilla/5.0 (Windows NT 10.0; Win64; x64) ${WEBKIT} Chrome/143.0.0.0 Safari/537.36 Edg/143.0.0.0`,
  ],
  [
    'Opera on Windows',
    `Mozilla/5.0 (Windows NT 10.0; Win64; x64) ${WEBKIT} Chrome/142.0.0.0 Safari/537.36 OPR/126.0.0.0`,
  ],
  [
    'Firefox on macOS',
    'Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:146.0) Gecko/20100101 Firefox/146.0',
  ],
  [
    'Safari on macOS',
    'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.1 Safari/605.1.15',
  ],
  ['Safari on iPhone', `${IPHONE} Version/26.1 Mobile/15E148 Safari/604.1`],
  ['Chrome on iPhone', `${IPHONE} CriOS/143.0.0.0 Mobile/15E148 Safari/604.1`],
  ['Firefox on iPhone', `${IPHONE} FxiOS/146.0 Mobile/15E148 Safari/605.1.15`],
  [
    'Samsung Internet on Android',
    `Mozilla/5.0 (Linux; Android 10; K) ${WEBKIT} SamsungBrowser/28.0 Chrome/130.0.0.0 Mobile Safari/537.36`,
  ],
  [
    'Chrome on ChromeOS',
    `Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) ${WEBKIT} Chrome/143.0.0.0 Safari/537.36`,
  ],
  ['curl/8.5.0', 'curl/8.5.0'],
  ['Unknown device', ''],
])('recognizes %s', (device, userAgent) => {
  expect(describeDevice(userAgent)).toBe(device)
})

it('reads the session out of an access token', () => {
  const claims = { sub: 'u1', sid: 'the-session', note: '???>>>' }
  const payload = btoa(JSON.stringify(claims))
    .replaceAll('+', '-')
    .replaceAll('/', '_')
    .replaceAll('=', '')
  expect(payload).toMatch(/[-_]/)
  expect(sessionIdOf(`header.${payload}.signature`)).toBe('the-session')
})

it.each([
  ['there is no token', null],
  ['the token is no JWT', 'token'],
  ['the token names no session', `header.${btoa('{"sub":"u1"}')}.signature`],
])('knows no session when %s', (_, token) => {
  expect(sessionIdOf(token)).toBeUndefined()
})
