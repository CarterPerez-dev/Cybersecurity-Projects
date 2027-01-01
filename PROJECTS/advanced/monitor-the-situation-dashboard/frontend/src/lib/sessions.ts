// ===================
// ©AngelaMos | 2026
// sessions.ts
//
// Tells the sessions of a user apart
//
// Browsers describe themselves in a long text that also names their relatives:
// Edge claims to be Chrome, and Chrome to be Safari. So the first pattern that
// matches wins. The access token is a JWT, and its claim sid is the ID of the
// session that it belongs to.
//
// Key exports:
//   describeDevice - Browser and system of a user agent, such as Chrome on Linux
//   sessionIdOf - ID of the session behind an access token
//
// Connects to:
//   index.tsx (settings) - lists the sessions, and marks its own
//   jwt.go - puts the claim sid into the token
// ===================

import { z } from 'zod'

const UNKNOWN_DEVICE = 'Unknown device'

const BROWSERS: readonly [string, RegExp][] = [
  ['Edge', /Edg(e|A|iOS)?\//],
  ['Opera', /OPR\//],
  ['Samsung Internet', /SamsungBrowser\//],
  ['Firefox', /(Firefox|FxiOS)\//],
  ['Chrome', /(Chrome|CriOS)\//],
  ['Safari', /Safari\//],
]

const SYSTEMS: readonly [string, RegExp][] = [
  ['Windows', /Windows/],
  ['Android', /Android/],
  ['iPhone', /iPhone/],
  ['iPad', /iPad/],
  ['macOS', /Macintosh/],
  ['ChromeOS', /CrOS/],
  ['Linux', /Linux/],
]

const payloadSchema = z.object({ sid: z.string() })

function firstMatch(
  names: readonly [string, RegExp][],
  userAgent: string
): string | undefined {
  return names.find(([, pattern]) => pattern.test(userAgent))?.[0]
}

export function describeDevice(userAgent: string): string {
  const known = [
    firstMatch(BROWSERS, userAgent),
    firstMatch(SYSTEMS, userAgent),
  ].filter(Boolean)
  return known.join(' on ') || userAgent || UNKNOWN_DEVICE
}

export function sessionIdOf(accessToken: string | null): string | undefined {
  try {
    const [, payload = ''] = accessToken?.split('.') ?? []
    const json = atob(payload.replaceAll('-', '+').replaceAll('_', '/'))
    return payloadSchema.parse(JSON.parse(json)).sid
  } catch {
    return undefined
  }
}
