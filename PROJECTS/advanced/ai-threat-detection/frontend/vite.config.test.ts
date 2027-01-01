/**
 * ©AngelaMos | 2026
 * vite.config.test.ts
 *
 * Tests that the dev server adds the API key to the requests
 * of the dashboard, and to no others
 *
 * A page on another site can post a form to the dev server
 * through the browser of someone who runs it. The key would
 * sign that request, so it only goes to requests with the
 * marker, which a form cannot set. Takes the proxy out of the
 * real configuration and passes requests by the listener it
 * registers. Connects to vite.config.ts, src/config.ts
 */

import { EventEmitter } from 'node:events'
import type { ProxyOptions } from 'vite'
import { afterEach, expect, it, vi } from 'vitest'
import { DASHBOARD_HEADERS } from './src/config.ts'
import viteConfig from './vite.config.ts'

const API_KEY = 'a-real-secret'

const headersAddedTo = (
  request: Record<string, string>
): Record<string, string> => {
  vi.stubEnv('API_KEY', API_KEY)
  const { server } = viteConfig({ command: 'serve', mode: 'development' })
  const api = server?.proxy?.['/api'] as ProxyOptions

  const proxy = new EventEmitter()
  api.configure?.(proxy as Parameters<typeof api.configure>[0], api)

  const added: Record<string, string> = {}
  const setHeader = (name: string, value: string): void => {
    added[name] = value
  }
  const headers = Object.fromEntries(
    Object.entries(request).map(([name, value]) => [name.toLowerCase(), value])
  )
  proxy.emit('proxyReq', { setHeader }, { headers })
  return added
}

afterEach(() => {
  vi.unstubAllEnvs()
})

it('signs a request of the dashboard', () => {
  expect(headersAddedTo(DASHBOARD_HEADERS)).toEqual({ 'X-API-Key': API_KEY })
})

it('does not sign a request without the marker', () => {
  expect(headersAddedTo({})).toEqual({})
})

it('does not sign a request with another marker', () => {
  expect(headersAddedTo({ 'X-Requested-With': 'XMLHttpRequest' })).toEqual({})
})
