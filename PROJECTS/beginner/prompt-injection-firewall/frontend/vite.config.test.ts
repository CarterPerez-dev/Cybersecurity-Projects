// @vitest-environment node
// ===================
// © AngelaMos | 2026
// vite.config.test.ts
//
// Test for the proxy of the dev server
//
// It starts the dev server with vite.config.ts, and behind it a small backend
// that answers with the path it was asked for. Both take a free port on
// 127.0.0.1.
//
// Tests:
//   A call to /api reaches the backend with its path unchanged
//
// Connects to:
//   vite.config.ts - the settings under test
//   app.py - has /api in its routes, so the proxy must not cut it off
// ===================

import { createServer as createBackend, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import path from 'node:path'
import { createServer, type ViteDevServer } from 'vite'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'

const LOOPBACK = '127.0.0.1'

let backend: Server
let vite: ViteDevServer

beforeEach(async () => {
  backend = createBackend((request, response) => response.end(request.url))
  await new Promise<void>((listening) => backend.listen(0, LOOPBACK, listening))
  const { port } = backend.address() as AddressInfo
  vi.stubEnv('VITE_API_TARGET', `http://${LOOPBACK}:${port}`)

  vite = await createServer({
    configFile: path.resolve(import.meta.dirname, 'vite.config.ts'),
    logLevel: 'silent',
    optimizeDeps: { noDiscovery: true, include: [] },
    server: { host: LOOPBACK, port: 0, watch: null },
  })
  await vite.listen()
})

afterEach(async () => {
  await vite.close()
  backend.close()
  vi.unstubAllEnvs()
})

it('hands an API call to the backend under the path it was made with', async () => {
  const response = await fetch(
    new URL('/api/levels', vite.resolvedUrls?.local[0])
  )

  expect(await response.text()).toBe('/api/levels')
})
