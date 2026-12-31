// ===================
// © AngelaMos | 2026
// vite.config.test.ts
//
// Test that the development server passes API requests on unchanged
//
// Starts Vite with the real configuration in front of a small HTTP server that
// answers with the path it was asked for. The backend has its routes under /api,
// so it could not answer a request that lost this prefix on the way.
//
// Tests:
//   vite.config.ts - the proxy for /api, with VITE_API_TARGET as its target
//
// Connects to:
//   vite.config.ts - loaded by createVite
// ===================

import { createServer as createBackend } from 'node:http'
import type { AddressInfo } from 'node:net'
import { createServer as createVite } from 'vite'
import { afterEach, expect, it, vi } from 'vitest'

const HOST = '127.0.0.1'
const ANY_PORT = 0

afterEach(() => {
  vi.unstubAllEnvs()
})

it('passes API requests on with their path unchanged', async () => {
  const backend = createBackend((request, response) => {
    response.end(request.url)
  })
  await new Promise<void>((resolve) => {
    backend.listen(ANY_PORT, HOST, resolve)
  })
  const { port } = backend.address() as AddressInfo
  vi.stubEnv('VITE_API_TARGET', `http://${HOST}:${port}`)
  const vite = await createVite({
    configFile: `${import.meta.dirname}/vite.config.ts`,
    logLevel: 'silent',
    server: { host: HOST, port: ANY_PORT },
  })
  await vite.listen()

  try {
    const [page] = vite.resolvedUrls?.local ?? []
    const response = await fetch(new URL('/api/health', page))
    expect(await response.text()).toBe('/api/health')
  } finally {
    await vite.close()
    backend.close()
  }
})
