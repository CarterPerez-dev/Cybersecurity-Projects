// ===================
// © AngelaMos | 2026
// api.config.test.ts
//
// Test that the client can read the answers of an API on another origin
//
// A small HTTP server stands in for the API and allows every origin with a *, as
// the backend does by default. jsdom applies CORS like a browser, so the test
// fails if the client starts to send credentials.
//
// Tests:
//   apiClient - reads a JSON answer from another origin
//
// Connects to:
//   api.config.ts - imported after VITE_API_URL is set to the server
// ===================
// @vitest-environment jsdom
/// <reference types="node" />

import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { afterEach, expect, it, vi } from 'vitest'

const HOST = '127.0.0.1'
const ANY_PORT = 0

afterEach(() => {
  vi.unstubAllEnvs()
})

it('can read the answers of an API on another origin', async () => {
  const api = createServer((_request, response) => {
    response.setHeader('Access-Control-Allow-Origin', '*')
    response.setHeader('Access-Control-Allow-Headers', 'content-type,accept')
    response.end('{"status":"ok"}')
  })
  await new Promise<void>((resolve) => {
    api.listen(ANY_PORT, HOST, resolve)
  })
  const { port } = api.address() as AddressInfo
  vi.stubEnv('VITE_API_URL', `http://${HOST}:${port}/api`)
  const { apiClient } = await import('./api.config')

  try {
    const { data } = await apiClient.get('/health')
    expect(data).toEqual({ status: 'ok' })
  } finally {
    api.close()
  }
})
