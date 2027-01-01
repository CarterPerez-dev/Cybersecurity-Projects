/**
 * ©AngelaMos | 2026
 * vite.config.test.ts
 *
 * Tests that the dev server lends the API key to the dashboard,
 * and to no other page
 *
 * A page on another site, or behind another port of this
 * machine, can send requests to the dev server through the
 * browser of someone who runs it. The key would sign them, so
 * it only goes to requests with the marker. A form cannot set
 * that, and a script has to ask the server for permission
 * first. A site whose name points to this machine needs no
 * permission, so the dev server may only answer to names that
 * it knows. The backend looks at the name once more, and has to
 * get the one that the browser used. A WebSocket needs no
 * permission either. The backend decides about it by comparing
 * the address of the page with the Host, so both have to arrive
 * as the browser sent them.
 * Runs the
 * dev server with the real configuration, in front of a
 * stand-in for the backend that writes down what it receives.
 * Connects to vite.config.ts, src/config.ts, app/api/deps.py
 */

import {
  createServer as createBackend,
  type IncomingHttpHeaders,
  request,
  type Server,
} from 'node:http'
import type { AddressInfo } from 'node:net'
import { createServer, type ViteDevServer } from 'vite'
import { afterAll, beforeAll, beforeEach, expect, it, vi } from 'vitest'
import { DASHBOARD_HEADERS } from './src/config.ts'

const API_KEY = 'a-real-secret'
const LOOPBACK = '127.0.0.1'
const ADDRESS = 'localhost:46969'
const UPGRADE = { Connection: 'Upgrade', Upgrade: 'websocket' }
const UPGRADED =
  'HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n'

let backend: Server
let devServer: ViteDevServer
let received: IncomingHttpHeaders[]

const portOf = (server: Pick<Server, 'address'> | null): number => {
  const address = server?.address() as AddressInfo | undefined
  return address?.port ?? 0
}

const send = (
  path: string,
  headers: Record<string, string>,
  method = 'GET'
): Promise<IncomingHttpHeaders> =>
  new Promise((resolve, reject) => {
    request({
      host: LOOPBACK,
      port: portOf(devServer.httpServer),
      path,
      method,
      headers: { Host: ADDRESS, ...headers },
    })
      .on('response', (response) => {
        response.resume()
        resolve(response.headers)
      })
      .on('upgrade', (response, socket) => {
        socket.destroy()
        resolve(response.headers)
      })
      .on('error', reject)
      .end()
  })

beforeAll(async () => {
  backend = createBackend((incoming, response) => {
    received.push(incoming.headers)
    response.end()
  }).on('upgrade', (incoming, socket) => {
    received.push(incoming.headers)
    socket.end(UPGRADED)
  })
  await new Promise<void>((resolve) => {
    backend.listen(0, LOOPBACK, resolve)
  })

  vi.stubEnv('API_KEY', API_KEY)
  vi.stubEnv(
    'ALLOWED_ORIGINS',
    'https://vigil.example.com, http://soc.example.net:8080'
  )
  vi.stubEnv('VITE_API_TARGET', `http://${LOOPBACK}:${portOf(backend)}`)
  devServer = await createServer({
    configFile: `${import.meta.dirname}/vite.config.ts`,
    logLevel: 'silent',
    optimizeDeps: { noDiscovery: true, include: [] },
    server: { host: LOOPBACK, port: 0, watch: null },
  })
  await devServer.listen()
})

beforeEach(() => {
  received = []
})

afterAll(async () => {
  await devServer.close()
  backend.close()
  vi.unstubAllEnvs()
})

it('signs a request of the dashboard', async () => {
  await send('/api/threats', DASHBOARD_HEADERS)

  expect(received).toMatchObject([{ 'x-api-key': API_KEY }])
})

it.each([
  ['without the marker', {}],
  ['with another marker', { 'X-Requested-With': 'XMLHttpRequest' }],
])('does not sign a request %s', async (_name, headers) => {
  await send('/api/threats', headers)

  expect(received).toHaveLength(1)
  expect(received[0]).not.toHaveProperty('x-api-key')
})

it.each([
  'localhost:46969',
  '[::1]:46969',
  'vigil.example.com',
  'soc.example.net:8080',
])('signs a request to %s, and tells the backend that name', async (Host) => {
  await send('/api/threats', { ...DASHBOARD_HEADERS, Host })

  expect(received).toMatchObject([{ 'x-api-key': API_KEY, host: Host }])
})

it.each(['evil.example:46969', 'vigil.example.com.evil.example'])(
  'does not pass on a request to %s',
  async (Host) => {
    await send('/api/threats', { ...DASHBOARD_HEADERS, Host })

    expect(received).toEqual([])
  }
)

it.each([
  'https://evil.example',
  'http://localhost:3000',
  'http://127.0.0.1:3000',
])('does not let a script on %s set the marker', async (page) => {
  const permission = await send(
    '/api/models/retrain',
    {
      Origin: page,
      'Access-Control-Request-Method': 'POST',
      'Access-Control-Request-Headers': 'x-requested-with',
    },
    'OPTIONS'
  )

  expect(permission).not.toHaveProperty('access-control-allow-origin')
})

it.each([`http://${ADDRESS}`, 'https://evil.example'])(
  'tells the backend that a socket belongs to a page of %s',
  async (page) => {
    await send('/ws/alerts', { ...UPGRADE, Origin: page })

    expect(received).toMatchObject([{ host: ADDRESS, origin: page }])
  }
)
