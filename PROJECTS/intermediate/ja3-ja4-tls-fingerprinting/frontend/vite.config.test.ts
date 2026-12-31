// @vitest-environment node

// ===================
// ©AngelaMos | 2026
// vite.config.test.ts
//
// Tests for what Vite makes of index.html, and for where it finds its settings
//
// They load the real vite.config.ts. A variable in the environment, even an
// empty one, goes before the .env files of whoever runs the tests. That is why
// pageWith() always sets both.
//
// Tests:
//   The page has the title and the address it is given
//   Without them it names the project, and no other site
//   The .env files are looked for in the folder that has .env.example
//
// Connects to:
//   vite.config.ts - the settings under test
//   index.html - the page that is filled in
// ===================

import { existsSync, readFileSync } from 'node:fs'
import path from 'node:path'
import { createServer, resolveConfig } from 'vite'
import { afterEach, describe, expect, it, vi } from 'vitest'

const root = import.meta.dirname

vi.setConfig({ testTimeout: 60_000 })

async function pageWith(settings: {
  VITE_APP_TITLE: string
  VITE_SITE_URL: string
}): Promise<string> {
  for (const [name, value] of Object.entries(settings)) vi.stubEnv(name, value)
  const server = await createServer({
    root,
    logLevel: 'error',
    optimizeDeps: { noDiscovery: true },
    server: { middlewareMode: true, watch: null, ws: false },
  })
  try {
    const template = readFileSync(path.join(root, 'index.html'), 'utf8')
    return await server.transformIndexHtml('/', template)
  } finally {
    await server.close()
  }
}

afterEach(() => vi.unstubAllEnvs())

describe('the page', () => {
  it('carries the title and the address it is given', async () => {
    const page = await pageWith({
      VITE_APP_TITLE: 'My Sensor',
      VITE_SITE_URL: 'https://tls.example.com',
    })
    expect(page).toContain('<title>My Sensor</title>')
    expect(page.match(/content="My Sensor"/g)).toHaveLength(3)
    expect(page.match(/https:[^"]*/g)).toEqual([
      'https://tls.example.com/assets/og-image.jpg',
      'https://tls.example.com/assets/og-image.jpg',
    ])
  })

  it('names the project and no other site when it is given nothing', async () => {
    const page = await pageWith({ VITE_APP_TITLE: '', VITE_SITE_URL: '' })
    expect(page).toContain('<title>JA3/JA4 TLS Fingerprinting</title>')
    expect(page).not.toMatch(/%\w+%/)
    expect(page).not.toMatch(/https?:/)
  })

  it('takes its settings from the files the recipes create', async () => {
    const { envDir } = await resolveConfig({ root }, 'build')
    expect(existsSync(path.join(String(envDir), '.env.example'))).toBe(true)
  })
})
