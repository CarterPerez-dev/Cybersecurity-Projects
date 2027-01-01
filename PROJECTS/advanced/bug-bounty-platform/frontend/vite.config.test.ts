// ===================
// ©AngelaMos | 2026
// vite.config.test.ts
//
// Tests for the settings of Vite, and for the styles that a build contains
//
// The build is a real one that writes no files. It leaves out styles that nothing
// seems to use, which no other test would notice.
//
// Tests:
//   The .env is read from the folder that has .env.example
//   /api goes to VITE_API_TARGET, without the prefix that nginx takes off
//   Without that setting it goes to the port that .env.example names
//   A build has the reset once, and the look of the toasts
//
// Connects to:
//   vite.config.ts - under test
//   styles.scss, toast.module.scss - looked for in the build
// ===================

import { existsSync, readFileSync } from 'node:fs'
import path from 'node:path'
import { parseEnv } from 'node:util'
import { build, type ProxyOptions, type Rolldown, type UserConfig } from 'vite'
import { afterEach, describe, expect, it, vi } from 'vitest'
import config from './vite.config'

const BUILD_TIMEOUT_MS = 120_000

const load = (): UserConfig => config({ command: 'serve', mode: 'development' })

const apiProxy = (): ProxyOptions =>
  load().server?.proxy?.['/api'] as ProxyOptions

const buildStyles = async (): Promise<string> => {
  const { output } = (await build({
    root: import.meta.dirname,
    logLevel: 'silent',
    build: { write: false },
  })) as Rolldown.RolldownOutput

  return output
    .filter((file) => file.type === 'asset' && file.fileName.endsWith('.css'))
    .map((file) => ('source' in file ? String(file.source) : ''))
    .join('\n')
}

afterEach(() => {
  vi.unstubAllEnvs()
})

describe('vite settings', () => {
  it('come from the .env that Compose reads too', () => {
    const { envDir } = load()

    expect(existsSync(path.join(String(envDir), '.env.example'))).toBe(true)
  })

  it('send requests for the API where the environment says', () => {
    vi.stubEnv('VITE_API_TARGET', 'http://backend:8000')

    const { target, rewrite } = apiProxy()

    expect(target).toBe('http://backend:8000')
    expect(rewrite?.('/api/v1/programs')).toBe('/v1/programs')
  })

  it('send them to the backend of the dev stack if it says nothing', () => {
    const sample = path.join(String(load().envDir), '.env.example')
    const { VITE_API_TARGET } = parseEnv(readFileSync(sample, 'utf8'))
    vi.stubEnv('VITE_API_TARGET', '')

    expect(apiProxy().target).toBe(VITE_API_TARGET)
  })
})

describe('build', () => {
  it(
    'has the reset once, and the look of the toasts',
    async () => {
      const styles = await buildStyles()

      expect(styles.match(/box-sizing: ?border-box/g)).toHaveLength(1)
      expect(styles).toMatch(/\[data-type=["']?error["']?\] ?\{border-color:/)
    },
    BUILD_TIMEOUT_MS
  )
})
