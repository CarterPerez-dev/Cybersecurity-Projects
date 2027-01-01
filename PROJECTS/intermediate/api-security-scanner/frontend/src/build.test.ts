// ===========================
// ©AngelaMos | 2026
// build.test.ts
//
// Tests how the build splits the app into files
//
// nginx lets browsers keep a file with a hash in its name for a year. A change
// in the app only spares a visitor the libraries if their files keep their names,
// so they must neither hold code of the app nor load any. That is why the app is
// built twice here, the second time with one more line in it.
//
// Tests:
//   React, the router and TanStack Query have a file each, and the app another
//   A change in the app gives its own file a new name, and no other
//
// Connects to:
//   vite.config.ts - says which library goes into which file
//   App.tsx - gets the additional line
//   prod.nginx - the year in the cache
// ===========================

import path from 'node:path'
import { build } from 'vite'
import { beforeAll, expect, it, vi } from 'vitest'

type Bundle = Extract<Awaited<ReturnType<typeof build>>, { output: unknown }>
type Chunk = Extract<Bundle['output'][number], { type: 'chunk' }>

const FRONTEND = path.resolve(import.meta.dirname, '..')
const TIME_FOR_A_BUILD_MS = 120_000

let chunks: Chunk[] = []

const buildApp = async (additionalLine = ''): Promise<Chunk[]> => {
  vi.stubEnv('NODE_ENV', 'production')
  const bundle = await build({
    root: FRONTEND,
    logLevel: 'silent',
    build: { write: false },
    plugins: [
      {
        name: 'change-the-app',
        transform: (code, id) =>
          id.endsWith('/src/App.tsx') ? `${code}\n${additionalLine}` : null,
      },
    ],
  })
  vi.unstubAllEnvs()

  return (bundle as Bundle).output.filter((file) => file.type === 'chunk')
}

const findChunksWithCodeFrom = (folder: string): string[] =>
  chunks
    .filter(({ modules }) =>
      Object.entries(modules).some(
        ([id, { renderedLength }]) => id.includes(folder) && renderedLength > 0
      )
    )
    .map(({ name }) => name)

beforeAll(async () => {
  chunks = await buildApp()
}, TIME_FOR_A_BUILD_MS)

it.each([
  ['React', 'vendor', '/node_modules/react/'],
  ['React DOM', 'vendor', '/node_modules/react-dom/'],
  ['the router', 'router', '/node_modules/react-router/'],
  ['TanStack Query', 'query', '/node_modules/@tanstack/query-core/'],
  ['the app', 'index', path.join(FRONTEND, 'src')],
])('puts the code of %s into %s alone', (_what, name, folder) => {
  expect(findChunksWithCodeFrom(folder)).toEqual([name])
})

it(
  'renames only the file of the app when the app changes',
  async () => {
    const changed = await buildApp('globalThis.isChanged = true')
    const files = changed.map(({ fileName }) => fileName)

    const renamed = chunks.filter(({ fileName }) => !files.includes(fileName))
    expect(renamed.map(({ name }) => name)).toEqual(['index'])
  },
  TIME_FOR_A_BUILD_MS
)
