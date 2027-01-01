// ===========================
// ©AngelaMos | 2026
// index-html.test.ts
//
// Tests that index.html and the web manifest only link to files that exist
//
// The build does not notice a link to an icon or a manifest that is missing.
//
// Tests:
//   Every link of index.html that begins with a slash leads to a file
//   The manifest has the name of the app, and its icons exist
//
// Connects to:
//   index.html, site.webmanifest - the files under test
//   constants.ts - APP_NAME
// ===========================

import { existsSync, readFileSync } from 'node:fs'
import path from 'node:path'
import { expect, it } from 'vitest'
import { APP_NAME } from '@/config/constants'

interface Manifest {
  name: string
  short_name: string
  icons: { src: string }[]
}

const FRONTEND = path.resolve(import.meta.dirname, '..')

const read = (file: string): string =>
  readFileSync(path.join(FRONTEND, file), 'utf8')

const isMissing = (url: string): boolean =>
  !existsSync(path.join(FRONTEND, url)) &&
  !existsSync(path.join(FRONTEND, 'public', url))

const links = [...read('index.html').matchAll(/(?:href|src)="(\/[^"]*)"/g)].map(
  ([, url]) => url ?? ''
)

it('links to files that exist', () => {
  expect(links).toContain('/src/main.tsx')
  expect(links.filter(isMissing)).toEqual([])
})

it('links to a manifest that names the app and its icons', () => {
  const file = links.find((url) => url.includes('manifest')) ?? ''
  const manifest = JSON.parse(read(path.join('public', file))) as Manifest

  expect(manifest.name).toBe(APP_NAME)
  expect(manifest.short_name).not.toBe('')
  expect(manifest.icons.map(({ src }) => src).filter(isMissing)).toEqual([])
})
