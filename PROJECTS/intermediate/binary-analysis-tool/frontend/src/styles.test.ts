// ===================
// © AngelaMos | 2026
// styles.test.ts
//
// Tests that the application has the reset once
//
// Compiles the stylesheets with Sass, which looks for '@/styles' in the same
// order as in a build and finds the file styles.scss before the folder. The
// reset belongs to that file alone, because every module that brings a copy
// along makes its page larger. A module takes '@/styles/index', which has
// the same tokens and mixins and no rules. The short form has to break the
// build, or nobody would notice it.
//
// Tests:
//   The reset - in styles.scss, in no module, and not there by mistake
//
// Connects to:
//   styles.scss - brings the reset into the application
//   styles/_index.scss - what the modules use
// ===================
// @vitest-environment node

import { fileURLToPath } from 'node:url'
import { compile, compileString, type FileImporter } from 'sass'
import { describe, expect, it } from 'vitest'

const MODULES = Object.keys(import.meta.glob('./**/*.module.scss'))
const RESET = '-webkit-tap-highlight-color'

const importers: FileImporter<'sync'>[] = [
  {
    findFileUrl: (url) =>
      url.startsWith('@/')
        ? new URL(url.replace('@/', './'), import.meta.url)
        : null,
  },
]

const compiled = (path: string): string =>
  compile(fileURLToPath(new URL(path, import.meta.url)), { importers }).css

describe('the reset', () => {
  it('is in the stylesheet of the application', () => {
    expect(compiled('./styles.scss')).toContain(RESET)
  })

  it.each(MODULES)('is not in %s', (path) => {
    expect(compiled(path)).not.toContain(RESET)
  })

  it('does not come along with the short form, which breaks the build', () => {
    const module = "@use '@/styles' as *; .card { gap: $space-4; }"
    expect(MODULES).toContain('./pages/landing/landing.module.scss')
    expect(() => compileString(module, { importers })).toThrow(
      'Undefined variable'
    )
  })
})
