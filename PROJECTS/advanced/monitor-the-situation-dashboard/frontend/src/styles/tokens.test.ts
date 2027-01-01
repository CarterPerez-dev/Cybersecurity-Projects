// ===================
// ©AngelaMos | 2026
// tokens.test.ts
//
// Test for the CSS variables that the stylesheets and the components use
//
// A browser ignores a declaration with a variable that nobody defines, and
// neither Sass nor Stylelint reports it.
//
// Tests:
//   Every variable that is used is defined in a stylesheet
//
// Connects to:
//   _tokens.scss - defines the variables
//   vite.config.ts - lets a test read the text of a stylesheet
// ===================

import { expect, it } from 'vitest'

const textOf = (files: Record<string, string>): string =>
  Object.values(files).join('\n')

const styles = textOf(
  import.meta.glob<string>('/src/**/*.scss', {
    query: '?raw',
    import: 'default',
    eager: true,
  })
)

const components = textOf(
  import.meta.glob<string>('/src/**/*.tsx', {
    query: '?raw',
    import: 'default',
    eager: true,
  })
)

const names = (text: string, pattern: RegExp): Set<string> =>
  new Set([...text.matchAll(pattern)].map(([, name]) => name))

it('uses no variable that is not defined', () => {
  const used = names(styles + components, /var\(\s*(--[\w-]+)/g)
  const defined = names(styles, /^\s*(--[\w-]+)\s*:/gm)

  expect(used).toContain('--fg-1')
  expect([...used].filter((name) => !defined.has(name))).toEqual([])
})
