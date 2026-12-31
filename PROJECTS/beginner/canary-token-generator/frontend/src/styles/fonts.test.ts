// ===================
// ©AngelaMos | 2026
// fonts.test.ts
//
// Tests that the site brings along every font its styles ask for
//
// A missing font causes no error, because the browser just takes the next one
// in the list. In production nginx lets a browser keep a font for a year
// without asking again, so a new version of a font needs a new file name.
//
// Tests:
//   The first font of every rule is declared, and no other font is
//   Each font is in public/fonts, together with its license
//   The text can be read while a font is still loading
//   index.html loads nothing from another host
//
// Connects to:
//   styles.scss - the global styles, with the declarations of _font-faces.scss
//   *.module.scss - the styles of the pages and components
//   index.html - is searched for links to other hosts
// ===================

import { describe, expect, it } from 'vitest'
import html from '../../index.html?raw'
import globalStyles from '../styles.scss?inline'

const moduleStyles = import.meta.glob<string>('../**/*.module.scss', {
  query: '?inline',
  import: 'default',
  eager: true,
})

const shipped = Object.keys(import.meta.glob('/public/fonts/*'))

const matches = (text: string, pattern: RegExp): string[] =>
  [...text.matchAll(pattern)].map((match) => match[1] ?? '')

const nameIn = (family: string): string => family.replace(/["']/g, '').trim()

const firstChoices = new Set(
  [globalStyles, ...Object.values(moduleStyles)]
    .flatMap((css) => matches(css, /font-family:\s*([^,;}]+),/g))
    .map(nameIn)
)

const faces = matches(globalStyles, /@font-face\s*{([^}]*)}/g).map((rule) => ({
  rule,
  family: nameIn(matches(rule, /font-family:\s*([^;]+)/g)[0] ?? ''),
  file: matches(rule, /url\(["']?([^"')]+)/g)[0],
}))

describe('the fonts', () => {
  it('are declared for the first choice of every rule', () => {
    expect(firstChoices.size).toBeGreaterThan(0)
    expect(faces.map(({ family }) => family).sort()).toEqual(
      [...firstChoices].sort()
    )
  })

  it.each([...firstChoices])('ship %s with its license', (name) => {
    const face = faces.find(({ family }) => family === name)
    const stem = name.toLowerCase().replaceAll(' ', '-')

    expect(shipped).toContain(`/public${face?.file}`)
    expect(shipped).toContain(`/public/fonts/${stem}-license.txt`)
  })

  it('do not hold back the text while they load', () => {
    for (const { rule } of faces) {
      expect(rule).toContain('font-display: swap')
    }
  })
})

describe('the page', () => {
  it('loads nothing from another host', () => {
    expect(matches(html, /(?:href|src)="(\w*:?\/\/[^"]*)"/g)).toEqual([])
  })
})
