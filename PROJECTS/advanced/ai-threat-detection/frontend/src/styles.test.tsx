// ===================
// © AngelaMos | 2026
// styles.test.tsx
//
// Tests that the stylesheets arrive as they are meant
//
// Compiles them with Sass, which looks for '@/styles' in the
// same order as in a build. The reset belongs to styles.scss
// alone. A file that brings its own copy makes every page
// larger. A toast has the colors of the site only if
// toast.scss wins over the styles of sonner. A script adds
// those, after the stylesheet of a build but before the ones
// of the dev server, so the order must not matter.
// The live feed shows an alert in one line if it is wide enough
// for that. What the other columns leave has to be enough for a
// path then, because the path is what tells attacks apart.
// jsdom knows no widths, so the test adds them up. What counts
// is the width of the feed and not that of the window. While
// the dashboard has no numbers, the feed is alone in its row
// and fills it.
// Connects to styles.scss, core/app/toast.scss, App.tsx,
// components/alert-feed.module.scss,
// pages/dashboard/dashboard.module.scss
// ===================
// @vitest-environment jsdom

import { act, cleanup, render, screen } from '@testing-library/react'
import { compile } from 'sass'
import { Toaster, toast } from 'sonner'
import { afterEach, describe, expect, it } from 'vitest'

const STYLES_OF_PARTS = Object.keys(
  import.meta.glob(['./**/*.scss', '!./styles.scss', '!./styles/**'])
)
const RESET = 'box-sizing: border-box'

const FEED = './components/alert-feed.module.scss'
const BADGE_PX = 64
const GAPS_AND_PADDING_PX = 100
const READABLE_PATH_PX = 150

const compiled = (path: string): string =>
  compile(new URL(path, import.meta.url).pathname, {
    importers: [
      {
        findFileUrl: (url) =>
          url.startsWith('@/')
            ? new URL(url.replace('@/', './'), import.meta.url)
            : null,
      },
    ],
  }).css

const showToast = async (type: 'success' | 'error'): Promise<HTMLElement> => {
  render(
    <div className="app">
      <Toaster theme="dark" />
    </div>
  )
  act(() => {
    toast[type]('Retraining started')
  })
  const title = await screen.findByText('Retraining started')
  return title.closest('[data-sonner-toast]') as HTMLElement
}

afterEach(() => {
  toast.dismiss()
  cleanup()
})

describe('the reset', () => {
  it('is in the stylesheet of the application', () => {
    expect(compiled('./styles.scss').includes(RESET)).toBe(true)
  })

  it.each(STYLES_OF_PARTS)('is not in %s', (path) => {
    expect(compiled(path).includes(RESET)).toBe(false)
  })
})

describe('the live feed', () => {
  it('has room for the path wherever an alert takes one line', () => {
    const css = compiled(FEED)
    const oneLineFrom = Number(css.match(/@container \(width < (\d+)px\)/)?.[1])
    const columns = css.match(/grid-template-columns: (.+);/)?.[1] ?? ''
    const widths = [...columns.matchAll(/(\d+)px/g)].map(([, px]) => Number(px))
    const taken = widths.reduce((sum, px) => sum + px, BADGE_PX)

    expect(widths).toHaveLength(4)
    expect(oneLineFrom - taken - GAPS_AND_PADDING_PX).toBeGreaterThanOrEqual(
      READABLE_PATH_PX
    )
  })

  it('gives the path a second line wherever the feed itself is too narrow', () => {
    const css = compiled(FEED)
    const narrow = css.slice(css.indexOf('@container'))

    expect(css).toMatch(/\.list \{[^}]*container-type: inline-size/)
    expect(narrow).toMatch(/\.path \{\s*grid-column: 1\s*\/\s*3/)
  })

  it('takes the place of the lists as well while they are missing', () => {
    const css = compiled('./pages/dashboard/dashboard.module.scss')

    expect(css).toMatch(/\.bottomRow > :only-child \{\s*grid-column: 1\s*\/\s*-1/)
  })
})

describe.each([
  ['before', 'prepend'],
  ['after', 'append'],
] as const)('toast.scss %s the styles of sonner', (_order, position) => {
  it.each([
    ['success', 'rgb(46, 46, 46)'],
    ['error', 'rgb(193, 31, 31)'],
  ] as const)('decides how a toast of type %s looks', async (type, border) => {
    const own = document.createElement('style')
    own.textContent = compiled('./core/app/toast.scss')
    document.head[position](own)

    const look = getComputedStyle(await showToast(type))

    expect(look.backgroundColor).toBe('rgb(31, 31, 31)')
    expect(look.borderTopColor).toBe(border)
    expect(look.paddingTop).toBe('12px')
    expect(look.fontSize).toBe('14px')
    expect(look.fontFamily).toContain('Inter')
    own.remove()
  })
})
