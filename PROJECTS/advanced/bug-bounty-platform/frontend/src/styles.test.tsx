// ===================
// © AngelaMos | 2026
// styles.test.tsx
//
// Tests for what the stylesheets bring into the browser
//
// They are compiled with Sass, which looks for '@/styles' in the same order as a
// build does, so it finds styles.scss and not the folder. The reset belongs to
// that file alone. A module takes its colors and sizes from '@/styles/index'. A
// toast has the colors of the site only if toast.module.scss wins over the styles
// of sonner. A script adds those, after the stylesheet of a build but before the
// ones of the dev server, so the order must not matter. withoutModules writes the
// selectors as they are once the class has a name of its own.
//
// Tests:
//   The reset is in the stylesheet of the app, and in no other
//   A toast looks like the rest of the site, and an error has a red border
//
// Connects to:
//   styles.scss, toast.module.scss - under test, with all other stylesheets
//   App.tsx - gives the toasts their class
//   vite.config.test.ts - checks what is left of the styles in a build
//   testing/app.tsx - renders the app
// ===================
// @vitest-environment jsdom

import { act, screen } from '@testing-library/react'
import { compile } from 'sass'
import { toast } from 'sonner'
import { describe, expect, it } from 'vitest'
import { ROUTES } from '@/config'
import { openPage } from '@/testing/app'

const STYLES_OF_PARTS = Object.keys(
  import.meta.glob(['./**/*.scss', '!./styles.scss', '!./styles/**'])
)
const RESET = 'box-sizing: border-box'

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

const withoutModules = (css: string): string =>
  css.replaceAll('.toaster', "[class*='toaster']").replaceAll(':global(', ':is(')

describe('the reset', () => {
  it('is in the stylesheet of the app', () => {
    expect(compiled('./styles.scss')).toContain(RESET)
  })

  it.each(STYLES_OF_PARTS)('is not in %s', (path) => {
    expect(compiled(path)).not.toContain(RESET)
  })
})

describe.each([
  ['before', 'prepend'],
  ['after', 'append'],
] as const)('toast.module.scss %s the styles of sonner', (_, position) => {
  it.each([
    ['success', 'rgb(46, 46, 46)'],
    ['error', 'rgb(220, 40, 40)'],
  ] as const)('decides how a toast of type %s looks', async (type, border) => {
    const own = document.createElement('style')
    own.textContent = withoutModules(compiled('./core/app/toast.module.scss'))
    document.head[position](own)
    await openPage(ROUTES.HOME)

    act(() => {
      toast[type]('Saved')
    })
    const title = await screen.findByText('Saved')
    const look = getComputedStyle(
      title.closest('[data-sonner-toast]') as HTMLElement
    )

    expect(look.borderTopColor).toBe(border)
    expect(look.backgroundColor).toBe('rgb(23, 23, 23)')
    expect(look.paddingTop).toBe('12px')
    expect(look.fontSize).toBe('14px')
    own.remove()
  })
})
