// ===================
// © AngelaMos | 2026
// validators.test.ts
// ===================

import { describe, expect, it } from 'vitest'
import { validateDisplayName } from './validators'

describe('a display name', () => {
  it.each(["O'Brien", 'José', 'Ngọc-Anh', 'हिन्दी', ' J. R. 2 '])(
    'can be "%s"',
    (name) => {
      expect(validateDisplayName(name)).toEqual({ valid: true })
    }
  )

  it.each(['Bob (@bob)', 'Bob\u200b', '\u202eboB', 'Bob\nonline', '   '])(
    'cannot pretend to be more than a name (%j)',
    (name) => {
      expect(validateDisplayName(name).valid).toBe(false)
    }
  )
})
