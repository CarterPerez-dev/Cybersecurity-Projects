// ===================
// © AngelaMos | 2026
// validators.test.ts
//
// Tests for what a display name can be
//
// The backend has the same names in test_api.py, so that the form and the server
// agree on what a name is.
//
// Tests:
//   A name can have apostrophes, accents, digits, and letters of any alphabet
//   Brackets, line breaks, characters nobody can see, or only blanks are refused
//
// Connects to:
//   validators.ts - validateDisplayName()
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
