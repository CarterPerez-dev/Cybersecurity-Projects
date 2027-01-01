// ===================
// © AngelaMos | 2026
// validators.ts
//
// Checks for the two names of an account
//
// The form for registering checks both here before anything is sent. The lengths
// and characters are those that the server accepts. Capital letters in a username
// pass, because it is converted to lower case afterwards.
//
// Key exports:
//   validateUsername, validateDisplayName - The two names of an account
//   ValidationResult - Whether the input is valid, and the text to show if not
//
// Connects to:
//   AuthForm.tsx - shows the text below the field
//   config.ts - the lengths
// ===================

import {
  DISPLAY_NAME_MAX_LENGTH,
  DISPLAY_NAME_MIN_LENGTH,
  USERNAME_MAX_LENGTH,
  USERNAME_MIN_LENGTH,
} from '../config'

export interface ValidationResult {
  valid: boolean
  error?: string
}

const USERNAME_PATTERN = /^[a-zA-Z0-9_-]+$/
const DISPLAY_NAME_PATTERN = /^[\p{L}\p{M}\p{N} '._-]+$/u

export function validateUsername(username: string): ValidationResult {
  const trimmed = username.trim()

  if (trimmed.length === 0) {
    return { valid: false, error: 'Username is required' }
  }

  if (trimmed.length < USERNAME_MIN_LENGTH) {
    return {
      valid: false,
      error: `Username must be at least ${USERNAME_MIN_LENGTH} characters`,
    }
  }

  if (trimmed.length > USERNAME_MAX_LENGTH) {
    return {
      valid: false,
      error: `Username must be at most ${USERNAME_MAX_LENGTH} characters`,
    }
  }

  if (!USERNAME_PATTERN.test(trimmed)) {
    return {
      valid: false,
      error:
        'Username can only contain letters, numbers, underscores, and hyphens',
    }
  }

  return { valid: true }
}

export function validateDisplayName(displayName: string): ValidationResult {
  const trimmed = displayName.trim()

  if (trimmed.length === 0) {
    return { valid: false, error: 'Display name is required' }
  }

  if (trimmed.length < DISPLAY_NAME_MIN_LENGTH) {
    return {
      valid: false,
      error: `Display name must be at least ${DISPLAY_NAME_MIN_LENGTH} character`,
    }
  }

  if (trimmed.length > DISPLAY_NAME_MAX_LENGTH) {
    return {
      valid: false,
      error: `Display name must be at most ${DISPLAY_NAME_MAX_LENGTH} characters`,
    }
  }

  if (!DISPLAY_NAME_PATTERN.test(trimmed)) {
    return {
      valid: false,
      error: 'Display name contains invalid characters',
    }
  }

  return { valid: true }
}
