// ===========================
// ©AngelaMos | 2025
// errors.ts
//
// Finds the reason of a failed request and puts it into words for the user
//
// The backend gives its reason in "detail", as a text or as a list of invalid
// fields. Only slowapi, which answers an exceeded rate limit, calls it "error".
// Without a reason that can be read, the text of the caller is used.
//
// Key exports:
//   describeApiError() - the reason from the answer, or the fallback
//   createApiErrorHandler() - an onError that shows the reason in a toast
//
// Connects to:
//   LoginForm.tsx, RegisterForm.tsx - show the reason below the fields
//   ScansList.tsx, ScanResultsPage.tsx - show it in place of what is missing
//   useAuth.ts, useScan.ts - show it in a toast
//   factory.py - lets slowapi answer an exceeded limit
//   errors.test.ts - tries each of these answers
// ===========================

import { isAxiosError } from 'axios'
import { toast } from 'sonner'

const RULE_PREFIX = /^Value error, /

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null

const readInvalidFields = (fields: unknown[]): string =>
  fields
    .map((field) => (isRecord(field) ? field.msg : null))
    .filter((message) => typeof message === 'string')
    .map((message) => message.replace(RULE_PREFIX, ''))
    .join('. ')

const readReason = (data: unknown): string => {
  if (!isRecord(data)) return ''

  const reason = data.detail ?? data.error
  if (Array.isArray(reason)) return readInvalidFields(reason)
  return typeof reason === 'string' ? reason : ''
}

export const describeApiError = (error: unknown, fallback: string): string => {
  const reason = isAxiosError(error) ? readReason(error.response?.data) : ''
  return reason === '' ? fallback : reason
}

export const createApiErrorHandler = (context: string) => {
  return (error: unknown): void => {
    const fallback =
      error instanceof Error ? error.message : `Operation failed: ${context}`
    toast.error(describeApiError(error, fallback))
  }
}
