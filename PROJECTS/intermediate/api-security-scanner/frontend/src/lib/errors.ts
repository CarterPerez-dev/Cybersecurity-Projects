// ===========================
// errors.ts
// ©AngelaMos | 2025
// ===========================

import { isAxiosError } from 'axios'
import { toast } from 'sonner'

const RULE_PREFIX = /^Value error, /

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null

/**
 * Join the messages of the invalid fields in a 422 answer
 */
const readInvalidFields = (fields: unknown[]): string =>
  fields
    .map((field) => (isRecord(field) ? field.msg : null))
    .filter((message) => typeof message === 'string')
    .map((message) => message.replace(RULE_PREFIX, ''))
    .join('. ')

/**
 * Read the reason from an answer of the API. A 429 has it in "error", every
 * other refusal in "detail".
 */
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
