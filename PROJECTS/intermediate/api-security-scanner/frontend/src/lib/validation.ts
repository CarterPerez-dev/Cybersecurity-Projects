// ===========================
// ©AngelaMos | 2025
// validation.ts
//
// Zod Validation Schemas
//
// They check a form before it is sent, and the backend checks again. The maximum
// of a password is in bytes, because that is what bcrypt counts.
//
// Key exports:
//   loginSchema, registerSchema, scanSchema - one for each form
//   findErrors() - the first complaint about each field of a form
//   FieldErrors - its type, for the state of a form
//
// Connects to:
//   LoginForm.tsx, RegisterForm.tsx, NewScanForm.tsx - check their fields
//   user_schemas.py, scan_schemas.py - the rules of the backend
//   constants.ts - the test types and the limits
//   validation.test.ts - tests the bytes, the targets and the test types
// ===========================

import { z } from 'zod'
import {
  AUTH_TOKEN_MAX_LENGTH,
  EMAIL_MAX_LENGTH,
  MAX_REQUESTS_PER_TEST,
  PASSWORD_MAX_BYTES,
  PASSWORD_MIN_LENGTH,
  SCAN_TEST_TYPES,
  URL_MAX_LENGTH,
} from '@/config/constants'

const emailSchema = z
  .string()
  .min(1, 'Email is required')
  .max(EMAIL_MAX_LENGTH, 'Email too long')
  .pipe(z.email('Invalid email format'))

export const loginSchema = z.object({
  email: emailSchema,
  password: z.string().min(1, 'Password is required'),
})

export const registerSchema = z
  .object({
    email: emailSchema,
    password: z
      .string()
      .min(
        PASSWORD_MIN_LENGTH,
        `Password must be at least ${PASSWORD_MIN_LENGTH.toString()} characters`
      )
      .refine(
        (value) => new TextEncoder().encode(value).length <= PASSWORD_MAX_BYTES,
        {
          error: `Password must not be longer than ${PASSWORD_MAX_BYTES.toString()} bytes`,
        }
      )
      .regex(/[A-Z]/, 'Password must contain at least one uppercase letter')
      .regex(/[a-z]/, 'Password must contain at least one lowercase letter')
      .regex(/[0-9]/, 'Password must contain at least one number'),
    confirmPassword: z.string().min(1, 'Please confirm your password'),
  })
  .refine((data) => data.password === data.confirmPassword, {
    error: 'Passwords do not match',
    path: ['confirmPassword'],
  })

export const scanSchema = z.object({
  targetUrl: z
    .string()
    .min(1, 'Target URL is required')
    .max(URL_MAX_LENGTH, 'URL too long')
    .pipe(
      z.url({
        protocol: z.regexes.httpProtocol,
        error: 'Enter a URL with http:// or https://',
      })
    ),
  authToken: z.string().max(AUTH_TOKEN_MAX_LENGTH, 'Token too long').optional(),
  testsToRun: z.array(z.enum(SCAN_TEST_TYPES)).min(1, 'Select at least one test'),
  maxRequests: z
    .number()
    .int('Must be a whole number')
    .min(1, 'Must be at least 1')
    .max(
      MAX_REQUESTS_PER_TEST,
      `Maximum ${MAX_REQUESTS_PER_TEST.toString()} requests allowed`
    ),
})

export type FieldErrors<Field extends string> = Partial<
  Record<Field, string | undefined>
>

export const findErrors = <Field extends string>(
  schema: z.ZodType,
  values: Record<Field, unknown>
): FieldErrors<Field> => {
  const errors: FieldErrors<Field> = {}

  for (const { path, message } of schema.safeParse(values).error?.issues ?? []) {
    errors[path[0] as Field] ??= message
  }

  return errors
}
