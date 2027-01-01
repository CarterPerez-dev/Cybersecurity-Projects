// ===================
// ©AngelaMos | 2026
// error.ts
//
// Schemas for the envelope that the API puts around its answers
//
// A success has data. A failure has a code and a message, and if the backend has
// refused one field of the form, its name and the message are in fields.
//
// Key exports:
//   successEnvelope, SuccessEnvelope - An answer whose data has a given schema
//   apiErrorEnvelopeSchema, ApiErrorEnvelope - An answer that reports a failure
//   apiErrorPayloadSchema, ApiErrorPayload - What such an answer has in error
//
// Connects to:
//   client.ts - checks every envelope with these schemas and unwraps it
// ===================

import type { ZodType } from 'zod'
import { z } from './zod'

export const apiErrorPayloadSchema = z.object({
  code: z.string(),
  message: z.string(),
  fields: z.record(z.string(), z.string()).optional(),
})

export type ApiErrorPayload = z.infer<typeof apiErrorPayloadSchema>

export const apiErrorEnvelopeSchema = z.object({
  success: z.literal(false),
  error: apiErrorPayloadSchema,
})

export type ApiErrorEnvelope = z.infer<typeof apiErrorEnvelopeSchema>

export const successEnvelope = <T extends ZodType>(data: T) =>
  z.object({
    success: z.literal(true),
    data,
  })

export type SuccessEnvelope<T> = {
  success: true
  data: T
}
