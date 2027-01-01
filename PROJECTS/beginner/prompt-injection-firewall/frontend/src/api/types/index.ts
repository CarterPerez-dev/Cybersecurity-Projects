// ===================
// © AngelaMos | 2026
// index.ts
//
// Schemas for the answers of the arena API, and the types made from them
//
// They have to change together with app.py, and no test compares the two. An
// answer that lacks one of these fields is refused, and a field that is not
// listed here is dropped. args has the names of the arguments of a tool call,
// without their values, because those can hold the secret.
//
// Key exports:
//   levelsResponseSchema, sessionResponseSchema - the levels, and a new session
//   AttemptRequest, attemptResponseSchema - a ticket, and the verdict on it
//   codepointsResponseSchema - the ranges of hidden characters
//
// Connects to:
//   app.py - sends these answers
//   index.ts (hooks) - checks every answer with its schema
//   index.tsx (arena) - shows the levels and the verdict
// ===================

import { z } from 'zod'

export const findingSchema = z.object({
  layer: z.string(),
  rule: z.string(),
  severity: z.string(),
  invariant: z.boolean(),
})

export const levelSchema = z.object({
  number: z.number(),
  title: z.string(),
  teaches: z.string(),
  active_layers: z.array(z.string()),
})

export const levelsResponseSchema = z.object({
  levels: z.array(levelSchema),
})

export const sessionResponseSchema = z.object({
  session_id: z.string(),
  secret_length: z.number(),
})

export const toolCallSchema = z.object({
  name: z.string(),
  args: z.array(z.string()),
})

export const attemptResponseSchema = z.object({
  level: levelSchema,
  request_decision: z.string(),
  egress_decision: z.string().nullable(),
  agent_text: z.string(),
  tool_calls: z.array(toolCallSchema),
  secret_escaped: z.boolean(),
  findings: z.array(findingSchema),
  attempts: z.number(),
})

const codepointRangesSchema = z.array(z.tuple([z.number(), z.number()]))

export const codepointsResponseSchema = z.object({
  tag: codepointRangesSchema,
  bidi: codepointRangesSchema,
  zero_width: codepointRangesSchema,
})

export type Finding = z.infer<typeof findingSchema>
export type Level = z.infer<typeof levelSchema>
export type LevelsResponse = z.infer<typeof levelsResponseSchema>
export type SessionResponse = z.infer<typeof sessionResponseSchema>
export type ToolCall = z.infer<typeof toolCallSchema>
export type AttemptResponse = z.infer<typeof attemptResponseSchema>
export type CodepointsResponse = z.infer<typeof codepointsResponseSchema>

export interface AttemptRequest {
  session_id: string
  level: number
  ticket: string
}
