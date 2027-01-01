// ===================
// ©AngelaMos | 2026
// stats.types.ts
//
// Schemas and types of the numbers and rankings on the dashboard
//
// They describe overviewStats and credentialStats in handlers.go. No answer is
// checked against the schemas, so a change there has to be made here by hand.
// The events by country are a plain Record and have no schema.
//
// Key exports:
//   overviewStatsSchema, OverviewStats - The totals, and the events by service
//   credentialStatsSchema, CredentialStats - The most frequent logins
//   credentialEntrySchema, CredentialEntry - A value, and how often it occurred
//
// Connects to:
//   useStats.ts - loads both
//   index.tsx (dashboard) - shows every ranking as a list of CredentialEntry
// ===================

import { z } from 'zod'

export const overviewStatsSchema = z.object({
  total_events: z.number(),
  active_sessions: z.number(),
  events_by_service: z.record(z.string(), z.number()),
})

export type OverviewStats = z.infer<typeof overviewStatsSchema>

export const credentialEntrySchema = z.object({
  value: z.string(),
  count: z.number(),
})

export type CredentialEntry = z.infer<typeof credentialEntrySchema>

export const credentialPairSchema = z.object({
  username: z.string(),
  password: z.string(),
  count: z.number(),
})

export const credentialStatsSchema = z.object({
  top_usernames: z.array(credentialEntrySchema),
  top_passwords: z.array(credentialEntrySchema),
  top_pairs: z.array(credentialPairSchema),
})

export type CredentialStats = z.infer<typeof credentialStatsSchema>

export const isValidOverviewStats = (data: unknown): data is OverviewStats => {
  return overviewStatsSchema.safeParse(data).success
}

export const isValidCredentialStats = (
  data: unknown
): data is CredentialStats => {
  return credentialStatsSchema.safeParse(data).success
}
