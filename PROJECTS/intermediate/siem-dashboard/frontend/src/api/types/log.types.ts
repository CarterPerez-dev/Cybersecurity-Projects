// ===================
// ©AngelaMos | 2026
// log.types.ts
//
// Zod schema and types for log event list and detail responses
//
// Exports the full logEventSchema for detail and paginated views, and query
// param interfaces for list and forensic pivot requests. The events of the
// SSE feed need no type, because each one only refreshes the list.
//
// Key exports:
//   logEventSchema, LogEvent - log event document type
//   EventTypes - names of the event types, and whether those are all
//   LogQueryParams, PivotParams - API request param types
//
// Connects to:
//   alert.types.ts - logEventSchema imported for alertDetailSchema
//   useLogs.ts, logs/index.tsx - consume these types
// ===================

import { z } from 'zod'

export const logEventSchema = z.object({
  id: z.string(),
  timestamp: z.string(),
  source_type: z.string(),
  source_ip: z.string().nullable(),
  dest_ip: z.string().nullable(),
  source_port: z.number().nullable(),
  dest_port: z.number().nullable(),
  severity: z.string(),
  event_type: z.string().nullable(),
  raw: z.record(z.string(), z.unknown()),
  normalized: z.record(z.string(), z.unknown()),
  metadata: z.record(z.string(), z.unknown()),
  hostname: z.string().nullable(),
  username: z.string().nullable(),
  mitre_tactic: z.string().nullable(),
  mitre_technique: z.string().nullable(),
  scenario_run_id: z.string().nullable(),
  matched_alert_ids: z.array(z.string()),
  created_at: z.string(),
  updated_at: z.string(),
})

export type LogEvent = z.infer<typeof logEventSchema>

export interface EventTypes {
  event_types: string[]
  is_complete: boolean
}

export interface LogQueryParams {
  page?: number
  per_page?: number
  source_type?: string
  severity?: string
  source_ip?: string
  event_type?: string
}

export interface PivotParams {
  ip?: string
  username?: string
  hostname?: string
  page?: number
  per_page?: number
}
