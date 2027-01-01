// ===================
// ©AngelaMos | 2026
// collector.types.ts
//
// Schema and names for the states of the collectors in the backend
//
// A state has the time when a collector last worked, and says whether that is
// too long ago. The two of the ISS have no name here. For the position the page
// goes by the age of its events, and it does not use the orbit.
//
// Key exports:
//   CollectorName - The collectors that the page asks about
//   CollectorStatus, collectorListSchema - One state, and a check for the list
//
// Connects to:
//   useCollectors.ts - checks the list and finds a state by its name
//   StatusFooter.tsx - names the collector behind each polled feed
// ===================

import { z } from 'zod'

export type CollectorName =
  | 'cfradar'
  | 'coinbase'
  | 'cve'
  | 'dshield'
  | 'gdelt'
  | 'ioda'
  | 'kev'
  | 'ransomware'
  | 'swpc'
  | 'usgs'
  | 'wikipedia'

export const collectorStatusSchema = z.object({
  name: z.string(),
  state: z.enum(['pending', 'healthy', 'degraded']),
  stale: z.boolean(),
  last_success_at: z.string().nullable(),
  interval_seconds: z.number(),
})

export type CollectorStatus = z.infer<typeof collectorStatusSchema>

export const collectorListSchema = z.array(collectorStatusSchema)
