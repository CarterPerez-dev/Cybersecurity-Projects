// ©AngelaMos | 2026
// collector.types.ts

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
