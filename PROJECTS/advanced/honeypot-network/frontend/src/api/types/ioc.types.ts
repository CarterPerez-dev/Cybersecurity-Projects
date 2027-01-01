// ===================
// ©AngelaMos | 2026
// ioc.types.ts
//
// Schema and type of an indicator of compromise
//
// They describe IOC in types.go. No answer is checked against the schema, so a
// change there has to be made here by hand. The type is ipv4, ipv6, domain, url
// or user-agent. types.go has more kinds, but the backend extracts none of them
// yet. sight_count is the number of events with the indicator, and confidence
// is a percentage.
//
// Key exports:
//   iocSchema, IOC - The schema, and the type from it
//
// Connects to:
//   useIOCs.ts - loads the indicators
// ===================

import { z } from 'zod'

export const iocSchema = z.object({
  id: z.number(),
  type: z.string(),
  value: z.string(),
  first_seen: z.string(),
  last_seen: z.string(),
  sight_count: z.number(),
  confidence: z.number(),
  source: z.string(),
  tags: z.array(z.string()).optional(),
})

export type IOC = z.infer<typeof iocSchema>

export const isValidIOC = (data: unknown): data is IOC => {
  return iocSchema.safeParse(data).success
}
