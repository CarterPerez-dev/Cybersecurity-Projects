// ===================
// ©AngelaMos | 2026
// attacker.types.ts
//
// Schema and type of an attacker, which is one IP address
//
// They describe Attacker in types.go. No answer is checked against the schema,
// so a change there has to be made here by hand. geo is always there, and its
// fields are blank or 0 if no database knows the address. threat_score is
// always 0, because nothing sets it yet.
//
// Key exports:
//   attackerSchema, Attacker - The schema, and the type that follows from it
//
// Connects to:
//   common.types.ts - has the schema of the location
//   useAttackers.ts - loads attackers
//   attack-map.tsx - draws a circle for each one with a location
// ===================

import { z } from 'zod'
import { geoInfoSchema } from './common.types'

export const attackerSchema = z.object({
  id: z.number(),
  ip: z.string(),
  first_seen: z.string(),
  last_seen: z.string(),
  total_events: z.number(),
  total_sessions: z.number(),
  geo: geoInfoSchema,
  threat_score: z.number(),
  tool_family: z.string().optional(),
  tags: z.array(z.string()).optional(),
})

export type Attacker = z.infer<typeof attackerSchema>

export const isValidAttacker = (data: unknown): data is Attacker => {
  return attackerSchema.safeParse(data).success
}
