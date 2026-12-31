// ===================
// ©AngelaMos | 2026
// event.types.ts
//
// Schema and type of an event, from the API and from the live feed
//
// They describe Event in types.go. No answer is checked against the schema, so
// a change there has to be made here by hand. geo is missing if no database
// knows the address. The fields of service_data depend on the service and the
// kind of event, and a connection has none at all.
//
// Key exports:
//   honeypotEventSchema, HoneypotEvent - The schema, and the type from it
//
// Connects to:
//   common.types.ts - has the services and the schema of the location
//   useEvents.ts, useSessions.ts - load stored events
//   websocket.store.ts - receives new events
//   detail.tsx (sessions) - lists the fields of service_data
// ===================

import { z } from 'zod'
import { geoInfoSchema, SERVICE_TYPE_VALUES } from './common.types'

export const honeypotEventSchema = z.object({
  id: z.string(),
  session_id: z.string(),
  sensor_id: z.string(),
  timestamp: z.string(),
  received_at: z.string(),
  service_type: z.enum(SERVICE_TYPE_VALUES),
  event_type: z.string(),
  source_ip: z.string(),
  source_port: z.number(),
  dest_port: z.number(),
  protocol: z.string(),
  schema_version: z.number(),
  geo: geoInfoSchema.optional(),
  tags: z.array(z.string()).optional(),
  service_data: z.record(z.string(), z.unknown()).optional(),
})

export type HoneypotEvent = z.infer<typeof honeypotEventSchema>

export const isValidHoneypotEvent = (data: unknown): data is HoneypotEvent => {
  return honeypotEventSchema.safeParse(data).success
}
