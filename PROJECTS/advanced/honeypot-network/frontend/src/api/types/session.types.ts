// ===================
// ©AngelaMos | 2026
// session.types.ts
//
// Schema and type of a session, which is one connection or one web request
//
// They describe Session in types.go. No answer is checked against the schema,
// so a change there has to be made here by hand. ended_at is missing while the
// session goes on. mitre_techniques comes from the stored detections, which can
// arrive after the end. threat_score is always 0, because nothing sets it yet.
//
// Key exports:
//   sessionSchema, Session - The schema, and the type from it
//
// Connects to:
//   common.types.ts - has the services
//   useSessions.ts - loads sessions
// ===================

import { z } from 'zod'
import { SERVICE_TYPE_VALUES } from './common.types'

export const sessionSchema = z.object({
  id: z.string(),
  sensor_id: z.string(),
  started_at: z.string(),
  ended_at: z.string().optional(),
  service_type: z.enum(SERVICE_TYPE_VALUES),
  source_ip: z.string(),
  source_port: z.number(),
  dest_port: z.number(),
  client_version: z.string().optional(),
  login_success: z.boolean(),
  username: z.string().optional(),
  command_count: z.number(),
  mitre_techniques: z.array(z.string()).optional(),
  threat_score: z.number(),
  tags: z.array(z.string()).optional(),
})

export type Session = z.infer<typeof sessionSchema>

export const isValidSession = (data: unknown): data is Session => {
  return sessionSchema.safeParse(data).success
}
