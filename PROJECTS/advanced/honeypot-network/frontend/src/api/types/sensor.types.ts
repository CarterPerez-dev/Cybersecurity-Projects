// ===================
// ©AngelaMos | 2026
// sensor.types.ts
//
// Schema and type of a sensor, as the backend describes itself
//
// They describe sensorInfo in handlers.go. No answer is checked against the
// schema, so a change there has to be made here by hand. services has the
// honeypots that the configuration switches on. If there are none, the backend
// sends null, which the schema does not allow.
//
// Key exports:
//   sensorInfoSchema, SensorInfo - The schema, and the type from it
//
// Connects to:
//   useSensors.ts - loads the sensor
// ===================

import { z } from 'zod'

export const sensorInfoSchema = z.object({
  id: z.string(),
  hostname: z.string(),
  region: z.string(),
  services: z.array(z.string()),
  started_at: z.string(),
  status: z.string(),
})

export type SensorInfo = z.infer<typeof sensorInfoSchema>

export const isValidSensorInfo = (data: unknown): data is SensorInfo => {
  return sensorInfoSchema.safeParse(data).success
}
