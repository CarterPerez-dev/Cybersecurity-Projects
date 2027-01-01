// ===================
// ©AngelaMos | 2026
// geo.types.ts
//
// Schemas and types for the ISS position, earthquakes and internet outages
//
// The coordinates of an earthquake have the order of GeoJSON, longitude first.
// An outage has the codes of the affected countries instead. Its networksDownPct
// is only there if it comes from IODA and not from Cloudflare Radar.
//
// Key exports:
//   IssPosition, EarthquakePayload, InternetOutage - One type for each
//   isValidIssPosition, isValidEarthquakePayload - Check the first two
//   isValidInternetOutage - Checks an outage
//
// Connects to:
//   lifecycle.ts - checks the events
//   useIssPosition.ts, useEarthquakeData.ts, useOutageData.ts - check their data
//   earthquake.ts, outage.ts - keep the earthquakes and the outages
// ===================

import { z } from 'zod'

export const issPositionSchema = z.object({
  latitude: z.number(),
  longitude: z.number(),
  altitude: z.number(),
  velocity: z.number(),
  timestamp: z.number(),
  fetched_at: z.string().optional(),
})

export type IssPosition = z.infer<typeof issPositionSchema>

export const earthquakePropertiesSchema = z.object({
  mag: z.number().nullable().optional(),
  place: z.string().nullable().optional(),
  time: z.number().optional(),
  updated: z.number().optional(),
  alert: z.string().nullable().optional(),
  tsunami: z.number().optional(),
  url: z.string().optional(),
  type: z.string().optional(),
})

export type EarthquakeProperties = z.infer<typeof earthquakePropertiesSchema>

export const earthquakePayloadSchema = z.object({
  id: z.string(),
  geometry: z.object({ coordinates: z.array(z.number()).optional() }).optional(),
  properties: earthquakePropertiesSchema.optional(),
})

export type EarthquakePayload = z.infer<typeof earthquakePayloadSchema>

export const internetOutageSchema = z.object({
  id: z.string(),
  startDate: z.string().optional(),
  endDate: z.string().nullable().optional(),
  locations: z.array(z.string()).optional(),
  reason: z.string().optional(),
  outageType: z.string().optional(),
  networksDownPct: z.number().optional(),
})

export type InternetOutage = z.infer<typeof internetOutageSchema>

export const isValidIssPosition = (data: unknown): data is IssPosition => {
  if (data === null || data === undefined || typeof data !== 'object')
    return false
  return issPositionSchema.safeParse(data).success
}

export const isValidEarthquakePayload = (
  data: unknown
): data is EarthquakePayload => {
  if (data === null || data === undefined || typeof data !== 'object')
    return false
  return earthquakePayloadSchema.safeParse(data).success
}

export const isValidInternetOutage = (data: unknown): data is InternetOutage => {
  if (data === null || data === undefined || typeof data !== 'object')
    return false
  return internetOutageSchema.safeParse(data).success
}
