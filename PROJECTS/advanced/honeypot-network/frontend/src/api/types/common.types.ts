// ===================
// ©AngelaMos | 2026
// common.types.ts
//
// Names, locations and envelopes that several answers of the API share
//
// The names are those of types.go, and the envelopes are those of handlers.go.
// A new service has to be added twice, to SERVICE_TYPE_VALUES for the schemas
// and to ServiceType for the code. EventType and the schemas of the envelopes
// are not used so far.
//
// Key exports:
//   SERVICE_TYPE_VALUES, ServiceType - The six services
//   geoInfoSchema, GeoInfo - Location and network of an address
//   ApiResponse, PaginatedResponse - One answer, and one page of a list
//
// Connects to:
//   attacker.types.ts, event.types.ts, session.types.ts - build on the schemas
//   service-badge.tsx - shows a ServiceType
//   useAttackers.ts and the other hooks - receive the envelopes
// ===================

import { z } from 'zod'

export const SERVICE_TYPE_VALUES = [
  'ssh',
  'http',
  'ftp',
  'smb',
  'mysql',
  'redis',
] as const

export const ServiceType = {
  SSH: 'ssh',
  HTTP: 'http',
  FTP: 'ftp',
  SMB: 'smb',
  MYSQL: 'mysql',
  REDIS: 'redis',
} as const

export type ServiceType = (typeof ServiceType)[keyof typeof ServiceType]

export const EventType = {
  CONNECT: 'connect',
  DISCONNECT: 'disconnect',
  LOGIN_SUCCESS: 'login.success',
  LOGIN_FAILED: 'login.failed',
  COMMAND_INPUT: 'command.input',
  COMMAND_OUTPUT: 'command.output',
  FILE_UPLOAD: 'file.upload',
  FILE_DOWNLOAD: 'file.download',
  REQUEST: 'request',
  EXPLOIT_ATTEMPT: 'exploit.attempt',
  SCAN_DETECTED: 'scan.detected',
} as const

export type EventType = (typeof EventType)[keyof typeof EventType]

export const geoInfoSchema = z.object({
  country_code: z.string(),
  country: z.string(),
  city: z.string(),
  latitude: z.number(),
  longitude: z.number(),
  asn: z.number(),
  org: z.string(),
})

export type GeoInfo = z.infer<typeof geoInfoSchema>

export const apiResponseSchema = <T extends z.ZodTypeAny>(dataSchema: T) =>
  z.object({
    data: dataSchema,
  })

export type ApiResponse<T> = {
  data: T
}

export const paginatedResponseSchema = <T extends z.ZodTypeAny>(dataSchema: T) =>
  z.object({
    data: dataSchema,
    total: z.number(),
    limit: z.number(),
    offset: z.number(),
  })

export type PaginatedResponse<T> = {
  data: T
  total: number
  limit: number
  offset: number
}

export const isValidGeoInfo = (data: unknown): data is GeoInfo => {
  return geoInfoSchema.safeParse(data).success
}
