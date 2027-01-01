// ===================
// ©AngelaMos | 2026
// cve.types.ts
//
// Schemas and types for CVEs and for the entries of the KEV catalog
//
// The same schema checks the rows from REST and the events of the WebSocket.
// shortDescription and requiredAction of a KEV entry are optional, because only
// the events have them. The EPSS fields of a CVE are null until it has a score.
//
// Key exports:
//   CveEvent, KevEntry - A CVE, and an entry of the catalog
//   isValidCveEvent, isValidKevEntry - Check one and the other
//   cveVelocitySchema - Checks the number of CVEs per hour
//
// Connects to:
//   useCveData.ts, useKevData.ts, useCveVelocity.ts - check what they load
//   lifecycle.ts - checks the events
//   cve.ts, kev.ts - keep the CVEs and the entries
// ===================

import { z } from 'zod'

export const cveEventSchema = z.object({
  CveID: z.string(),
  Published: z.string(),
  LastModified: z.string(),
  Severity: z.string(),
  CVSS: z.number().nullable(),
  EPSSScore: z.number().nullable(),
  EPSSPercentile: z.number().nullable(),
  InKEV: z.boolean().optional(),
})

export type CveEvent = z.infer<typeof cveEventSchema>

export const cveVelocitySchema = z.object({
  hourly: z.array(z.number()),
})

export const kevEntrySchema = z.object({
  cveID: z.string(),
  vendorProject: z.string(),
  product: z.string(),
  vulnerabilityName: z.string(),
  dateAdded: z.string(),
  dueDate: z.string().optional(),
  knownRansomwareCampaignUse: z.string().optional(),
  shortDescription: z.string().optional(),
  requiredAction: z.string().optional(),
})

export type KevEntry = z.infer<typeof kevEntrySchema>

export const isValidCveEvent = (data: unknown): data is CveEvent => {
  if (data === null || data === undefined || typeof data !== 'object')
    return false
  return cveEventSchema.safeParse(data).success
}

export const isValidKevEntry = (data: unknown): data is KevEntry => {
  if (data === null || data === undefined || typeof data !== 'object')
    return false
  return kevEntrySchema.safeParse(data).success
}
