// ===================
// ©AngelaMos | 2026
// geo.types.ts
//
// Schema and type of a credit for a source of the stored locations
//
// They describe GeoCredit in types.go. The text and the link of each source
// come from lookup.go in the backend, so a new source needs no change here.
//
// Key exports:
//   geoCreditSchema, GeoCredit - The schema, and the type from it
//
// Connects to:
//   useGeo.ts - loads the credits
//   locations.test.tsx - makes up credits for its tests
// ===================

import { z } from 'zod'

export const geoCreditSchema = z.object({
  text: z.string(),
  url: z.string(),
})

export type GeoCredit = z.infer<typeof geoCreditSchema>

export const isValidGeoCredit = (data: unknown): data is GeoCredit => {
  return geoCreditSchema.safeParse(data).success
}
