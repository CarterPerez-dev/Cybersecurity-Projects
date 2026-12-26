// ===================
// ©AngelaMos | 2026
// geo.types.ts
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
