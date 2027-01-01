// ===================
// ©AngelaMos | 2026
// intel.types.ts
//
// Schemas and types for space weather, headlines and theme spikes in the news
//
// All readings of the space weather are optional, because the backend leaves out
// the ones that are too old. A headline has the slug of its Wikipedia article,
// and articleUrl makes a link of it.
//
// Key exports:
//   SpaceWeatherData, WikiItn, GdeltSpike - One type for each
//   isValidSpaceWeatherData, isValidWikiItn, isValidGdeltSpike - Check them
//   articleUrl - Address of the article behind a headline
//
// Connects to:
//   lifecycle.ts - checks the events
//   useSpaceWeather.ts, useNewsData.ts - check their data
//   WikiPanel.tsx - links the headlines
// ===================

import { z } from 'zod'

export const spaceWeatherDataSchema = z.object({
  kp: z.number().optional(),
  bz_gsm: z.number().optional(),
  speed_kms: z.number().optional(),
  density: z.number().optional(),
  xray_class: z.string().optional(),
  xray_flux: z.number().optional(),
  ts: z.string().optional(),
})

export type SpaceWeatherData = z.infer<typeof spaceWeatherDataSchema>

export const wikiItnSchema = z.object({
  id: z.string(),
  slug: z.string(),
  text: z.string(),
  occurred_at: z.string(),
})

export type WikiItn = z.infer<typeof wikiItnSchema>

export const articleUrl = (headline: WikiItn): string =>
  `https://en.wikipedia.org/wiki/${headline.slug}`

export const gdeltSpikeSchema = z.object({
  theme: z.string(),
  time: z.string(),
  count: z.number(),
  zscore: z.number(),
})

export type GdeltSpike = z.infer<typeof gdeltSpikeSchema>

export const isValidSpaceWeatherData = (
  data: unknown
): data is SpaceWeatherData => {
  if (data === null || data === undefined || typeof data !== 'object')
    return false
  return spaceWeatherDataSchema.safeParse(data).success
}

export const isValidWikiItn = (data: unknown): data is WikiItn => {
  if (data === null || data === undefined || typeof data !== 'object')
    return false
  return wikiItnSchema.safeParse(data).success
}

export const isValidGdeltSpike = (data: unknown): data is GdeltSpike => {
  if (data === null || data === undefined || typeof data !== 'object')
    return false
  return gdeltSpikeSchema.safeParse(data).success
}
