// ===================
// ©AngelaMos | 2026
// intel.types.ts
//
// Schemas for what the database knows about fingerprints, and for its feeds
//
// They describe what model.rs and lib.rs in tlsfp-intel send, and have to
// change together with them. total counts a fingerprint once. records counts
// entries, and a fingerprint can have one in several feeds, so the records can
// add up to more.
//
// Key exports:
//   matchReportSchema, MatchReport - Verdict on a fingerprint, and its hits
//   catalogEntrySchema, CatalogEntry - One result of a search
//   intelStatsSchema, IntelStats - The feeds, and how much they hold
//
// Connects to:
//   index.ts (hooks) - checks the results of /search
//   stream.types.ts, alert.types.ts - have the reports and the stats in them
//   events.ts - picks the worst verdict of several reports
// ===================

import { z } from 'zod'
import {
  categorySchema,
  fpKindSchema,
  matchStrengthSchema,
  verdictSchema,
} from './common.types'

export const intelHitSchema = z.object({
  kind: fpKindSchema,
  value: z.string(),
  label: z.string(),
  category: categorySchema,
  source: z.string(),
  reference: z.string().optional(),
  strength: matchStrengthSchema,
})

export type IntelHit = z.infer<typeof intelHitSchema>

export const matchReportSchema = z.object({
  kind: fpKindSchema,
  observed: z.string(),
  verdict: verdictSchema,
  threat_score: z.number(),
  confidence: z.number(),
  hits: z.array(intelHitSchema),
})

export type MatchReport = z.infer<typeof matchReportSchema>

export const catalogEntrySchema = z.object({
  kind: fpKindSchema,
  value: z.string(),
  label: z.string(),
  category: categorySchema,
  source: z.string(),
  reference: z.string().optional(),
})

export type CatalogEntry = z.infer<typeof catalogEntrySchema>

export const sourceStatSchema = z.object({
  name: z.string(),
  kind: z.string(),
  license: z.string().nullish(),
  records: z.number(),
})

export type SourceStat = z.infer<typeof sourceStatSchema>

export const categoryStatSchema = z.object({
  category: z.string(),
  records: z.number(),
})

export type CategoryStat = z.infer<typeof categoryStatSchema>

export const intelStatsSchema = z.object({
  sources: z.array(sourceStatSchema),
  by_category: z.array(categoryStatSchema),
  total: z.number(),
})

export type IntelStats = z.infer<typeof intelStatsSchema>

export const isValidCatalogEntry = (data: unknown): data is CatalogEntry => {
  return catalogEntrySchema.safeParse(data).success
}
