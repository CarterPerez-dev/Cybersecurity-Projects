// ===================
// ©AngelaMos | 2026
// mitre.types.ts
//
// Schemas and types of the ATT&CK techniques and of their detections
//
// They describe techniqueInfo and heatmapEntry in handlers.go. No answer is
// checked against the schemas, so a change there has to be made here by hand.
//
// Key exports:
//   techniqueInfoSchema, TechniqueInfo - A technique that hive can detect
//   heatmapEntrySchema, HeatmapEntry - How often it was detected
//
// Connects to:
//   useMitre.ts - loads both lists
// ===================

import { z } from 'zod'

export const techniqueInfoSchema = z.object({
  id: z.string(),
  name: z.string(),
  tactic: z.string(),
})

export type TechniqueInfo = z.infer<typeof techniqueInfoSchema>

export const heatmapEntrySchema = z.object({
  technique_id: z.string(),
  name: z.string(),
  tactic: z.string(),
  count: z.number(),
})

export type HeatmapEntry = z.infer<typeof heatmapEntrySchema>

export const isValidTechniqueInfo = (data: unknown): data is TechniqueInfo => {
  return techniqueInfoSchema.safeParse(data).success
}

export const isValidHeatmapEntry = (data: unknown): data is HeatmapEntry => {
  return heatmapEntrySchema.safeParse(data).success
}
