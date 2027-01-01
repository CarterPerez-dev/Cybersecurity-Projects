// ===================
// AngelaMos | 2025
// program.types.ts
//
// Schemas, types and labels for programs, assets and rewards
//
// The sets of values repeat enums.py of the backend. An answer with a value
// that is missing here fails its check, and the page shows an error. A program
// in a list has an excerpt and no long text, and bounties are in cents. The
// schemas for changes only give their types, no form is checked with them.
//
// Key exports:
//   ProgramStatus, ProgramVisibility, AssetType, Severity - the sets of values
//   ProgramSummary, ProgramDetail - a program in a list, and a whole one
//   isValidProgramList, isValidProgramDetail - checks for the answers
//   isProgramSlug - whether a program can have this slug
//   parseSlaHours - reads the response time that somebody has typed
//   STATUS_LABELS, SEVERITY_LABELS and the others - names for the pages
//
// Connects to:
//   config.ts - PROGRAM_CONSTRAINTS, ASSET_CONSTRAINTS and RESERVED_SLUGS
//   usePrograms.ts - checks what it asks for and what it loads
//   report.types.ts, admin.types.ts - use the sets of values
//   edit.tsx, new.tsx - offer the values in their menus
// ===================

import { z } from 'zod'
import { ASSET_CONSTRAINTS, PROGRAM_CONSTRAINTS, RESERVED_SLUGS } from '@/config'

export const ProgramStatus = {
  DRAFT: 'draft',
  ACTIVE: 'active',
  PAUSED: 'paused',
  CLOSED: 'closed',
} as const

export type ProgramStatus = (typeof ProgramStatus)[keyof typeof ProgramStatus]

export const ProgramVisibility = {
  PUBLIC: 'public',
  PRIVATE: 'private',
  INVITE_ONLY: 'invite_only',
} as const

export type ProgramVisibility =
  (typeof ProgramVisibility)[keyof typeof ProgramVisibility]

export const AssetType = {
  DOMAIN: 'domain',
  API: 'api',
  MOBILE_APP: 'mobile_app',
  SOURCE_CODE: 'source_code',
  HARDWARE: 'hardware',
  OTHER: 'other',
} as const

export type AssetType = (typeof AssetType)[keyof typeof AssetType]

export const Severity = {
  CRITICAL: 'critical',
  HIGH: 'high',
  MEDIUM: 'medium',
  LOW: 'low',
  INFORMATIONAL: 'informational',
} as const

export type Severity = (typeof Severity)[keyof typeof Severity]

export const rewardTierSchema = z.object({
  id: z.string().uuid(),
  created_at: z.string().datetime(),
  updated_at: z.string().datetime().nullable(),
  program_id: z.string().uuid(),
  severity: z.nativeEnum(Severity),
  min_bounty: z.number(),
  max_bounty: z.number(),
  currency: z.string(),
})

export const assetSchema = z.object({
  id: z.string().uuid(),
  created_at: z.string().datetime(),
  updated_at: z.string().datetime().nullable(),
  program_id: z.string().uuid(),
  asset_type: z.nativeEnum(AssetType),
  identifier: z.string(),
  in_scope: z.boolean(),
  description: z.string().nullable(),
})

export const programSummarySchema = z.object({
  id: z.string().uuid(),
  created_at: z.string().datetime(),
  updated_at: z.string().datetime().nullable(),
  company_id: z.string().uuid(),
  name: z.string(),
  slug: z.string(),
  excerpt: z.string().nullable(),
  response_sla_hours: z.number(),
  status: z.nativeEnum(ProgramStatus),
  visibility: z.nativeEnum(ProgramVisibility),
})

export const programSchema = programSummarySchema.omit({ excerpt: true }).extend({
  description: z.string().nullable(),
  rules: z.string().nullable(),
})

export const programDetailSchema = programSchema.extend({
  assets: z.array(assetSchema),
  reward_tiers: z.array(rewardTierSchema),
})

export const programListSchema = z.object({
  items: z.array(programSummarySchema),
  total: z.number(),
  page: z.number(),
  size: z.number(),
})

const nameSchema = z.string().min(1).max(PROGRAM_CONSTRAINTS.NAME_MAX_LENGTH)
const slugSchema = z
  .string()
  .min(1)
  .max(PROGRAM_CONSTRAINTS.SLUG_MAX_LENGTH)
  .regex(/^[a-z0-9-]+$/)
const descriptionSchema = z
  .string()
  .max(PROGRAM_CONSTRAINTS.DESCRIPTION_MAX_LENGTH)
const rulesSchema = z.string().max(PROGRAM_CONSTRAINTS.RULES_MAX_LENGTH)
const slaHoursSchema = z
  .number()
  .int()
  .min(PROGRAM_CONSTRAINTS.SLA_HOURS_MIN)
  .max(PROGRAM_CONSTRAINTS.SLA_HOURS_MAX)

export const programCreateSchema = z.object({
  name: nameSchema,
  slug: slugSchema,
  description: descriptionSchema.optional(),
  rules: rulesSchema.optional(),
  response_sla_hours: slaHoursSchema,
  visibility: z.nativeEnum(ProgramVisibility).default(ProgramVisibility.PUBLIC),
})

export const programUpdateSchema = z.object({
  name: nameSchema.optional(),
  description: descriptionSchema.nullable().optional(),
  rules: rulesSchema.nullable().optional(),
  response_sla_hours: slaHoursSchema.optional(),
  status: z.nativeEnum(ProgramStatus).optional(),
  visibility: z.nativeEnum(ProgramVisibility).optional(),
})

export const assetCreateSchema = z.object({
  asset_type: z.nativeEnum(AssetType).default(AssetType.DOMAIN),
  identifier: z.string().min(1).max(ASSET_CONSTRAINTS.IDENTIFIER_MAX_LENGTH),
  in_scope: z.boolean().default(true),
  description: z
    .string()
    .max(ASSET_CONSTRAINTS.DESCRIPTION_MAX_LENGTH)
    .optional(),
})

export const rewardTierCreateSchema = z.object({
  severity: z.nativeEnum(Severity),
  min_bounty: z.number().int().min(0),
  max_bounty: z.number().int().min(0),
})

export type RewardTier = z.infer<typeof rewardTierSchema>
export type Asset = z.infer<typeof assetSchema>
export type ProgramSummary = z.infer<typeof programSummarySchema>
export type Program = z.infer<typeof programSchema>
export type ProgramDetail = z.infer<typeof programDetailSchema>
export type ProgramList = z.infer<typeof programListSchema>
export type ProgramCreate = z.infer<typeof programCreateSchema>
export type ProgramUpdate = z.infer<typeof programUpdateSchema>
export type AssetCreate = z.infer<typeof assetCreateSchema>
export type RewardTierCreate = z.infer<typeof rewardTierCreateSchema>

export const isValidProgramDetail = (data: unknown): data is ProgramDetail => {
  return programDetailSchema.safeParse(data).success
}

export const isValidProgramList = (data: unknown): data is ProgramList => {
  return programListSchema.safeParse(data).success
}

export const isProgramSlug = (text: string): boolean =>
  slugSchema.safeParse(text).success && !RESERVED_SLUGS.includes(text)

export const parseSlaHours = (text: string): number | undefined =>
  slaHoursSchema.safeParse(Number(text)).data

export const SEVERITY_LABELS: Record<Severity, string> = {
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
  informational: 'Informational',
}

export const STATUS_LABELS: Record<ProgramStatus, string> = {
  draft: 'Draft',
  active: 'Active',
  paused: 'Paused',
  closed: 'Closed',
}

export const VISIBILITY_LABELS: Record<ProgramVisibility, string> = {
  public: 'Public',
  private: 'Private',
  invite_only: 'Invite Only',
}

export const ASSET_TYPE_LABELS: Record<AssetType, string> = {
  domain: 'Domain',
  api: 'API',
  mobile_app: 'Mobile App',
  source_code: 'Source Code',
  hardware: 'Hardware',
  other: 'Other',
}
