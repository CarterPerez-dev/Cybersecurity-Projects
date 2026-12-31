// ===================
// ©AngelaMos | 2026
// common.types.ts
//
// Schemas for the values that are one word out of a fixed list
//
// The words are those of the enums in model.rs and detect.rs. If the server
// sends one that is missing here, the whole answer counts as invalid, and the
// panel acts as if there was none. No test notices a missing word, because the
// recordings do not have all of them.
//
// Key exports:
//   fpKindSchema, FpKind - Kind of a fingerprint, from ja3 to ja4ts
//   categorySchema, verdictSchema, matchStrengthSchema - For the intelligence
//   ruleSchema, severitySchema - For the alerts
//   ja4FamilySchema - A fingerprint as a hash, and with the values behind it
//
// Connects to:
//   alert.types.ts, intel.types.ts, stream.types.ts - are built from these
// ===================

import { z } from 'zod'

export const FP_KIND_VALUES = [
  'ja3',
  'ja3s',
  'ja4',
  'ja4s',
  'ja4h',
  'ja4x',
  'ja4t',
  'ja4ts',
] as const

export const fpKindSchema = z.enum(FP_KIND_VALUES)

export type FpKind = z.infer<typeof fpKindSchema>

export const CATEGORY_VALUES = [
  'malware',
  'c2',
  'tool',
  'benign',
  'os',
  'unknown',
] as const

export const categorySchema = z.enum(CATEGORY_VALUES)

export type Category = z.infer<typeof categorySchema>

export const VERDICT_VALUES = [
  'malicious',
  'suspicious',
  'benign',
  'unknown',
] as const

export const verdictSchema = z.enum(VERDICT_VALUES)

export type Verdict = z.infer<typeof verdictSchema>

export const MATCH_STRENGTH_VALUES = [
  'exact',
  'cipher_and_prefix',
  'cipher_only',
] as const

export const matchStrengthSchema = z.enum(MATCH_STRENGTH_VALUES)

export type MatchStrength = z.infer<typeof matchStrengthSchema>

export const RULE_VALUES = [
  'known_bad',
  'ua_mismatch',
  'os_mismatch',
  'first_seen',
  'fp_rotation',
  'monoculture',
] as const

export const ruleSchema = z.enum(RULE_VALUES)

export type Rule = z.infer<typeof ruleSchema>

export const SEVERITY_VALUES = [
  'info',
  'low',
  'medium',
  'high',
  'critical',
] as const

export const severitySchema = z.enum(SEVERITY_VALUES)

export type Severity = z.infer<typeof severitySchema>

export const ja4FamilySchema = z.object({
  hash: z.string(),
  raw: z.string(),
})

export type Ja4Family = z.infer<typeof ja4FamilySchema>
