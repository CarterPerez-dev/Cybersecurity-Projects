// ===================
// © AngelaMos | 2026
// threats.types.ts
//
// Zod schemas and types for threat event data
//
// Defines GeoInfoSchema with the nullable parts of a
// location: country code and name, city, lat, lon, number and
// owner of the network, and the source, which publishes them
// and has to be credited. ThreatEventSchema captures the full
// threat record: uuid id, the time of the request
// (requested_at) and of its detection (created_at),
// source_ip, HTTP request details, threat_score, severity
// enum (HIGH, MEDIUM, LOW), per-rule and per-model
// component_scores record, geo info, nullable matched_rules
// array, model_version, reviewed flag, and review_label.
// ThreatListSchema wraps paginated results with total, limit,
// offset, and items array. exact is how many of the total come
// from the very address that was asked for. They are the first
// ones. Without a complete address it is null.
// Connects to api/hooks/useThreats,
// pages/threats, components/threat-detail
// ===================

import { z } from 'zod'

export const GeoInfoSchema = z.object({
  country: z.string().nullable(),
  country_name: z.string().nullable(),
  city: z.string().nullable(),
  lat: z.number().nullable(),
  lon: z.number().nullable(),
  asn: z.number().int().nullable(),
  org: z.string().nullable(),
  source: z.enum(['DB-IP', 'MaxMind']).nullable(),
})

export const ThreatEventSchema = z.object({
  id: z.string().uuid(),
  created_at: z.string(),
  requested_at: z.string(),
  source_ip: z.string(),
  request_method: z.string(),
  request_path: z.string(),
  query_string: z.string(),
  status_code: z.number().int(),
  response_size: z.number().int(),
  referer: z.string(),
  user_agent: z.string(),
  threat_score: z.number(),
  severity: z.enum(['HIGH', 'MEDIUM', 'LOW']),
  component_scores: z.record(z.string(), z.number()),
  geo: GeoInfoSchema,
  matched_rules: z.array(z.string()).nullable(),
  model_version: z.string().nullable(),
  reviewed: z.boolean(),
  review_label: z.string().nullable(),
})

export const ThreatListSchema = z.object({
  total: z.number().int(),
  exact: z.number().int().nullable().default(null),
  limit: z.number().int(),
  offset: z.number().int(),
  items: z.array(ThreatEventSchema),
})

export type GeoInfo = z.infer<typeof GeoInfoSchema>
export type ThreatEvent = z.infer<typeof ThreatEventSchema>
export type ThreatList = z.infer<typeof ThreatListSchema>
