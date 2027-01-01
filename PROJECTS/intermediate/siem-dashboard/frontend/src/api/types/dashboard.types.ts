// ===================
// ©AngelaMos | 2026
// dashboard.types.ts
//
// Zod schemas and types for all dashboard API responses
//
// Covers the overview stats block, severity counts, timeline buckets, and top
// source IP entries. Each schema has a companion type alias.
//
// Key exports:
//   dashboardOverviewSchema, DashboardOverview - combined stats block
//   severityCountSchema, SeverityCount - severity with event count
//   timelineBucketSchema, TimelineBucket - per-bucket event count
//   topSourceSchema, TopSource - source IP with event count
//
// Connects to:
//   useDashboard.ts - consumes the response types
//   event-timeline.tsx, severity-chart.tsx, stat-cards.tsx, top-sources.tsx - render data
// ===================

import { z } from 'zod'

export const severityCountSchema = z.object({
  severity: z.string(),
  count: z.number(),
})

export const dashboardOverviewSchema = z.object({
  total_events: z.number(),
  total_alerts: z.number(),
  open_alerts: z.number(),
  critical_alerts: z.number(),
  alerts_by_status: z.record(z.string(), z.number()),
  severity_breakdown: z.array(severityCountSchema),
})

export const timelineBucketSchema = z.object({
  bucket: z.string(),
  count: z.number(),
})

export const topSourceSchema = z.object({
  source_ip: z.string(),
  count: z.number(),
})

export type SeverityCount = z.infer<typeof severityCountSchema>
export type DashboardOverview = z.infer<typeof dashboardOverviewSchema>
export type TimelineBucket = z.infer<typeof timelineBucketSchema>
export type TopSource = z.infer<typeof topSourceSchema>
