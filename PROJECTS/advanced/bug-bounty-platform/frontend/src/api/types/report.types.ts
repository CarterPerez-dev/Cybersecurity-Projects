// ===================
// AngelaMos | 2025
// report.types.ts
//
// Schemas, types and labels for reports, comments and triage
//
// NEXT_REPORT_STATUSES is a copy of NEXT_STATUSES in Report.py of the backend.
// The server refuses any other step in a triage, and a test there compares the
// two. A comment has the ID of its author and no name, so getCommentAuthor only
// says which side wrote it. Bounties are in cents.
//
// Key exports:
//   ReportStatus, NEXT_REPORT_STATUSES - the states, and what can follow each
//   ReportSummary, ReportDetail, Comment - what the server sends
//   isValidReportList, isValidReportDetail and the others - checks for answers
//   normalizeReportId - an ID as the server writes it, or undefined for no ID
//   getCommentAuthor - You, Researcher or Program team
//   isOpenStatus - whether the researcher can still change the text
//
// Connects to:
//   program.types.ts, config.ts - Severity and REPORT_CONSTRAINTS
//   useReports.ts - checks what it asks for and what it loads
//   company/reports/[id].tsx - offers the next states
//   reports/[id]/index.tsx - offers to edit a report while it is open
//   comments.tsx - shows the author of a comment
//   test_frontend_limits.py - compares NEXT_REPORT_STATUSES with the backend
// ===================

import { z } from 'zod'
import { REPORT_CONSTRAINTS } from '@/config'
import { Severity } from './program.types'

export const ReportStatus = {
  NEW: 'new',
  TRIAGING: 'triaging',
  NEEDS_MORE_INFO: 'needs_more_info',
  ACCEPTED: 'accepted',
  DUPLICATE: 'duplicate',
  INFORMATIVE: 'informative',
  NOT_APPLICABLE: 'not_applicable',
  RESOLVED: 'resolved',
  DISCLOSED: 'disclosed',
} as const

export type ReportStatus = (typeof ReportStatus)[keyof typeof ReportStatus]

export const commentSchema = z.object({
  id: z.string().uuid(),
  created_at: z.string().datetime(),
  updated_at: z.string().datetime().nullable(),
  report_id: z.string().uuid(),
  author_id: z.string().uuid(),
  content: z.string(),
  is_internal: z.boolean(),
})

export const attachmentSchema = z.object({
  id: z.string().uuid(),
  created_at: z.string().datetime(),
  updated_at: z.string().datetime().nullable(),
  report_id: z.string().uuid(),
  comment_id: z.string().uuid().nullable(),
  filename: z.string(),
  mime_type: z.string(),
  size_bytes: z.number(),
})

export const commentListSchema = z.object({
  items: z.array(commentSchema),
  total: z.number(),
  page: z.number(),
  size: z.number(),
})

export const reportSummarySchema = z.object({
  id: z.string().uuid(),
  created_at: z.string().datetime(),
  updated_at: z.string().datetime().nullable(),
  program_id: z.string().uuid(),
  researcher_id: z.string().uuid(),
  title: z.string(),
  severity_submitted: z.nativeEnum(Severity),
  severity_final: z.nativeEnum(Severity).nullable(),
  status: z.nativeEnum(ReportStatus),
  cvss_score: z.number().nullable(),
  cwe_id: z.string().nullable(),
  bounty_amount: z.number().nullable(),
  duplicate_of_id: z.string().uuid().nullable(),
  triaged_at: z.string().datetime().nullable(),
  resolved_at: z.string().datetime().nullable(),
  disclosed_at: z.string().datetime().nullable(),
})

export const reportSchema = reportSummarySchema.extend({
  description: z.string(),
  steps_to_reproduce: z.string().nullable(),
  impact: z.string().nullable(),
})

export const reportDetailSchema = reportSchema.extend({
  attachments: z.array(attachmentSchema),
})

export const reportListSchema = z.object({
  items: z.array(reportSummarySchema),
  total: z.number(),
  page: z.number(),
  size: z.number(),
})

export const reportStatsSchema = z.object({
  total_reports: z.number(),
  accepted_reports: z.number(),
  total_earned: z.number(),
  reputation_score: z.number(),
})

export const reportCreateSchema = z.object({
  program_id: z.string().uuid(),
  title: z.string().min(1).max(REPORT_CONSTRAINTS.TITLE_MAX_LENGTH),
  description: z.string().min(1).max(REPORT_CONSTRAINTS.DESCRIPTION_MAX_LENGTH),
  steps_to_reproduce: z
    .string()
    .max(REPORT_CONSTRAINTS.STEPS_MAX_LENGTH)
    .optional(),
  impact: z.string().max(REPORT_CONSTRAINTS.IMPACT_MAX_LENGTH).optional(),
  severity_submitted: z.nativeEnum(Severity).default(Severity.MEDIUM),
})

export const reportUpdateSchema = z.object({
  title: z.string().min(1).max(REPORT_CONSTRAINTS.TITLE_MAX_LENGTH).optional(),
  description: z
    .string()
    .min(1)
    .max(REPORT_CONSTRAINTS.DESCRIPTION_MAX_LENGTH)
    .optional(),
  steps_to_reproduce: z
    .string()
    .max(REPORT_CONSTRAINTS.STEPS_MAX_LENGTH)
    .nullable()
    .optional(),
  impact: z
    .string()
    .max(REPORT_CONSTRAINTS.IMPACT_MAX_LENGTH)
    .nullable()
    .optional(),
  severity_submitted: z.nativeEnum(Severity).optional(),
})

export const reportTriageSchema = z.object({
  status: z.nativeEnum(ReportStatus).optional(),
  severity_final: z.nativeEnum(Severity).nullable().optional(),
  cvss_score: z.number().min(0).max(10).nullable().optional(),
  cwe_id: z
    .string()
    .max(REPORT_CONSTRAINTS.CWE_ID_MAX_LENGTH)
    .nullable()
    .optional(),
  bounty_amount: z.number().int().min(0).nullable().optional(),
  duplicate_of_id: z.string().uuid().nullable().optional(),
})

export const commentCreateSchema = z.object({
  content: z.string().min(1).max(REPORT_CONSTRAINTS.COMMENT_MAX_LENGTH),
  is_internal: z.boolean().default(false),
})

export type Comment = z.infer<typeof commentSchema>
export type CommentList = z.infer<typeof commentListSchema>
export type Attachment = z.infer<typeof attachmentSchema>
export type ReportSummary = z.infer<typeof reportSummarySchema>
export type Report = z.infer<typeof reportSchema>
export type ReportDetail = z.infer<typeof reportDetailSchema>
export type ReportList = z.infer<typeof reportListSchema>
export type ReportStats = z.infer<typeof reportStatsSchema>
export type ReportCreate = z.infer<typeof reportCreateSchema>
export type ReportUpdate = z.infer<typeof reportUpdateSchema>
export type ReportTriage = z.infer<typeof reportTriageSchema>
export type CommentCreate = z.infer<typeof commentCreateSchema>

const reportIdSchema = z.string().toLowerCase().uuid()

export const normalizeReportId = (text: string): string | undefined =>
  reportIdSchema.safeParse(text).data

export const isValidReportDetail = (data: unknown): data is ReportDetail => {
  return reportDetailSchema.safeParse(data).success
}

export const isValidReportList = (data: unknown): data is ReportList => {
  return reportListSchema.safeParse(data).success
}

export const isValidReportStats = (data: unknown): data is ReportStats => {
  return reportStatsSchema.safeParse(data).success
}

export const isValidCommentList = (data: unknown): data is CommentList => {
  return commentListSchema.safeParse(data).success
}

export const REPORT_STATUS_LABELS: Record<ReportStatus, string> = {
  new: 'New',
  triaging: 'Triaging',
  needs_more_info: 'Needs More Info',
  accepted: 'Accepted',
  duplicate: 'Duplicate',
  informative: 'Informative',
  not_applicable: 'N/A',
  resolved: 'Resolved',
  disclosed: 'Disclosed',
}

export const NEXT_REPORT_STATUSES: Record<ReportStatus, ReportStatus[]> = {
  new: [ReportStatus.TRIAGING],
  triaging: [
    ReportStatus.NEEDS_MORE_INFO,
    ReportStatus.ACCEPTED,
    ReportStatus.DUPLICATE,
    ReportStatus.INFORMATIVE,
    ReportStatus.NOT_APPLICABLE,
  ],
  needs_more_info: [ReportStatus.TRIAGING],
  accepted: [ReportStatus.RESOLVED],
  duplicate: [],
  informative: [],
  not_applicable: [],
  resolved: [ReportStatus.DISCLOSED],
  disclosed: [],
}

export const getCommentAuthor = (
  comment: Comment,
  report: Report,
  readerId: string | undefined
): string => {
  if (comment.author_id === readerId) return 'You'
  if (comment.author_id === report.researcher_id) return 'Researcher'
  return 'Program team'
}

export const isOpenStatus = (status: ReportStatus): boolean => {
  return (
    [
      ReportStatus.NEW,
      ReportStatus.TRIAGING,
      ReportStatus.NEEDS_MORE_INFO,
    ] as ReportStatus[]
  ).includes(status)
}
