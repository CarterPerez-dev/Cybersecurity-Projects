// ===================
// © AngelaMos | 2026
// app.tsx
//
// Renders the whole app in a test, with an API that the test answers
//
// serve replaces only the network, so the client, the hooks and the pages are
// the real ones. In the test data user 1 owns the programs and user 2 has sent
// the reports. signIn takes user 1 unless a test asks for another. Importing
// this file also cleans up after each test, from the page to localStorage.
//
// Key exports:
//   serve, openPage, signIn - answer requests, open an address, log in
//   createUser, createReport, listPage and the others - data for the answers
//
// Connects to:
//   App.tsx, routers.tsx - the app, and the router that opens an address
//   api.config.ts, query.config.ts - the client that is answered, the cache
//   account.test.tsx, hooks.test.tsx and four more tests - use it
// ===================

import { cleanup, render } from '@testing-library/react'
import { AxiosError } from 'axios'
import { toast } from 'sonner'
import { afterEach } from 'vitest'
import App from '@/App'
import {
  type ProgramDetail,
  ProgramStatus,
  type ProgramSummary,
  ProgramVisibility,
  type ReportDetail,
  ReportStatus,
  type ReportSummary,
  Severity,
  type UserResponse,
  UserRole,
} from '@/api/types'
import { HTTP_STATUS } from '@/config'
import { apiClient, queryClient } from '@/core/api'
import { router } from '@/core/app/routers'
import { useAuthStore } from '@/core/lib'

export interface ApiRequest {
  method: string
  url: string
  params: Record<string, unknown>
  body: Record<string, unknown>
}

export interface ApiReply {
  status?: number
  data?: unknown
}

const CREATED_AT = '2026-01-06T01:01:22.847036Z'

const uuid = (number: number): string =>
  `019b0000-0000-7000-8000-${String(number).padStart(12, '0')}`

export const createUser = (
  number: number,
  fields: Partial<UserResponse> = {}
): UserResponse => ({
  id: uuid(number),
  created_at: CREATED_AT,
  updated_at: null,
  email: `user${number}@example.com`,
  full_name: `User ${number}`,
  is_active: true,
  is_verified: false,
  role: UserRole.USER,
  ...fields,
})

export const createProgramSummary = (
  number: number,
  fields: Partial<ProgramSummary> = {}
): ProgramSummary => ({
  id: uuid(number),
  created_at: CREATED_AT,
  updated_at: null,
  company_id: uuid(1),
  name: `Program ${number}`,
  slug: `program-${number}`,
  excerpt: null,
  response_sla_hours: 72,
  status: ProgramStatus.ACTIVE,
  visibility: ProgramVisibility.PUBLIC,
  ...fields,
})

export const createProgram = (
  number: number,
  fields: Partial<ProgramDetail> = {}
): ProgramDetail => ({
  ...createProgramSummary(number),
  description: null,
  rules: null,
  assets: [],
  reward_tiers: [],
  ...fields,
})

export const createReportSummary = (
  number: number,
  fields: Partial<ReportSummary> = {}
): ReportSummary => ({
  id: uuid(number),
  created_at: CREATED_AT,
  updated_at: null,
  program_id: uuid(1),
  researcher_id: uuid(2),
  title: `Report ${number}`,
  severity_submitted: Severity.LOW,
  severity_final: null,
  status: ReportStatus.NEW,
  cvss_score: null,
  cwe_id: null,
  bounty_amount: null,
  duplicate_of_id: null,
  triaged_at: null,
  resolved_at: null,
  disclosed_at: null,
  ...fields,
})

export const createReport = (
  number: number,
  fields: Partial<ReportDetail> = {}
): ReportDetail => ({
  ...createReportSummary(number),
  description: 'The comment field is not escaped',
  steps_to_reproduce: null,
  impact: null,
  attachments: [],
  ...fields,
})

export const listPage = <T,>(
  all: T[],
  { page, size }: Record<string, unknown>
): ApiReply => {
  const start = (Number(page) - 1) * Number(size)
  return {
    data: {
      items: all.slice(start, start + Number(size)),
      total: all.length,
      page,
      size,
    },
  }
}

export const serve = (handle: (request: ApiRequest) => ApiReply): void => {
  apiClient.defaults.adapter = async (config) => {
    const isJson = /^[{[]/.test(String(config.data ?? ''))
    const { status = HTTP_STATUS.OK, data = null } = handle({
      method: (config.method ?? 'get').toUpperCase(),
      url: config.url ?? '',
      params: config.params ?? {},
      body: isJson ? JSON.parse(config.data) : {},
    })
    const response = { config, status, data, statusText: '', headers: {} }
    if (status < HTTP_STATUS.BAD_REQUEST) return response
    throw new AxiosError('refused', undefined, config, null, response)
  }
}

export const signIn = (role: UserRole = UserRole.USER, number = 1): void => {
  useAuthStore.getState().login(createUser(number, { role }), 'access-1')
}

export const openPage = async (path: string): Promise<void> => {
  await router.navigate(path)
  render(<App />)
}

afterEach(() => {
  cleanup()
  toast.dismiss()
  queryClient.clear()
  useAuthStore.getState().logout()
  localStorage.clear()
})
