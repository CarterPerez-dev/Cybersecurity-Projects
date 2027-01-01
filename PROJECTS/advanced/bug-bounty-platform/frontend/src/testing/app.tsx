// ===================
// © AngelaMos | 2026
// app.tsx
//
// Renders the whole app in a test, with an API that the test answers
//
// serve replaces only the network, so the client, the hooks and the pages are
// the real ones. The frame of every page asks for the signed-in user. serve answers
// that by itself, with the one who is signed in, unless a test has an answer of its
// own for it. An answer that waits for isGiven of holdAnswer leaves a form time to
// say that it is saving. In the test data user 1 owns the programs and user 2 has
// sent the reports. signIn takes user 1 unless a test asks for another. Importing
// this file also cleans up after each test, from the page to localStorage.
//
// Key exports:
//   serve, holdAnswer, loseAnswer - answer requests, let an answer wait, or none come
//   openPage, signIn - open an address, log in
//   storeInOtherTab - writes to localStorage, as another tab of the browser does
//   createUser, createReport, listPage and the others - data for the answers
//
// Connects to:
//   App.tsx, routers.tsx - the app, and the router that opens an address
//   api.config.ts, query.config.ts - the client that is answered, the cache
//   account.test.tsx, drafts.test.tsx and the tests of all other pages - use it
// ===================

import { act, cleanup, render } from '@testing-library/react'
import { type AxiosAdapter, AxiosError } from 'axios'
import { toast } from 'sonner'
import { afterEach } from 'vitest'
import App from '@/App'
import {
  type AdminProgramResponse,
  type AdminReportResponse,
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
import { API_ENDPOINTS, HTTP_STATUS } from '@/config'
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

export const createProgramRow = (number: number): AdminProgramResponse => ({
  ...createProgramSummary(number),
  company_email: 'ann@example.com',
  company_name: null,
  report_count: 0,
})

export const createReportRow = (
  number: number,
  fields: Partial<AdminReportResponse> = {}
): AdminReportResponse => ({
  ...createReport(number),
  program_name: 'Acme',
  program_slug: 'acme',
  researcher_email: 'ann@example.com',
  researcher_name: null,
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

export const holdAnswer = (): { isGiven: Promise<void>; give: () => void } => {
  let give = (): void => undefined
  const isGiven = new Promise<void>((resolve) => {
    give = resolve
  })
  return { isGiven, give: () => give() }
}

export const loseAnswer = (): ApiReply => {
  throw new AxiosError('Network Error')
}

type Handler = (request: ApiRequest) => ApiReply | Promise<ApiReply>

const confirmUser: Handler = () => ({ data: useAuthStore.getState().user })

let answerRequest: AxiosAdapter | undefined

apiClient.interceptors.request.use((config) => {
  config.adapter = answerRequest ?? config.adapter
  return config
})

export const serve = (
  handle: Handler,
  handleCurrentUser: Handler = confirmUser
): void => {
  answerRequest = async (config) => {
    const isJson = /^[{[]/.test(String(config.data ?? ''))
    const isCurrentUser = config.url === API_ENDPOINTS.AUTH.ME
    const answer = isCurrentUser ? handleCurrentUser : handle
    const { status = HTTP_STATUS.OK, data = null } = await answer({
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

export const storeInOtherTab = (items: Record<string, string>): void => {
  act(() => {
    for (const [key, value] of Object.entries(items)) {
      localStorage.setItem(key, value)
      window.dispatchEvent(new StorageEvent('storage', { key }))
    }
  })
}

afterEach(() => {
  cleanup()
  toast.dismiss()
  queryClient.clear()
  useAuthStore.getState().logout()
  localStorage.clear()
})
