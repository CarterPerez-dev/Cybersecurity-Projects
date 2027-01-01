// ===================
// AngelaMos | 2025
// useReports.ts
//
// Hooks for reports, their triage, their comments and a researcher's numbers
//
// What is loaded is checked with a zod schema, the answer to a change is not. An
// address that no report can have is not asked for, because the API has lists and
// numbers behind some of them.
//
// After a save the cached report gets only what was changed. The answer has no
// attachments, and the rest of it can be older than what the page has. After every
// change query.config.ts loads everything again that is on the screen.
//
// The draft of a report or a comment is cleared here as soon as the server has it,
// because the page may be closed by then, and nobody should send the same text
// twice. What was typed since it was sent stays. A comment comes with the address of
// its page, under which its draft is kept. The edits of a report are left to its
// page, which knows what it has sent.
//
// Key exports:
//   useMyReports, useInbox, useReport, useReportStats - what the pages load
//   useSubmitReport, useUpdateReport - by a researcher
//   useTriageReport - by the company
//   useComments, useAddComment - the discussion of a report
//
// Connects to:
//   report.types.ts - types, and the checks for an ID and for what is loaded
//   api.config.ts, errors.ts - the client, and the texts for errors
//   query.config.ts - NOT_LOADED, and what happens to all copies after a change
//   report.form.store.ts - the texts that are not saved yet
//   reports/index.tsx, inbox/index.tsx - show the two lists
//   submit.tsx, reports/[id]/index.tsx, comments.tsx - send what was written
//   company/reports/[id].tsx - sends the triage
// ===================

import {
  keepPreviousData,
  type UseMutationResult,
  type UseQueryResult,
  useMutation,
  useQuery,
  useQueryClient,
} from '@tanstack/react-query'
import { toast } from 'sonner'

import {
  type Comment,
  type CommentCreate,
  type CommentList,
  isValidCommentList,
  isValidReportDetail,
  isValidReportList,
  isValidReportStats,
  normalizeReportId,
  type Report,
  type ReportCreate,
  type ReportDetail,
  type ReportList,
  type ReportStats,
  type ReportTriage,
  type ReportUpdate,
} from '@/api/types'
import { API_ENDPOINTS, QUERY_KEYS } from '@/config'
import {
  apiClient,
  createNotFound,
  getErrorMessage,
  NOT_LOADED,
} from '@/core/api'
import { useReportFormStore } from '@/core/lib'

export const reportQueries = {
  list: (page: number, size: number) => QUERY_KEYS.REPORTS.LIST(page, size),
  inbox: (page: number, size: number) => QUERY_KEYS.REPORTS.INBOX(page, size),
  stats: () => QUERY_KEYS.REPORTS.STATS(),
  byId: (id: string) => QUERY_KEYS.REPORTS.BY_ID(id),
  commentPage: (id: string, page: number) =>
    QUERY_KEYS.REPORTS.COMMENT_PAGE(id, page),
} as const

const useChangeCopy = (): ((
  id: string,
  changes: ReportUpdate | ReportTriage
) => void) => {
  const queryClient = useQueryClient()

  return (id, changes) => {
    queryClient.setQueryData<ReportDetail>(
      reportQueries.byId(id),
      (copy) => copy && { ...copy, ...changes },
      NOT_LOADED
    )
  }
}

const fetchMyReports = async (
  page: number,
  size: number
): Promise<ReportList> => {
  const response = await apiClient.get<unknown>(API_ENDPOINTS.REPORTS.LIST, {
    params: { page, size },
  })

  if (!isValidReportList(response.data)) {
    throw new Error('Invalid report list response')
  }

  return response.data
}

export const useMyReports = (
  page: number = 1,
  size: number = 20
): UseQueryResult<ReportList, Error> => {
  return useQuery({
    queryKey: reportQueries.list(page, size),
    queryFn: () => fetchMyReports(page, size),
  })
}

const fetchInbox = async (page: number, size: number): Promise<ReportList> => {
  const response = await apiClient.get<unknown>(API_ENDPOINTS.REPORTS.INBOX, {
    params: { page, size },
  })

  if (!isValidReportList(response.data)) {
    throw new Error('Invalid report list response')
  }

  return response.data
}

export const useInbox = (
  page: number = 1,
  size: number = 20
): UseQueryResult<ReportList, Error> => {
  return useQuery({
    queryKey: reportQueries.inbox(page, size),
    queryFn: () => fetchInbox(page, size),
  })
}

const fetchReportStats = async (): Promise<ReportStats> => {
  const response = await apiClient.get<unknown>(API_ENDPOINTS.REPORTS.STATS)

  if (!isValidReportStats(response.data)) {
    throw new Error('Invalid report stats response')
  }

  return response.data
}

export const useReportStats = (): UseQueryResult<ReportStats, Error> => {
  return useQuery({
    queryKey: reportQueries.stats(),
    queryFn: fetchReportStats,
  })
}

const fetchReport = async (id: string | undefined): Promise<ReportDetail> => {
  if (id === undefined) throw createNotFound('Report')

  const response = await apiClient.get<unknown>(API_ENDPOINTS.REPORTS.BY_ID(id))

  if (!isValidReportDetail(response.data)) {
    throw new Error('Invalid report detail response')
  }

  return response.data
}

export const useReport = (
  address: string
): UseQueryResult<ReportDetail, Error> => {
  const id = normalizeReportId(address)

  return useQuery({
    queryKey: reportQueries.byId(id ?? address),
    queryFn: () => fetchReport(id),
  })
}

const fetchComments = async (
  reportId: string,
  page: number
): Promise<CommentList> => {
  const response = await apiClient.get<unknown>(
    API_ENDPOINTS.REPORTS.COMMENTS(reportId),
    {
      params: { page },
    }
  )

  if (!isValidCommentList(response.data)) {
    throw new Error('Invalid comment list response')
  }

  return response.data
}

export const useComments = (
  reportId: string,
  page: number = 1
): UseQueryResult<CommentList, Error> => {
  return useQuery({
    queryKey: reportQueries.commentPage(reportId, page),
    queryFn: () => fetchComments(reportId, page),
    placeholderData: keepPreviousData,
  })
}

const submitReport = async (data: ReportCreate): Promise<Report> => {
  const response = await apiClient.post<Report>(
    API_ENDPOINTS.REPORTS.SUBMIT,
    data
  )
  return response.data
}

export const useSubmitReport = (): UseMutationResult<
  Report,
  Error,
  ReportCreate
> => {
  const clearDraft = useReportFormStore((s) => s.clearReport)

  return useMutation({
    mutationFn: submitReport,
    onMutate: ({ program_id }) =>
      useReportFormStore.getState().reports[program_id],
    onSuccess: (_, { program_id }, sent) => {
      clearDraft(program_id, sent)

      toast.success('Report submitted successfully')
    },
    onError: (error) => {
      toast.error(getErrorMessage(error, 'Failed to submit report'))
    },
  })
}

interface UpdateReportParams {
  id: string
  data: ReportUpdate
}

const updateReport = async ({
  id,
  data,
}: UpdateReportParams): Promise<Report> => {
  const response = await apiClient.patch<Report>(
    API_ENDPOINTS.REPORTS.BY_ID(id),
    data
  )
  return response.data
}

export const useUpdateReport = (): UseMutationResult<
  Report,
  Error,
  UpdateReportParams
> => {
  const changeCopy = useChangeCopy()

  return useMutation({
    mutationFn: updateReport,
    onSuccess: (_, { id, data }) => {
      changeCopy(id, data)

      toast.success('Report updated successfully')
    },
    onError: (error) => {
      toast.error(getErrorMessage(error, 'Failed to update report'))
    },
  })
}

const triageReport = async ({
  id,
  data,
}: {
  id: string
  data: ReportTriage
}): Promise<Report> => {
  const response = await apiClient.patch<Report>(
    API_ENDPOINTS.REPORTS.TRIAGE(id),
    data
  )
  return response.data
}

export const useTriageReport = (): UseMutationResult<
  Report,
  Error,
  { id: string; data: ReportTriage }
> => {
  const changeCopy = useChangeCopy()

  return useMutation({
    mutationFn: triageReport,
    onSuccess: (_, { id, data }) => {
      changeCopy(id, data)

      toast.success('Report triaged successfully')
    },
    onError: (error) => {
      toast.error(getErrorMessage(error, 'Failed to triage report'))
    },
  })
}

interface AddCommentParams {
  reportId: string
  address: string
  data: CommentCreate
}

const addComment = async ({
  reportId,
  data,
}: AddCommentParams): Promise<Comment> => {
  const response = await apiClient.post<Comment>(
    API_ENDPOINTS.REPORTS.COMMENTS(reportId),
    data
  )
  return response.data
}

export const useAddComment = (): UseMutationResult<
  Comment,
  Error,
  AddCommentParams
> => {
  const clearDraft = useReportFormStore((s) => s.clearComment)

  return useMutation({
    mutationFn: addComment,
    onMutate: ({ address }) => useReportFormStore.getState().comments[address],
    onSuccess: (_, { address }, sent) => {
      clearDraft(address, sent)

      toast.success('Comment added successfully')
    },
    onError: (error) => {
      toast.error(getErrorMessage(error, 'Failed to add comment'))
    },
  })
}
