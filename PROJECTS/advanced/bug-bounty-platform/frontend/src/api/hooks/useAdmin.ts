// ===================
// AngelaMos | 2026
// useAdmin.ts
//
// Hooks for the admin panel: accounts, programs, reports and statistics
//
// Every answer is checked with a zod schema before a page gets it. After a change
// query.config.ts loads everything again that is on the screen. An account takes its
// programs and reports along when it is deleted, the statistics count all of them,
// and a filter or a page can have to give up an entry, so the browser cannot know
// what a list looks like afterwards. A deletion also takes all copies that are not
// on the screen out of the cache, because some of them have nothing left to load.
//
// Key exports:
//   useAdminUsers, usePlatformStats and the others - load what the pages show
//   useAdminCreateUser, useAdminUpdateReport and the others - send the changes
//
// Connects to:
//   admin.types.ts, user.types.ts - types, messages and checks for the answers
//   api.config.ts, errors.ts - the client, and the texts for errors
//   query.config.ts - what happens to all copies after a change
//   index.tsx of each admin page - uses the hooks
// ===================

import {
  type UseMutationResult,
  type UseQueryResult,
  useMutation,
  useQuery,
  useQueryClient,
} from '@tanstack/react-query'
import { toast } from 'sonner'
import {
  ADMIN_ERROR_MESSAGES,
  ADMIN_SUCCESS_MESSAGES,
  type AdminProgramListResponse,
  type AdminProgramResponse,
  type AdminProgramUpdate,
  type AdminReportListResponse,
  type AdminReportResponse,
  type AdminReportUpdate,
  AdminResponseError,
  type AdminUserCreateRequest,
  type AdminUserUpdateRequest,
  isValidAdminProgramListResponse,
  isValidAdminProgramResponse,
  isValidAdminReportListResponse,
  isValidAdminReportResponse,
  isValidPlatformStatsResponse,
  isValidUserListResponse,
  isValidUserResponse,
  type PlatformStatsResponse,
  USER_ERROR_MESSAGES,
  USER_SUCCESS_MESSAGES,
  type UserListResponse,
  type UserResponse,
  UserResponseError,
} from '@/api/types'
import { API_ENDPOINTS, PAGINATION, QUERY_KEYS } from '@/config'
import { apiClient, getErrorMessage } from '@/core/api'

export const adminQueries = {
  stats: () => QUERY_KEYS.ADMIN.STATS(),
  users: (page: number, size: number) => QUERY_KEYS.ADMIN.USERS(page, size),
  programs: (page: number, size: number, status?: string) =>
    QUERY_KEYS.ADMIN.PROGRAMS(page, size, status),
  reports: (page: number, size: number, status?: string, severity?: string) =>
    QUERY_KEYS.ADMIN.REPORTS(page, size, status, severity),
} as const

interface UseAdminUsersParams {
  page?: number
  size?: number
}

const fetchAdminUsers = async (
  page: number,
  size: number
): Promise<UserListResponse> => {
  const response = await apiClient.get<unknown>(API_ENDPOINTS.ADMIN.USERS.LIST, {
    params: { page, size },
  })
  const data: unknown = response.data

  if (!isValidUserListResponse(data)) {
    throw new UserResponseError(
      USER_ERROR_MESSAGES.INVALID_USER_LIST_RESPONSE,
      API_ENDPOINTS.ADMIN.USERS.LIST
    )
  }

  return data
}

export const useAdminUsers = (
  params: UseAdminUsersParams = {}
): UseQueryResult<UserListResponse, Error> => {
  const page = params.page ?? PAGINATION.DEFAULT_PAGE
  const size = params.size ?? PAGINATION.DEFAULT_SIZE

  return useQuery({
    queryKey: adminQueries.users(page, size),
    queryFn: () => fetchAdminUsers(page, size),
  })
}

const performAdminCreateUser = async (
  data: AdminUserCreateRequest
): Promise<UserResponse> => {
  const response = await apiClient.post<unknown>(
    API_ENDPOINTS.ADMIN.USERS.CREATE,
    data
  )
  const responseData: unknown = response.data

  if (!isValidUserResponse(responseData)) {
    throw new UserResponseError(
      USER_ERROR_MESSAGES.INVALID_USER_RESPONSE,
      API_ENDPOINTS.ADMIN.USERS.CREATE
    )
  }

  return responseData
}

export const useAdminCreateUser = (): UseMutationResult<
  UserResponse,
  Error,
  AdminUserCreateRequest
> => {
  return useMutation({
    mutationFn: performAdminCreateUser,
    onSuccess: (): void => {
      toast.success(USER_SUCCESS_MESSAGES.CREATED)
    },
    onError: (error: Error): void => {
      const message =
        error instanceof UserResponseError
          ? error.message
          : getErrorMessage(error, USER_ERROR_MESSAGES.FAILED_TO_CREATE)
      toast.error(message)
    },
  })
}

interface AdminUpdateUserParams {
  id: string
  data: AdminUserUpdateRequest
}

const performAdminUpdateUser = async (
  params: AdminUpdateUserParams
): Promise<UserResponse> => {
  const response = await apiClient.patch<unknown>(
    API_ENDPOINTS.ADMIN.USERS.UPDATE(params.id),
    params.data
  )
  const responseData: unknown = response.data

  if (!isValidUserResponse(responseData)) {
    throw new UserResponseError(
      USER_ERROR_MESSAGES.INVALID_USER_RESPONSE,
      API_ENDPOINTS.ADMIN.USERS.UPDATE(params.id)
    )
  }

  return responseData
}

export const useAdminUpdateUser = (): UseMutationResult<
  UserResponse,
  Error,
  AdminUpdateUserParams
> => {
  return useMutation({
    mutationFn: performAdminUpdateUser,
    onSuccess: (): void => {
      toast.success(USER_SUCCESS_MESSAGES.UPDATED)
    },
    onError: (error: Error): void => {
      const message =
        error instanceof UserResponseError
          ? error.message
          : getErrorMessage(error, USER_ERROR_MESSAGES.FAILED_TO_UPDATE)
      toast.error(message)
    },
  })
}

const performAdminDeleteUser = async (id: string): Promise<void> => {
  await apiClient.delete(API_ENDPOINTS.ADMIN.USERS.DELETE(id))
}

export const useAdminDeleteUser = (): UseMutationResult<void, Error, string> => {
  const queryClient = useQueryClient()

  return useMutation({
    mutationFn: performAdminDeleteUser,
    onSuccess: (): void => {
      queryClient.removeQueries({ type: 'inactive' })
      toast.success(USER_SUCCESS_MESSAGES.DELETED)
    },
    onError: (error: Error): void => {
      toast.error(getErrorMessage(error, USER_ERROR_MESSAGES.FAILED_TO_DELETE))
    },
  })
}

const fetchPlatformStats = async (): Promise<PlatformStatsResponse> => {
  const response = await apiClient.get<unknown>(API_ENDPOINTS.ADMIN.STATS)
  const data: unknown = response.data

  if (!isValidPlatformStatsResponse(data)) {
    throw new AdminResponseError(
      ADMIN_ERROR_MESSAGES.INVALID_STATS_RESPONSE,
      API_ENDPOINTS.ADMIN.STATS
    )
  }

  return data
}

export const usePlatformStats = (): UseQueryResult<
  PlatformStatsResponse,
  Error
> => {
  return useQuery({
    queryKey: adminQueries.stats(),
    queryFn: fetchPlatformStats,
  })
}

interface UseAdminProgramsParams {
  page?: number
  size?: number
  status?: string
}

const fetchAdminPrograms = async (
  page: number,
  size: number,
  status?: string
): Promise<AdminProgramListResponse> => {
  const params: Record<string, unknown> = { page, size }
  if (status) {
    params.status = status
  }

  const response = await apiClient.get<unknown>(
    API_ENDPOINTS.ADMIN.PROGRAMS.LIST,
    {
      params,
    }
  )
  const data: unknown = response.data

  if (!isValidAdminProgramListResponse(data)) {
    throw new AdminResponseError(
      ADMIN_ERROR_MESSAGES.INVALID_PROGRAM_LIST_RESPONSE,
      API_ENDPOINTS.ADMIN.PROGRAMS.LIST
    )
  }

  return data
}

export const useAdminPrograms = (
  params: UseAdminProgramsParams = {}
): UseQueryResult<AdminProgramListResponse, Error> => {
  const page = params.page ?? PAGINATION.DEFAULT_PAGE
  const size = params.size ?? PAGINATION.DEFAULT_SIZE

  return useQuery({
    queryKey: adminQueries.programs(page, size, params.status),
    queryFn: () => fetchAdminPrograms(page, size, params.status),
  })
}

interface AdminUpdateProgramParams {
  id: string
  data: AdminProgramUpdate
}

const performAdminUpdateProgram = async (
  params: AdminUpdateProgramParams
): Promise<AdminProgramResponse> => {
  const response = await apiClient.patch<unknown>(
    API_ENDPOINTS.ADMIN.PROGRAMS.UPDATE(params.id),
    params.data
  )
  const responseData: unknown = response.data

  if (!isValidAdminProgramResponse(responseData)) {
    throw new AdminResponseError(
      ADMIN_ERROR_MESSAGES.INVALID_PROGRAM_RESPONSE,
      API_ENDPOINTS.ADMIN.PROGRAMS.UPDATE(params.id)
    )
  }

  return responseData
}

export const useAdminUpdateProgram = (): UseMutationResult<
  AdminProgramResponse,
  Error,
  AdminUpdateProgramParams
> => {
  return useMutation({
    mutationFn: performAdminUpdateProgram,
    onSuccess: (): void => {
      toast.success(ADMIN_SUCCESS_MESSAGES.PROGRAM_UPDATED)
    },
    onError: (error: Error): void => {
      const message =
        error instanceof AdminResponseError
          ? error.message
          : getErrorMessage(error, ADMIN_ERROR_MESSAGES.FAILED_TO_UPDATE_PROGRAM)
      toast.error(message)
    },
  })
}

const performAdminDeleteProgram = async (id: string): Promise<void> => {
  await apiClient.delete(API_ENDPOINTS.ADMIN.PROGRAMS.DELETE(id))
}

export const useAdminDeleteProgram = (): UseMutationResult<
  void,
  Error,
  string
> => {
  const queryClient = useQueryClient()

  return useMutation({
    mutationFn: performAdminDeleteProgram,
    onSuccess: (): void => {
      queryClient.removeQueries({ type: 'inactive' })
      toast.success(ADMIN_SUCCESS_MESSAGES.PROGRAM_DELETED)
    },
    onError: (error: Error): void => {
      toast.error(
        getErrorMessage(error, ADMIN_ERROR_MESSAGES.FAILED_TO_DELETE_PROGRAM)
      )
    },
  })
}

interface UseAdminReportsParams {
  page?: number
  size?: number
  status?: string
  severity?: string
}

const fetchAdminReports = async (
  page: number,
  size: number,
  status?: string,
  severity?: string
): Promise<AdminReportListResponse> => {
  const params: Record<string, unknown> = { page, size }
  if (status) {
    params.status = status
  }
  if (severity) {
    params.severity = severity
  }

  const response = await apiClient.get<unknown>(
    API_ENDPOINTS.ADMIN.REPORTS.LIST,
    {
      params,
    }
  )
  const data: unknown = response.data

  if (!isValidAdminReportListResponse(data)) {
    throw new AdminResponseError(
      ADMIN_ERROR_MESSAGES.INVALID_REPORT_LIST_RESPONSE,
      API_ENDPOINTS.ADMIN.REPORTS.LIST
    )
  }

  return data
}

export const useAdminReports = (
  params: UseAdminReportsParams = {}
): UseQueryResult<AdminReportListResponse, Error> => {
  const page = params.page ?? PAGINATION.DEFAULT_PAGE
  const size = params.size ?? PAGINATION.DEFAULT_SIZE

  return useQuery({
    queryKey: adminQueries.reports(page, size, params.status, params.severity),
    queryFn: () => fetchAdminReports(page, size, params.status, params.severity),
  })
}

interface AdminUpdateReportParams {
  id: string
  data: AdminReportUpdate
}

const performAdminUpdateReport = async (
  params: AdminUpdateReportParams
): Promise<AdminReportResponse> => {
  const response = await apiClient.patch<unknown>(
    API_ENDPOINTS.ADMIN.REPORTS.UPDATE(params.id),
    params.data
  )
  const responseData: unknown = response.data

  if (!isValidAdminReportResponse(responseData)) {
    throw new AdminResponseError(
      ADMIN_ERROR_MESSAGES.INVALID_REPORT_RESPONSE,
      API_ENDPOINTS.ADMIN.REPORTS.UPDATE(params.id)
    )
  }

  return responseData
}

export const useAdminUpdateReport = (): UseMutationResult<
  AdminReportResponse,
  Error,
  AdminUpdateReportParams
> => {
  return useMutation({
    mutationFn: performAdminUpdateReport,
    onSuccess: (): void => {
      toast.success(ADMIN_SUCCESS_MESSAGES.REPORT_UPDATED)
    },
    onError: (error: Error): void => {
      const message =
        error instanceof AdminResponseError
          ? error.message
          : getErrorMessage(error, ADMIN_ERROR_MESSAGES.FAILED_TO_UPDATE_REPORT)
      toast.error(message)
    },
  })
}
