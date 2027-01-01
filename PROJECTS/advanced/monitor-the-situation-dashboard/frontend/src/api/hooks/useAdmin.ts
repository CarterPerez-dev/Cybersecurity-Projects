// ===================
// © AngelaMos | 2025
// useAdmin.ts
//
// Hooks with which the admin page lists and changes the user accounts
//
// A change that worked shows a message and has the list loaded again. A refused
// one shows the reason. An answer that does not match its schema counts as an
// error. Admins can change their own name and role in the list too, so after an
// update the account that is logged in is loaded again as well.
//
// Key exports:
//   useAdminUsers - One page of the list
//   useAdminCreateUser, useAdminUpdateUser, useAdminDeleteUser - The changes
//   adminQueries - Keys under which the answers are cached
//
// Connects to:
//   user.types.ts, auth.types.ts - check the answers
//   useAuth.ts - authQueries, the key of the account that is logged in
//   index.tsx - the admin page, which uses the hooks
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
  type AdminUserCreateRequest,
  type AdminUserUpdateRequest,
  isValidUserListResponse,
  isValidUserResponse,
  USER_ERROR_MESSAGES,
  USER_SUCCESS_MESSAGES,
  type UserListResponse,
  type UserResponse,
  UserResponseError,
} from '@/api/types'
import { API_ENDPOINTS, PAGINATION, QUERY_KEYS } from '@/config'
import { apiClient, describeFailure, QUERY_STRATEGIES } from '@/core/api'
import { authQueries } from './useAuth'

export const adminQueries = {
  users: {
    all: () => QUERY_KEYS.ADMIN.USERS.ALL(),
    list: (page: number, size: number) => QUERY_KEYS.ADMIN.USERS.LIST(page, size),
  },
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
    params: { page, page_size: size },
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
    queryKey: adminQueries.users.list(page, size),
    queryFn: () => fetchAdminUsers(page, size),
    ...QUERY_STRATEGIES.standard,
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
  const queryClient = useQueryClient()

  return useMutation({
    mutationFn: performAdminCreateUser,
    onSuccess: async (): Promise<void> => {
      await queryClient.invalidateQueries({ queryKey: adminQueries.users.all() })

      toast.success(USER_SUCCESS_MESSAGES.CREATED)
    },
    onError: (error: Error): void => {
      const message =
        error instanceof UserResponseError
          ? error.message
          : describeFailure(USER_ERROR_MESSAGES.FAILED_TO_CREATE, error)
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
  const response = await apiClient.put<unknown>(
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
  const queryClient = useQueryClient()

  return useMutation({
    mutationFn: performAdminUpdateUser,
    onSuccess: async (): Promise<void> => {
      void queryClient.invalidateQueries({ queryKey: authQueries.me() })
      await queryClient.invalidateQueries({ queryKey: adminQueries.users.all() })

      toast.success(USER_SUCCESS_MESSAGES.UPDATED)
    },
    onError: (error: Error): void => {
      const message =
        error instanceof UserResponseError
          ? error.message
          : describeFailure(USER_ERROR_MESSAGES.FAILED_TO_UPDATE, error)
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
    onSuccess: async (): Promise<void> => {
      await queryClient.invalidateQueries({ queryKey: adminQueries.users.all() })

      toast.success(USER_SUCCESS_MESSAGES.DELETED)
    },
    onError: (error: Error): void => {
      toast.error(describeFailure(USER_ERROR_MESSAGES.FAILED_TO_DELETE, error))
    },
  })
}
