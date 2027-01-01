// ===================
// © AngelaMos | 2025
// useUsers.ts
//
// Hooks for creating an account and for changing the name or the email address
//
// useRegister does not log the new user in. The two others put the new name or
// address into the auth store and the cache, so the page shows it at once. The
// rest of the answer can be older than another change, and so can an answer of
// /auth/me that is still on its way. Both are dropped. If somebody else has
// logged in by then, nothing changes, and no message appears either.
//
// Key exports:
//   useRegister - Creates an account
//   useUpdateProfile, useUpdateEmail - Change the name, or the email address
//
// Connects to:
//   auth.store.ts - keeps the user
//   useAuth.ts - authQueries, the keys under which it caches the same account
//   index.tsx - the register page and the settings page
// ===================

import {
  type QueryClient,
  type UseMutationResult,
  useMutation,
  useQueryClient,
} from '@tanstack/react-query'
import { toast } from 'sonner'
import {
  isValidUserResponse,
  USER_ERROR_MESSAGES,
  USER_SUCCESS_MESSAGES,
  type UserCreateRequest,
  type UserResponse,
  UserResponseError,
  type UserUpdateRequest,
} from '@/api/types'
import { API_ENDPOINTS } from '@/config'
import { apiClient, describeFailure } from '@/core/api'
import { useAuthStore } from '@/core/lib'
import { authQueries } from './useAuth'

const performRegister = async (data: UserCreateRequest): Promise<void> => {
  await apiClient.post(API_ENDPOINTS.AUTH.REGISTER, data)
}

export const useRegister = (): UseMutationResult<
  void,
  Error,
  UserCreateRequest
> => {
  return useMutation({
    mutationFn: performRegister,
    onSuccess: (): void => {
      toast.success(USER_SUCCESS_MESSAGES.REGISTERED)
    },
    onError: (error: Error): void => {
      toast.error(describeFailure(USER_ERROR_MESSAGES.FAILED_TO_CREATE, error))
    },
  })
}

type AccountChange = Pick<UserResponse, 'id'> & Partial<UserResponse>

const showChange = (
  queryClient: QueryClient,
  { id, ...change }: AccountChange,
  message: string
): void => {
  const { user, setUser } = useAuthStore.getState()
  const hasSomebodyElseLoggedIn = user !== null && user.id !== id
  if (hasSomebodyElseLoggedIn) return

  toast.success(message)
  if (user === null) return

  const account = { ...user, ...change }
  void queryClient.cancelQueries({ queryKey: authQueries.me() })
  queryClient.setQueryData(authQueries.me(), account)
  setUser(account)
}

const performUpdateProfile = async (
  data: UserUpdateRequest
): Promise<UserResponse> => {
  const response = await apiClient.put<unknown>(API_ENDPOINTS.USERS.ME, data)
  const responseData: unknown = response.data

  if (!isValidUserResponse(responseData)) {
    throw new UserResponseError(
      USER_ERROR_MESSAGES.INVALID_USER_RESPONSE,
      API_ENDPOINTS.USERS.ME
    )
  }

  return responseData
}

export const useUpdateProfile = (): UseMutationResult<
  UserResponse,
  Error,
  UserUpdateRequest
> => {
  const queryClient = useQueryClient()

  return useMutation({
    mutationFn: performUpdateProfile,
    onSuccess: ({ id, name }: UserResponse): void => {
      showChange(queryClient, { id, name }, USER_SUCCESS_MESSAGES.PROFILE_UPDATED)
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

interface UpdateEmailVars {
  current_password: string
  new_email: string
}

const performUpdateEmail = async (
  data: UpdateEmailVars
): Promise<UserResponse> => {
  const response = await apiClient.put<unknown>(API_ENDPOINTS.USERS.EMAIL, data)
  const responseData: unknown = response.data
  if (!isValidUserResponse(responseData)) {
    throw new UserResponseError(
      USER_ERROR_MESSAGES.INVALID_USER_RESPONSE,
      API_ENDPOINTS.USERS.EMAIL
    )
  }
  return responseData
}

export const useUpdateEmail = (): UseMutationResult<
  UserResponse,
  Error,
  UpdateEmailVars
> => {
  const queryClient = useQueryClient()

  return useMutation({
    mutationFn: performUpdateEmail,
    onSuccess: ({ id, email }: UserResponse): void => {
      showChange(queryClient, { id, email }, 'Email updated')
    },
    onError: (error: Error): void => {
      const message =
        error instanceof UserResponseError
          ? error.message
          : describeFailure('Failed to update email', error)
      toast.error(message)
    },
  })
}
