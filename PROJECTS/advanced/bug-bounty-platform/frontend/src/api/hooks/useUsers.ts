// ===================
// © AngelaMos | 2025
// useUsers.ts
//
// Hooks for sign-up and for the signed-in user
//
// A login brings the user along, and auth.store.ts keeps it. That is a copy as well,
// and an admin or another browser can change the account behind it. So it is loaded
// like all others, and the Shell puts what has arrived into the store. The key has
// the ID of the account, so nobody gets the copy of the one before. As long as
// nothing is loaded, the store has the last user that is known.
//
// Key exports:
//   useRegister - creates an account, without logging in
//   useCurrentUser - loads the signed-in user, once it is enabled
//   useUpdateProfile - changes the name of the signed-in user
//
// Connects to:
//   user.types.ts, auth.types.ts - types, messages and the check of an answer
//   auth.store.ts - who is signed in
//   query.config.ts - NOT_LOADED, and what happens to all copies after a change
//   shell.tsx - keeps the user in the store up to date
//   register/index.tsx, settings/index.tsx - send the forms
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
  isValidUserResponse,
  USER_ERROR_MESSAGES,
  USER_SUCCESS_MESSAGES,
  type UserCreateRequest,
  type UserResponse,
  UserResponseError,
  type UserUpdateRequest,
} from '@/api/types'
import { API_ENDPOINTS, QUERY_KEYS } from '@/config'
import { apiClient, getErrorMessage, NOT_LOADED } from '@/core/api'
import { useAuthStore, useUser } from '@/core/lib'

const performRegister = async (
  data: UserCreateRequest
): Promise<UserResponse> => {
  const response = await apiClient.post<unknown>(
    API_ENDPOINTS.USERS.REGISTER,
    data
  )
  const responseData: unknown = response.data

  if (!isValidUserResponse(responseData)) {
    throw new UserResponseError(
      USER_ERROR_MESSAGES.INVALID_USER_RESPONSE,
      API_ENDPOINTS.USERS.REGISTER
    )
  }

  return responseData
}

export const useRegister = (): UseMutationResult<
  UserResponse,
  Error,
  UserCreateRequest
> => {
  return useMutation({
    mutationFn: performRegister,
    onSuccess: (): void => {
      toast.success(USER_SUCCESS_MESSAGES.REGISTERED)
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

const fetchCurrentUser = async (): Promise<UserResponse> => {
  const response = await apiClient.get<unknown>(API_ENDPOINTS.AUTH.ME)
  const responseData: unknown = response.data

  if (!isValidUserResponse(responseData)) {
    throw new UserResponseError(
      USER_ERROR_MESSAGES.INVALID_USER_RESPONSE,
      API_ENDPOINTS.AUTH.ME
    )
  }

  return responseData
}

export const useCurrentUser = (
  enabled = true
): UseQueryResult<UserResponse, Error> => {
  const user = useUser()

  return useQuery({
    queryKey: QUERY_KEYS.USERS.ME(user?.id),
    queryFn: fetchCurrentUser,
    enabled,
  })
}

const performUpdateProfile = async (
  data: UserUpdateRequest
): Promise<UserResponse> => {
  const response = await apiClient.patch<unknown>(API_ENDPOINTS.USERS.ME, data)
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
  const updateUser = useAuthStore((s) => s.updateUser)

  return useMutation({
    mutationFn: performUpdateProfile,
    onSuccess: ({ id }: UserResponse, changes: UserUpdateRequest): void => {
      queryClient.setQueryData<UserResponse>(
        QUERY_KEYS.USERS.ME(id),
        (copy) => copy && { ...copy, ...changes },
        NOT_LOADED
      )
      updateUser(changes)

      toast.success(USER_SUCCESS_MESSAGES.PROFILE_UPDATED)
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
