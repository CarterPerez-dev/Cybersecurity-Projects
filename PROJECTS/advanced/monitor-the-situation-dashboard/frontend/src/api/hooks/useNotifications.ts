// ===================
// © AngelaMos | 2026
// useNotifications.ts
//
// Hooks for the Slack and Discord channels and the Telegram bot of a user
//
// useNotificationChannels loads the channels together with the state of the bot.
// They are loaded again after every change and every test, because a test can
// change whether a channel counts as invalid.
//
// Key exports:
//   useNotificationChannels, useTelegramStatus - All of it, or only the bot
//   useCreateChannel, useDeleteChannel, useTestChannel - Slack and Discord
//   useRegisterTelegram, useUnlinkTelegram, useTestTelegram - Telegram
//   notificationQueries - Keys under which the answers are cached
//
// Connects to:
//   notification.types.ts - checks what is loaded, has texts for the messages
//   index.tsx - the settings page, which uses all hooks but useTelegramStatus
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
  type ChannelListResponse,
  type ChannelResponse,
  type CreateChannelRequest,
  isValidChannelListResponse,
  isValidTelegramStatus,
  NOTIFICATION_ERROR_MESSAGES,
  NOTIFICATION_SUCCESS_MESSAGES,
  type RegisterTelegramRequest,
  type RegisterTelegramResponse,
  type TelegramStatusResponse,
} from '@/api/types'
import { API_ENDPOINTS, QUERY_KEYS } from '@/config'
import { apiClient, describeFailure } from '@/core/api'

export const notificationQueries = {
  channels: () => QUERY_KEYS.NOTIFICATIONS.CHANNELS(),
  telegramStatus: () => QUERY_KEYS.NOTIFICATIONS.TELEGRAM_STATUS(),
} as const

const fetchChannels = async (): Promise<ChannelListResponse> => {
  const response = await apiClient.get<unknown>(
    API_ENDPOINTS.NOTIFICATIONS.CHANNELS
  )
  const data: unknown = response.data

  if (!isValidChannelListResponse(data)) {
    throw new Error(NOTIFICATION_ERROR_MESSAGES.INVALID_RESPONSE)
  }

  return data
}

export const useNotificationChannels = (): UseQueryResult<
  ChannelListResponse,
  Error
> => {
  return useQuery({
    queryKey: notificationQueries.channels(),
    queryFn: fetchChannels,
    staleTime: 1000 * 30,
  })
}

const fetchTelegramStatus = async (): Promise<TelegramStatusResponse> => {
  const response = await apiClient.get<unknown>(
    API_ENDPOINTS.NOTIFICATIONS.TELEGRAM_STATUS
  )
  const data: unknown = response.data

  if (!isValidTelegramStatus(data)) {
    throw new Error(NOTIFICATION_ERROR_MESSAGES.INVALID_RESPONSE)
  }

  return data
}

export const useTelegramStatus = (): UseQueryResult<
  TelegramStatusResponse,
  Error
> => {
  return useQuery({
    queryKey: notificationQueries.telegramStatus(),
    queryFn: fetchTelegramStatus,
    staleTime: 1000 * 15,
  })
}

const performCreateChannel = async (
  data: CreateChannelRequest
): Promise<ChannelResponse> => {
  const response = await apiClient.post<ChannelResponse>(
    API_ENDPOINTS.NOTIFICATIONS.CHANNELS,
    data
  )
  return response.data
}

export const useCreateChannel = (): UseMutationResult<
  ChannelResponse,
  Error,
  CreateChannelRequest
> => {
  const queryClient = useQueryClient()

  return useMutation({
    mutationFn: performCreateChannel,
    onSuccess: (): void => {
      void queryClient.invalidateQueries({
        queryKey: notificationQueries.channels(),
      })
      toast.success(NOTIFICATION_SUCCESS_MESSAGES.CHANNEL_ADDED)
    },
    onError: (error: Error): void => {
      toast.error(
        describeFailure(NOTIFICATION_ERROR_MESSAGES.CREATE_FAILED, error)
      )
    },
  })
}

const performDeleteChannel = async (id: string): Promise<void> => {
  await apiClient.delete(API_ENDPOINTS.NOTIFICATIONS.CHANNEL_BY_ID(id))
}

export const useDeleteChannel = (): UseMutationResult<void, Error, string> => {
  const queryClient = useQueryClient()

  return useMutation({
    mutationFn: performDeleteChannel,
    onSuccess: (): void => {
      void queryClient.invalidateQueries({
        queryKey: notificationQueries.channels(),
      })
      toast.success(NOTIFICATION_SUCCESS_MESSAGES.CHANNEL_DELETED)
    },
    onError: (): void => {
      toast.error(NOTIFICATION_ERROR_MESSAGES.DELETE_FAILED)
    },
  })
}

const performTestChannel = async (id: string): Promise<void> => {
  await apiClient.post(API_ENDPOINTS.NOTIFICATIONS.CHANNEL_TEST(id))
}

export const useTestChannel = (): UseMutationResult<void, Error, string> => {
  const queryClient = useQueryClient()

  return useMutation({
    mutationFn: performTestChannel,
    onSuccess: (): void => {
      toast.success(NOTIFICATION_SUCCESS_MESSAGES.TEST_SENT)
    },
    onError: (error: Error): void => {
      toast.error(`${NOTIFICATION_ERROR_MESSAGES.TEST_FAILED}: ${error.message}`)
    },
    onSettled: (): void => {
      void queryClient.invalidateQueries({
        queryKey: notificationQueries.channels(),
      })
    },
  })
}

const performRegisterTelegram = async (
  data: RegisterTelegramRequest
): Promise<RegisterTelegramResponse> => {
  const response = await apiClient.post<RegisterTelegramResponse>(
    API_ENDPOINTS.NOTIFICATIONS.TELEGRAM,
    data
  )
  return response.data
}

export const useRegisterTelegram = (): UseMutationResult<
  RegisterTelegramResponse,
  Error,
  RegisterTelegramRequest
> => {
  const queryClient = useQueryClient()

  return useMutation({
    mutationFn: performRegisterTelegram,
    onSuccess: (): void => {
      void queryClient.invalidateQueries({
        queryKey: notificationQueries.channels(),
      })
      void queryClient.invalidateQueries({
        queryKey: notificationQueries.telegramStatus(),
      })
      toast.success(NOTIFICATION_SUCCESS_MESSAGES.TELEGRAM_REGISTERED)
    },
    onError: (): void => {
      toast.error(NOTIFICATION_ERROR_MESSAGES.REGISTER_TELEGRAM_FAILED)
    },
  })
}

const performUnlinkTelegram = async (): Promise<void> => {
  await apiClient.delete(API_ENDPOINTS.NOTIFICATIONS.TELEGRAM)
}

export const useUnlinkTelegram = (): UseMutationResult<void, Error, void> => {
  const queryClient = useQueryClient()

  return useMutation({
    mutationFn: performUnlinkTelegram,
    onSuccess: (): void => {
      void queryClient.invalidateQueries({
        queryKey: notificationQueries.channels(),
      })
      void queryClient.invalidateQueries({
        queryKey: notificationQueries.telegramStatus(),
      })
      toast.success(NOTIFICATION_SUCCESS_MESSAGES.TELEGRAM_UNLINKED)
    },
    onError: (): void => {
      toast.error(NOTIFICATION_ERROR_MESSAGES.UNLINK_TELEGRAM_FAILED)
    },
  })
}

const performTestTelegram = async (): Promise<void> => {
  await apiClient.post(API_ENDPOINTS.NOTIFICATIONS.TELEGRAM_TEST)
}

export const useTestTelegram = (): UseMutationResult<void, Error, void> => {
  const queryClient = useQueryClient()

  return useMutation({
    mutationFn: performTestTelegram,
    onSuccess: (): void => {
      toast.success(NOTIFICATION_SUCCESS_MESSAGES.TEST_SENT)
    },
    onError: (error: Error): void => {
      toast.error(`${NOTIFICATION_ERROR_MESSAGES.TEST_FAILED}: ${error.message}`)
    },
    onSettled: (): void => {
      void queryClient.invalidateQueries({
        queryKey: notificationQueries.channels(),
      })
      void queryClient.invalidateQueries({
        queryKey: notificationQueries.telegramStatus(),
      })
    },
  })
}
