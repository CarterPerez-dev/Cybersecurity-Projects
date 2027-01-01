// ===================
// ©AngelaMos | 2026
// useEventStream.ts
//
// Live updates from the log and alert streams
//
// useLiveAlerts runs for as long as someone is signed in. Every new alert
// shows a toast and refreshes the alert list and the dashboard at once
// instead of at the next poll. useLiveLogs does the same for the log viewer
// while that page is open, at most once per second, because one attack can
// produce hundreds of events.
//
// Key exports:
//   useLiveAlerts - announces new alerts and refreshes what shows them
//   useLiveLogs - keeps the log viewer current
//
// Connects to:
//   sse.ts - followStream
//   stream.store.ts - setAlertConnected, setLogConnected
//   auth.store.ts - reads accessToken, calls logout when the session ended
//   shell.tsx, logs/index.tsx - call the hooks
// ===================

import { useQueryClient } from '@tanstack/react-query'
import { useEffect, useEffectEvent, useRef } from 'react'
import { toast } from 'sonner'
import { isValidStreamAlertEvent } from '@/api/types'
import { API_ENDPOINTS, QUERY_KEYS, SEVERITY_LABELS } from '@/config'
import { followStream, getBaseURL } from '@/core/lib'
import { useAuthStore, useStreamStore } from '@/core/stores'

const LOG_REFRESH_INTERVAL = 1000

function useEventStream(
  path: string,
  onConnected: (connected: boolean) => void,
  onEvent: (data: unknown) => void
): void {
  const token = useAuthStore((s) => s.accessToken)
  const handleEvent = useEffectEvent(onEvent)
  const handleConnected = useEffectEvent(onConnected)

  useEffect(() => {
    if (token === null) return

    const controller = new AbortController()
    void followStream(`${getBaseURL()}${path}`, token, controller.signal, {
      onConnected: (connected) => handleConnected(connected),
      onEvent: (data) => handleEvent(data),
      onSessionEnded: () => useAuthStore.getState().logout(),
    })
    return () => {
      controller.abort()
      handleConnected(false)
    }
  }, [path, token])
}

export function useLiveAlerts(): void {
  const queryClient = useQueryClient()
  const setConnected = useStreamStore((s) => s.setAlertConnected)

  useEventStream(API_ENDPOINTS.ALERTS.STREAM, setConnected, (alert) => {
    if (!isValidStreamAlertEvent(alert)) return
    toast.warning(alert.title, {
      id: alert.id,
      description: `${SEVERITY_LABELS[alert.severity]}, ${alert.matched_event_count} events`,
    })
    void queryClient.invalidateQueries({ queryKey: QUERY_KEYS.ALERTS.ALL })
    void queryClient.invalidateQueries({ queryKey: QUERY_KEYS.DASHBOARD.ALL })
  })
}

export function useLiveLogs(): void {
  const queryClient = useQueryClient()
  const setConnected = useStreamStore((s) => s.setLogConnected)
  const refresh = useRef<ReturnType<typeof setTimeout>>(undefined)

  useEventStream(API_ENDPOINTS.LOGS.STREAM, setConnected, () => {
    refresh.current ??= setTimeout(() => {
      refresh.current = undefined
      void queryClient.invalidateQueries({ queryKey: QUERY_KEYS.LOGS.LISTS() })
    }, LOG_REFRESH_INTERVAL)
  })

  useEffect(() => () => clearTimeout(refresh.current), [])
}
