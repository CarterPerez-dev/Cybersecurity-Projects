// ===================
// © AngelaMos | 2026
// useAlerts.ts
//
// WebSocket alert stream hook with Zustand state and
// exponential reconnect
//
// Maintains a Zustand AlertState store holding the alert
// ring buffer (capped at ALERTS.MAX_ITEMS), connection
// status, and error state. useAlerts opens a WebSocket to
// WS_ENDPOINTS.ALERTS, validates incoming JSON frames
// against WebSocketAlertSchema via safeParse, numbers them,
// and prepends to the store. The number is the React key of
// the row. crypto.randomUUID would not do, because browsers
// only have it on HTTPS and localhost. On close the hook
// schedules reconnection with exponential backoff
// (RECONNECT_BASE_MS * 2^attempt, capped at
// RECONNECT_MAX_MS), and an error stays set until a new
// connection opens. Cleanup on unmount clears the retry timer
// and closes the socket. A socket reports its closing later,
// so its handlers are removed first. They would connect again
// for a page that is gone. Connects to api/types/
// websocket.types, config, components/alert-feed
// ===================

import { useEffect } from 'react'
import { create } from 'zustand'
import { type WebSocketAlert, WebSocketAlertSchema } from '@/api/types'
import { ALERTS, WS_ENDPOINTS } from '@/config'

interface AlertState {
  alerts: WebSocketAlert[]
  isConnected: boolean
  connectionError: string | null
  addAlert: (alert: WebSocketAlert) => void
  setConnected: (connected: boolean) => void
  setError: (error: string | null) => void
  clear: () => void
}

const useAlertStore = create<AlertState>()((set) => ({
  alerts: [],
  isConnected: false,
  connectionError: null,

  addAlert: (alert) =>
    set((state) => ({
      alerts: [alert, ...state.alerts].slice(0, ALERTS.MAX_ITEMS),
    })),

  setConnected: (connected) =>
    set(
      connected
        ? { isConnected: true, connectionError: null }
        : { isConnected: false }
    ),

  setError: (error) => set({ isConnected: false, connectionError: error }),

  clear: () => set({ alerts: [], isConnected: false, connectionError: null }),
}))

let alertsReceived = 0

function getWsUrl(): string {
  const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:'
  return `${protocol}//${window.location.host}${WS_ENDPOINTS.ALERTS}`
}

export function useAlerts() {
  const { alerts, isConnected, connectionError } = useAlertStore()
  const { addAlert, setConnected, setError, clear } = useAlertStore()

  useEffect(() => {
    let ws: WebSocket
    let retryTimer: ReturnType<typeof setTimeout> | undefined
    let retryCount = 0

    function connect() {
      ws = new WebSocket(getWsUrl())

      ws.onopen = () => {
        retryCount = 0
        setConnected(true)
      }

      ws.onmessage = (event) => {
        const parsed = WebSocketAlertSchema.safeParse(JSON.parse(event.data))
        if (parsed.success) {
          alertsReceived += 1
          addAlert({ ...parsed.data, id: String(alertsReceived) })
        }
      }

      ws.onerror = () => {
        setError('WebSocket connection failed')
      }

      ws.onclose = () => {
        setConnected(false)
        scheduleReconnect()
      }
    }

    function scheduleReconnect() {
      const delay = Math.min(
        ALERTS.RECONNECT_BASE_MS * 2 ** retryCount,
        ALERTS.RECONNECT_MAX_MS
      )
      retryCount += 1
      retryTimer = setTimeout(connect, delay)
    }

    connect()

    return () => {
      clearTimeout(retryTimer)
      ws.onerror = null
      ws.onclose = null
      ws.close()
      clear()
    }
  }, [addAlert, setConnected, setError, clear])

  return { alerts, isConnected, connectionError }
}
