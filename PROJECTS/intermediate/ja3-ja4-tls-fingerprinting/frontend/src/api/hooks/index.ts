// ===================
// ©AngelaMos | 2026
// index.ts
//
// Hooks that load what the panels show, and the one for the live stream
//
// Stats and alerts are asked for again every 4 seconds while the page is in
// view. An answer that does not fit its schema counts as a failed request, and
// a message of the stream that does not fit is skipped. The browser reconnects
// a stream that broke, but not one that was refused, for example with a 502 of
// nginx, so useLiveStream opens a new one then.
//
// Key exports:
//   useStats, useRecentAlerts, useSearch - Queries for /stats, /alerts, /search
//   useLiveStream - The latest messages, and how many came since it started
//   exportHref - Link to the alerts as a file, in JSON or CSV
//
// Connects to:
//   config.ts, api.config.ts - have the settings, and send the requests
//   alert.types.ts, intel.types.ts, stream.types.ts - check what comes back
//   index.tsx (scope) - opens the stream and hands it to its panels
// ===================

import { type UseQueryResult, useQuery } from '@tanstack/react-query'
import { useEffect, useRef, useState } from 'react'
import {
  API_BASE,
  API_ENDPOINTS,
  LIVE,
  QUERY_CONFIG,
  QUERY_KEYS,
  STREAM_URL,
} from '@/config'
import { apiClient } from '@/core/api'
import {
  type Alert,
  alertSchema,
  type CatalogEntry,
  catalogEntrySchema,
  type FpKind,
  isLiveMessage,
  type LiveMessage,
  type Rule,
  type StatsResponse,
  statsResponseSchema,
} from '../types'

async function getStats(): Promise<StatsResponse> {
  const { data } = await apiClient.get(API_ENDPOINTS.STATS)
  return statsResponseSchema.parse(data)
}

async function getAlerts(limit: number, rules: string): Promise<Alert[]> {
  const { data } = await apiClient.get(API_ENDPOINTS.ALERTS, {
    params: { limit, rules: rules || undefined },
  })
  return alertSchema.array().parse(data)
}

async function getSearch(
  query: string,
  kind: string,
  limit: number
): Promise<CatalogEntry[]> {
  const { data } = await apiClient.get(API_ENDPOINTS.SEARCH, {
    params: { q: query, kind: kind || undefined, limit },
  })
  return catalogEntrySchema.array().parse(data)
}

export function useStats(): UseQueryResult<StatsResponse> {
  return useQuery({
    queryKey: QUERY_KEYS.STATS,
    queryFn: getStats,
    refetchInterval: QUERY_CONFIG.STALE_TIME.FREQUENT,
  })
}

export function useRecentAlerts(
  limit: number = LIVE.ALERT_PAGE,
  only: readonly Rule[] = []
): UseQueryResult<Alert[]> {
  const rules = only.join(',')
  return useQuery({
    queryKey: QUERY_KEYS.ALERTS(limit, rules),
    queryFn: () => getAlerts(limit, rules),
    refetchInterval: QUERY_CONFIG.STALE_TIME.FREQUENT,
  })
}

export function useSearch(
  query: string,
  kind: FpKind | ''
): UseQueryResult<CatalogEntry[]> {
  return useQuery({
    queryKey: QUERY_KEYS.SEARCH(query, kind),
    queryFn: () => getSearch(query, kind, LIVE.SEARCH_PAGE),
    placeholderData: (previous) => previous,
  })
}

export function exportHref(format: 'json' | 'csv', limit = 1000): string {
  return `${API_BASE}${API_ENDPOINTS.EXPORT}?format=${format}&limit=${limit}`
}

export interface LiveItem {
  seq: number
  message: LiveMessage
}

export interface LiveState {
  feed: LiveItem[]
  connected: boolean
  fingerprintCount: number
  alertCount: number
}

const EMPTY_LIVE: LiveState = {
  feed: [],
  connected: false,
  fingerprintCount: 0,
  alertCount: 0,
}

function parseMessage(data: string): LiveMessage | null {
  try {
    const parsed: unknown = JSON.parse(data)
    return isLiveMessage(parsed) ? parsed : null
  } catch {
    return null
  }
}

export function useLiveStream(maxItems: number = LIVE.STREAM_BUFFER): LiveState {
  const [state, setState] = useState<LiveState>(EMPTY_LIVE)
  const max = useRef(maxItems)
  max.current = maxItems
  const seq = useRef(0)

  useEffect(() => {
    let source: EventSource
    let reopening: ReturnType<typeof setTimeout> | undefined
    let delay: number = LIVE.REOPEN_MIN_MS

    const receive = (event: MessageEvent<string>): void => {
      const message = parseMessage(event.data)
      if (!message) return
      seq.current += 1
      const item: LiveItem = { seq: seq.current, message }
      setState((prev) => {
        const feed = [item, ...prev.feed].slice(0, max.current)
        const fingerprints = message.type === 'flow' ? 1 : 0
        const inlineAlerts =
          message.type === 'flow' ? (message.alerts?.length ?? 0) : 0
        const standalone = message.type === 'alert' ? 1 : 0
        return {
          feed,
          connected: true,
          fingerprintCount: prev.fingerprintCount + fingerprints,
          alertCount: prev.alertCount + inlineAlerts + standalone,
        }
      })
    }

    const open = (): void => {
      source = new EventSource(STREAM_URL)
      source.onmessage = receive
      source.onopen = () => {
        delay = LIVE.REOPEN_MIN_MS
        setState((prev) => ({ ...prev, connected: true }))
      }
      source.onerror = () => {
        setState((prev) => ({ ...prev, connected: false }))
        if (source.readyState !== EventSource.CLOSED) return
        reopening = setTimeout(open, delay)
        delay = Math.min(2 * delay, LIVE.REOPEN_MAX_MS)
      }
    }

    open()
    return () => {
      clearTimeout(reopening)
      source.close()
    }
  }, [])

  return state
}
