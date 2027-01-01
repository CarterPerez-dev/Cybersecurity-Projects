// ===================
// ©AngelaMos | 2026
// index.ts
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

// A page of recent alerts fills up with first sightings, so whoever is after a
// rarer rule has to have the server leave out the rest.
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

// The href for a streamed export download, used directly by an anchor so the
// browser handles the file rather than buffering it through fetch.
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

// Subscribes to the Server-Sent Events stream and keeps a bounded, newest-first
// window of what has come over the wire, plus running counts for the masthead.
// EventSource only comes back on its own from a connection that broke. An answer
// that is no stream, like the 502 of a proxy whose server restarts, closes it
// for good, and then a new one has to be opened.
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
