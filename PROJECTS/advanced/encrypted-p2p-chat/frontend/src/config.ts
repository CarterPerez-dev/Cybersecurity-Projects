// ===================
// © AngelaMos | 2026
// config.ts
//
// Addresses, limits and intervals of the app
//
// REST calls go to /api on the host of the page, unless the build was given a
// VITE_API_URL. The WebSocket always uses the host of the page, and wss if the
// page came over https. The limits for names and for searches are the same as on
// the server.
//
// Key exports:
//   API_URL, webSocketUrl - Where the server is
//   MESSAGE_MAX_LENGTH, MESSAGE_PAGE_SIZE - Limits for a message and a page
//
// Connects to:
//   api-client.ts, websocket-manager.ts - addresses, pauses and number of tries
//   chat.service.ts, message.service.ts - key upkeep and the size of a page
//   validators.ts, ChatInput.tsx, UserSearch.tsx - limits for what is typed
// ===================

export const API_URL = import.meta.env.VITE_API_URL ?? '/api'

export function webSocketUrl(): string {
  const url = new URL('/ws', window.location.href)
  url.protocol = url.protocol === 'https:' ? 'wss:' : 'ws:'
  return url.href
}

export const WS_HEARTBEAT_INTERVAL = 30_000
export const WS_RECONNECT_DELAY = 1_000
export const WS_MAX_RECONNECT_DELAY = 30_000

export const RATE_LIMIT_DELAY = 1_000
export const RATE_LIMIT_TRIES = 10

export const KEY_UPKEEP_INTERVAL = 60 * 60 * 1_000

export const MESSAGE_MAX_LENGTH = 12_000
export const MESSAGE_PAGE_SIZE = 50

export const USERNAME_MIN_LENGTH = 3
export const USERNAME_MAX_LENGTH = 50
export const DISPLAY_NAME_MIN_LENGTH = 1
export const DISPLAY_NAME_MAX_LENGTH = 100

export const USER_SEARCH_MIN_LENGTH = 2
export const USER_SEARCH_DEFAULT_LIMIT = 10
