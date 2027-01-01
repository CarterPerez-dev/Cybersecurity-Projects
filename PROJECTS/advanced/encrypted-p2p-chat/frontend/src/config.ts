// ===================
// © AngelaMos | 2026
// config.ts
//
// Addresses, limits and intervals of the app
//
// REST calls and the WebSocket both go to the host of the page, the first under
// /api and the second with wss if the page came over https. A typing notice has
// to be repeated before it times out at the other end, even if it is late. Two
// losses in a row can be as far apart as the longest pause and the time until the
// server gives up. The limits for names and for searches are the same as on the
// server.
//
// Key exports:
//   API_URL, webSocketUrl - Where the server is
//   MESSAGE_MAX_LENGTH, MESSAGE_PAGE_SIZE - Limits for a message and a page
//   TYPING_REPEAT, TYPING_TIMEOUT - How often a notice comes, and when it ends
//
// Connects to:
//   api-client.ts, websocket-manager.ts - addresses, pauses and number of tries
//   chat.service.ts, message.service.ts - key upkeep and the size of a page
//   MessageList.tsx - the pause before older messages can be asked for again
//   ChatInput.tsx, typing.store.ts - the times for typing
//   validators.ts, ChatInput.tsx, UserSearch.tsx - limits for what is typed
// ===================

export const API_URL = '/api'

export function webSocketUrl(): string {
  const url = new URL('/ws', window.location.href)
  url.protocol = url.protocol === 'https:' ? 'wss:' : 'ws:'
  return url.href
}

export const WS_HEARTBEAT_INTERVAL = 30_000
export const WS_RECONNECT_DELAY = 1_000
export const WS_MAX_RECONNECT_DELAY = 30_000
export const LOSSES_IN_A_ROW = 60_000

export const RATE_LIMIT_DELAY = 1_000
export const RATE_LIMIT_TRIES = 10

export const KEY_UPKEEP_INTERVAL = 60 * 60 * 1_000

export const TYPING_PAUSE = 2_000
export const TYPING_REPEAT = 2_000
export const TYPING_TIMEOUT = 5_000

export const MESSAGE_MAX_LENGTH = 12_000
export const MESSAGE_PAGE_SIZE = 50
export const LOAD_OLDER_PAUSE = 1_000

export const USERNAME_MIN_LENGTH = 3
export const USERNAME_MAX_LENGTH = 50
export const DISPLAY_NAME_MIN_LENGTH = 1
export const DISPLAY_NAME_MAX_LENGTH = 100

export const USER_SEARCH_MIN_LENGTH = 2
export const USER_SEARCH_DEFAULT_LIMIT = 10
export const USER_SEARCH_DELAY = 300
