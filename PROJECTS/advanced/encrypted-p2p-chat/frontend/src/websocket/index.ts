// ===================
// © AngelaMos | 2026
// index.ts
//
// Re-exports the connection to the server and the handler for what arrives
// ===================

export { handleWSMessage } from './message-handlers'
export { $connectionStatus, wsManager } from './websocket-manager'
