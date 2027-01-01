// ===================
// © AngelaMos | 2026
// index.ts
//
// Re-exports what pages, components and index.tsx use of the services
//
// message-handlers.ts and the services themselves need more than this, so they
// import the single files.
// ===================
export {
  authService,
  isPlatformAuthenticatorAvailable,
  isWebAuthnSupported,
} from './auth.service'
export { startChat, stopChat } from './chat.service'
export {
  loadLatestMessages,
  loadOlderMessages,
  retryMessage,
  sendMessage,
} from './message.service'
export { openRoomWith } from './room.service'
export { resumeSession } from './session.service'
