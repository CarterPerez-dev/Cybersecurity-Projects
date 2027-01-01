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
export {
  recoverFrom,
  reportFailure,
  startChat,
  stopChat,
} from './chat.service'
export {
  discardMessage,
  loadLatestMessages,
  loadOlderMessages,
  retryFailedMessages,
  retryMessage,
  sendMessage,
} from './message.service'
export { openRoomWith, UntrustedRoomError } from './room.service'
export { resumeSession } from './session.service'
