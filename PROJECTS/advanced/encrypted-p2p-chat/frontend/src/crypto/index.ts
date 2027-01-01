// ===================
// © AngelaMos | 2026
// index.ts
//
// Re-exports what the rest of the app uses of the encryption
//
// The protocols, the private keys and the database stay inside this folder. Only
// tests open the database from outside.
// ===================

export { cryptoService } from './crypto-service'
export { TooFarAheadError } from './double-ratchet'
export {
  deleteStoredMessage,
  getStoredMessage,
  getStoredMessages,
  storeMessage,
  storeUnlessKnown,
  updateStoredMessage,
} from './message-store'
export { findReplaced } from './people-store'
