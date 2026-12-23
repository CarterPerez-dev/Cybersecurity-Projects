// ===================
// © AngelaMos | 2026
// index.ts
// ===================

export { cryptoService } from './crypto-service'
export { TooFarAheadError } from './double-ratchet'
export {
  getStoredMessage,
  getStoredMessages,
  replaceStoredMessage,
  storeMessage,
  storeUnlessKnown,
} from './message-store'
export { isSamePerson } from './people-store'
