// ===================
// © AngelaMos | 2026
// chat.ts
//
// Types for messages, rooms and the people in them
//
// A Message is what the app shows and keeps in the browser, with readable text.
// StoredCiphertext is the same message as the server has it. from_other_keys
// marks a message that was sent with other keys than the contact was using.
//
// Until the server has confirmed an own message, created_at is the time of the
// computer, which can be wrong. written_after is the date of the newest message that
// had arrived when it was written, and that one always comes from the server. What
// stood below that one had no such date yet, so written_behind has the ids, together
// with all ids that are noted there. Once a message is confirmed it has another id,
// and keeps the first one as temp_id, so that it is still found under that.
//
// Key exports:
//   Message, MessageStatus - A readable message and what became of it
//   Room, Participant, Person - A conversation and who takes part in it
//   StoredCiphertext, MessagePage - Encrypted history from the server
//
// Connects to:
//   encryption.ts - WireMessage, the ciphertext with its nonce and its header
//   message.service.ts, crypto-service.ts - turn ciphertext into a Message
//   messages.store.ts, rooms.store.ts - hold messages and rooms for the screen
//   surreal.py, rooms.py (schemas) - the models behind them on the server
//   rooms.py (api) - the model behind MessagePage
// ===================
import type { WireMessage } from './encryption'

export type MessageStatus =
  'sending' | 'sent' | 'delivered' | 'read' | 'failed' | 'unreadable'

export type PresenceStatus = 'online' | 'away' | 'offline'

export type RoomType = 'direct'

export interface Message {
  id: string
  temp_id?: string
  room_id: string
  sender_id: string
  sender_username: string
  content: string
  status: MessageStatus
  created_at: string
  written_after?: string
  written_behind?: string[]
  from_other_keys?: boolean
}

export interface StoredCiphertext extends WireMessage {
  id: string
  temp_id: string
  room_id: string
  sender_id: string
  sender_username: string
  created_at: string
  read_at: string | null
}

export interface MessagePage {
  messages: StoredCiphertext[]
  has_more: boolean
}

export interface Room {
  id: string
  type: RoomType
  participants: Participant[]
  unread_count: number
  is_encrypted: boolean
  created_at: string
  updated_at: string
}

export interface Person {
  user_id: string
  username: string
}

export interface Participant extends Person {
  display_name: string
  role: 'owner' | 'member'
  joined_at: string
}

export interface TypingState {
  user_id: string
  username: string
  started_at: string
}

export interface UserPresence {
  user_id: string
  status: PresenceStatus
  last_seen: string
}
