// ===================
// © AngelaMos | 2026
// chat.ts
// ===================
import type { WireMessage } from './encryption'

export type MessageStatus =
  'sending' | 'sent' | 'delivered' | 'read' | 'failed' | 'unreadable'

export type PresenceStatus = 'online' | 'away' | 'offline'

export type RoomType = 'direct'

export interface Message {
  id: string
  room_id: string
  sender_id: string
  sender_username: string
  content: string
  status: MessageStatus
  created_at: string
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
