// ===================
// © AngelaMos | 2026
// websocket.ts
// ===================
import type { Participant, PresenceStatus, RoomType } from './chat'
import type { OutgoingCiphertext, WireMessage } from './encryption'

export interface EncryptedMessageWS extends WireMessage {
  type: 'encrypted_message'
  message_id: string
  sender_id: string
  recipient_id: string
  room_id: string
  sender_username: string
  timestamp: string
}

export interface TypingIndicatorWS {
  type: 'typing'
  user_id: string
  username: string
  room_id: string
  is_typing: boolean
}

export interface PresenceUpdateWS {
  type: 'presence'
  user_id: string
  status: PresenceStatus
  last_seen: string
}

export interface ReadReceiptWS {
  type: 'receipt'
  message_id: string
  room_id: string
  user_id: string
  read_at: string
}

export interface HeartbeatWS {
  type: 'heartbeat'
}

export interface ErrorMessageWS {
  type: 'error'
  error_code: string
  error_message: string
  details: { temp_id?: string } | null
}

export interface RoomCreatedWS {
  type: 'room_created'
  room_id: string
  room_type: RoomType
  name: string | null
  participants: Participant[]
  is_encrypted: boolean
  created_at: string
  updated_at: string
}

export interface MessageSentWS {
  type: 'message_sent'
  temp_id: string
  message_id: string
  room_id: string
  created_at: string
}

export type WSMessage =
  | EncryptedMessageWS
  | TypingIndicatorWS
  | PresenceUpdateWS
  | ReadReceiptWS
  | HeartbeatWS
  | ErrorMessageWS
  | RoomCreatedWS
  | MessageSentWS

export interface WSOutgoingEncryptedMessage extends OutgoingCiphertext {
  type: 'encrypted_message'
  recipient_id: string
  room_id: string
  temp_id: string
}

export interface WSOutgoingTyping {
  type: 'typing'
  room_id: string
  is_typing: boolean
}

export interface WSOutgoingPresence {
  type: 'presence'
  status: PresenceStatus
}

export interface WSOutgoingReceipt {
  type: 'receipt'
  message_id: string
}

export interface WSOutgoingHeartbeat {
  type: 'heartbeat'
}

export type WSOutgoingMessage =
  | WSOutgoingEncryptedMessage
  | WSOutgoingTyping
  | WSOutgoingPresence
  | WSOutgoingReceipt
  | WSOutgoingHeartbeat
