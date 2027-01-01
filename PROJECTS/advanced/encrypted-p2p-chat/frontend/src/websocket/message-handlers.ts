// ===================
// © AngelaMos | 2026
// message-handlers.ts
//
// Passes every message from the server on to the code that acts on it
//
// A typing notice only counts if it comes from the other person in the room. An
// error is shown as a toast, and if it names a message, that one is marked as
// not sent. stale_identity gets no toast here, because the warning about the new
// keys of the contact follows.
//
// Connects to:
//   chat.service.ts - calls handleWSMessage() for what arrives, but not for an error
//     that only repeats that something got lost, and makes up for the loss
//   message.service.ts - messages, confirmations, receipts and refusals
//   room.service.ts - admitRoom() for a new room
//   typing.store.ts, presence.store.ts - who is typing, and who is there
//   websocket.ts - WSMessage, the messages that there are
// ===================

import {
  acknowledgeRead,
  confirmMessage,
  receiveMessage,
  rejectMessage,
} from '../services/message.service'
import { admitRoom } from '../services/room.service'
import {
  $rooms,
  getOtherParticipant,
  setUserPresence,
  setUserTyping,
  showToast,
} from '../stores'
import type { ErrorMessageWS, WSMessage } from '../types'

const HANDLED_QUIETLY = 'stale_identity'

async function handleError(message: ErrorMessageWS): Promise<void> {
  if (message.error_code !== HANDLED_QUIETLY) {
    showToast('error', 'SERVER REFUSED', message.error_message.toUpperCase())
  }
  const tempId = message.details?.temp_id
  if (tempId !== undefined) await rejectMessage(tempId, message.error_code)
}

export async function handleWSMessage(message: WSMessage): Promise<void> {
  switch (message.type) {
    case 'encrypted_message':
      await receiveMessage(message)
      break
    case 'message_sent':
      await confirmMessage(message)
      break
    case 'receipt':
      await acknowledgeRead(message.room_id, message.message_id)
      break
    case 'typing': {
      const peer = getOtherParticipant($rooms.get()[message.room_id] ?? null)
      if (peer?.user_id !== message.user_id) break
      setUserTyping(
        message.room_id,
        peer.user_id,
        peer.username,
        message.is_typing
      )
      break
    }
    case 'presence':
      setUserPresence(message.user_id, message.status, message.last_seen)
      break
    case 'room_created': {
      const isAdmitted = await admitRoom({
        id: message.room_id,
        type: message.room_type,
        participants: message.participants,
        unread_count: 0,
        is_encrypted: message.is_encrypted,
        created_at: message.created_at,
        updated_at: message.updated_at,
      })
      if (isAdmitted) showToast('info', 'NEW CHAT', 'NEW CONVERSATION STARTED')
      break
    }
    case 'error':
      await handleError(message)
      break
    case 'heartbeat':
      break
  }
}
