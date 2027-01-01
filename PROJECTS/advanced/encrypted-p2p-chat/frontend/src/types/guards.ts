// ===================
// © AngelaMos | 2026
// guards.ts
//
// Checks at runtime for data that comes from outside the app
//
// isWSMessage() accepts a message if its type is known and every field of that
// type holds text, a yes or no, a list or an object as expected. A field without
// a check here does not compile. What is inside a list or an object is not
// looked at.
//
// Key exports:
//   isWSMessage - Whether something is a message that the app understands
//   isObject - Whether something is an object, but not null or an array
//   isPublicKeyCredential - Whether the browser returned a passkey
//
// Connects to:
//   websocket.ts - every type of WSMessage needs a list of fields here
//   websocket-manager.ts - ignores messages that do not pass
//   api-client.ts, auth.service.ts - use the other two
// ===================
import type { WSMessage } from './websocket'

type Check = (value: unknown) => boolean

type Shapes = {
  [Message in WSMessage as Message['type']]: Record<
    Exclude<keyof Message, 'type'>,
    Check
  >
}

const text: Check = (value) => typeof value === 'string'
const yesOrNo: Check = (value) => typeof value === 'boolean'
const list: Check = (value) => Array.isArray(value)
const objectOrNull: Check = (value) => value === null || isObject(value)

const WS_MESSAGE_SHAPES: Shapes = {
  encrypted_message: {
    message_id: text,
    sender_id: text,
    recipient_id: text,
    room_id: text,
    ciphertext: text,
    nonce: text,
    header: text,
    sender_username: text,
    timestamp: text,
  },
  typing: { user_id: text, username: text, room_id: text, is_typing: yesOrNo },
  presence: { user_id: text, status: text, last_seen: text },
  receipt: { message_id: text, room_id: text, user_id: text, read_at: text },
  heartbeat: {},
  error: { error_code: text, error_message: text, details: objectOrNull },
  room_created: {
    room_id: text,
    room_type: text,
    participants: list,
    is_encrypted: yesOrNo,
    created_at: text,
    updated_at: text,
  },
  message_sent: {
    temp_id: text,
    message_id: text,
    room_id: text,
    created_at: text,
  },
}

export function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

export function isWSMessage(value: unknown): value is WSMessage {
  if (!isObject(value) || typeof value.type !== 'string') return false
  if (!Object.hasOwn(WS_MESSAGE_SHAPES, value.type)) return false

  const shape: Record<string, Check> =
    WS_MESSAGE_SHAPES[value.type as WSMessage['type']]
  return Object.entries(shape).every(([field, isFine]) => isFine(value[field]))
}

export function isPublicKeyCredential(
  value: Credential | null
): value is PublicKeyCredential {
  return value?.type === 'public-key'
}
