// ===================
// © AngelaMos | 2026
// guards.ts
// ===================
import type { WSMessage } from './websocket'

type FieldType = 'string' | 'boolean' | 'object'
type Shape = Record<string, FieldType>

const WS_MESSAGE_SHAPES: Record<WSMessage['type'], Shape> = {
  encrypted_message: {
    message_id: 'string',
    sender_id: 'string',
    room_id: 'string',
    ciphertext: 'string',
    nonce: 'string',
    header: 'string',
    sender_username: 'string',
    timestamp: 'string',
  },
  typing: {
    user_id: 'string',
    username: 'string',
    room_id: 'string',
    is_typing: 'boolean',
  },
  presence: { user_id: 'string', status: 'string', last_seen: 'string' },
  receipt: { message_id: 'string', room_id: 'string', user_id: 'string' },
  heartbeat: {},
  error: { error_code: 'string', error_message: 'string' },
  room_created: {
    room_id: 'string',
    room_type: 'string',
    participants: 'object',
    created_at: 'string',
    updated_at: 'string',
  },
  message_sent: {
    temp_id: 'string',
    message_id: 'string',
    room_id: 'string',
    created_at: 'string',
  },
}

export function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

export function isWSMessage(value: unknown): value is WSMessage {
  if (!isObject(value) || typeof value.type !== 'string') return false
  if (!Object.hasOwn(WS_MESSAGE_SHAPES, value.type)) return false

  const shape = WS_MESSAGE_SHAPES[value.type as WSMessage['type']]
  return Object.entries(shape).every(
    ([field, type]) => value[field] !== null && typeof value[field] === type
  )
}

export function isPublicKeyCredential(
  value: Credential | null
): value is PublicKeyCredential {
  return value?.type === 'public-key'
}
