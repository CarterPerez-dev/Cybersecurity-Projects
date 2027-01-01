// ===================
// © AngelaMos | 2026
// encryption.ts
//
// Types and limits of the encryption, from the keys to the encrypted message
//
// They follow a message through its stages: published keys, the handshake that
// starts a session (X3DH), the state of the Double Ratchet, and what goes over
// the wire. Keys are base64url text wherever they are stored or sent. The
// constants at the end say how far a ratchet may skip and how long keys last.
//
// Key exports:
//   PreKeyBundle, PublishedKeys - Public keys from the server
//   X3DHHeader, DoubleRatchetState, PeerSession - A handshake and a session
//   WireMessage, OutgoingCiphertext - An encrypted message with a readable header
//   Seal - Encrypts for one identity, and returns null if the contact has another
//
// Connects to:
//   x3dh.ts, double-ratchet.ts, crypto-service.ts - do the encryption
//   key-store.ts - saves private keys and sessions in the browser
//   prekey_service.py - PreKeyBundle and PublishedKeys on the server
// ===================
export interface PublicIdentity {
  identity_key: string
  identity_key_ed25519: string
}

export interface PreKeyBundle extends PublicIdentity {
  signed_prekey: string
  signed_prekey_signature: string
  one_time_prekey: string | null
  issued_at: string
}

export interface PublishedKeys {
  identity_key: string | null
  identity_key_ed25519: string | null
  signed_prekey: string | null
  signed_prekey_signature: string | null
  one_time_prekeys_left: number
}

export interface X3DHNames {
  initiator: string
  responder: string
}

export interface X3DHSecret {
  shared_key: Uint8Array
  associated_data: Uint8Array
}

export interface X3DHHeader extends PublicIdentity {
  ephemeral_key: string
  signed_prekey: string
  one_time_prekey: string | null
}

export interface X3DHResult extends X3DHSecret {
  handshake: X3DHHeader
}

export interface DoubleRatchetState {
  associated_data: Uint8Array
  root_key: Uint8Array
  sending_chain_key: Uint8Array
  receiving_chain_key: Uint8Array | null
  dh_key_pair: CryptoKeyPair
  dh_public_key: Uint8Array
  dh_peer_public_key: Uint8Array | null
  sending_message_number: number
  receiving_message_number: number
  previous_sending_chain_length: number
  skipped_message_keys: Map<string, Uint8Array>
}

export interface SerializedRatchetState {
  associated_data: string
  root_key: string
  sending_chain_key: string
  receiving_chain_key: string | null
  dh_private_key: string
  dh_public_key: string
  dh_peer_public_key: string | null
  sending_message_number: number
  receiving_message_number: number
  previous_sending_chain_length: number
  skipped_message_keys: [string, string][]
}

export interface EncryptedMessage {
  ciphertext: Uint8Array
  nonce: Uint8Array
  header: MessageHeader
}

export interface MessageHeader {
  dh_public_key: string
  message_number: number
  previous_chain_length: number
}

export interface FullMessageHeader {
  ratchet: MessageHeader
  x3dh?: X3DHHeader
}

export interface WireMessage {
  ciphertext: string
  nonce: string
  header: string
}

export interface OutgoingCiphertext extends WireMessage {
  sender_identity: string
  recipient_id: string
  recipient_identity: string
}

export type Seal = (text: string) => Promise<OutgoingCiphertext | null>

export interface PeerSession extends PublicIdentity {
  id: string
  ratchet: SerializedRatchetState
  handshake: X3DHHeader | null
}

export interface PeerRecord {
  peer_id: string
  sessions: PeerSession[]
  identity_seen_at: number
}

export interface IdentityKeyPair {
  x25519_private: string
  x25519_public: string
  ed25519_private: string
  ed25519_public: string
}

export interface SignedPreKey {
  public_key: string
  private_key: string
  signature: string
  created_at: string
  expires_at: string
  replaced_at?: string
}

export interface OneTimePreKey {
  public_key: string
  private_key: string
}

export const X25519_KEY_SIZE = 32
export const AES_GCM_NONCE_SIZE = 12
export const HKDF_OUTPUT_SIZE = 32
export const MAX_SKIP_MESSAGE_KEYS = 1000
export const MAX_CACHED_MESSAGE_KEYS = 2000
export const MAX_SESSIONS_PER_PEER = 5
export const DEFAULT_ONE_TIME_PREKEY_COUNT = 100
export const MIN_ONE_TIME_PREKEY_COUNT = 50
export const SIGNED_PREKEY_ROTATION_HOURS = 48
export const SIGNED_PREKEY_RETENTION_DAYS = 30
