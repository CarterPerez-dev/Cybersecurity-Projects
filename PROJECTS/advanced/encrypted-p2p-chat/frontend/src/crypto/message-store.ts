// ===================
// © AngelaMos | 2026
// message-store.ts
//
// Readable messages in IndexedDB, saved with the ratchet that opened them
//
// storeReceivedMessage() saves the text, the session and the answered handshake
// in one transaction. If the id or the handshake is known already, nothing is
// saved. updateStoredMessage() reads, decides and writes in one transaction
// too, so every change sees what the one before it did.
//
// Key exports:
//   storeReceivedMessage - Saves an opened message together with its contact
//   storeMessage, storeUnlessKnown - Write one message, or only if it is new
//   updateStoredMessage - Changes a message, and can give it another id
//   deleteStoredMessage - Takes one away for good
//   getStoredMessage, getStoredMessages - One message, or a whole room by time
//
// Connects to:
//   crypto-service.ts - saves what it has opened
//   message.service.ts - saves own messages and what becomes of them
//   database.ts - transact(), STORES and the index on room and time
// ===================
import type { Message, PeerRecord, X3DHHeader } from '../types'
import { ROOM_HISTORY_INDEX, STORES, transact } from './database'

const AFTER_ANY_TIMESTAMP = '\uffff'

export async function getStoredMessage(id: string): Promise<Message | null> {
  const message = await transact<Message | undefined>(
    [STORES.MESSAGES],
    'readonly',
    (tx) => tx.objectStore(STORES.MESSAGES).get(id)
  )
  return message ?? null
}

export async function getStoredMessages(roomId: string): Promise<Message[]> {
  const messages = await transact<Message[]>(
    [STORES.MESSAGES],
    'readonly',
    (tx) =>
      tx
        .objectStore(STORES.MESSAGES)
        .index(ROOM_HISTORY_INDEX)
        .getAll(IDBKeyRange.bound([roomId, ''], [roomId, AFTER_ANY_TIMESTAMP]))
  )
  return messages ?? []
}

export async function storeMessage(message: Message): Promise<void> {
  await transact([STORES.MESSAGES], 'readwrite', (tx) =>
    tx.objectStore(STORES.MESSAGES).put(message)
  )
}

export async function storeUnlessKnown(message: Message): Promise<void> {
  await transact([STORES.MESSAGES], 'readwrite', (tx) => {
    const messages = tx.objectStore(STORES.MESSAGES)
    const known = messages.count(message.id)
    known.onsuccess = () => {
      if (known.result === 0) messages.put(message)
    }
    return known
  })
}

export async function deleteStoredMessage(id: string): Promise<void> {
  await transact([STORES.MESSAGES], 'readwrite', (tx) =>
    tx.objectStore(STORES.MESSAGES).delete(id)
  )
}

export async function updateStoredMessage(
  id: string,
  change: (stored: Message) => Message | null
): Promise<Message | null> {
  let updated: Message | null = null

  await transact([STORES.MESSAGES], 'readwrite', (tx) => {
    const messages = tx.objectStore(STORES.MESSAGES)
    const save = (message: Message): void => {
      messages.put(message)
      updated = message
    }

    const read = messages.get(id) as IDBRequest<Message | undefined>
    read.onsuccess = () => {
      const changed = read.result === undefined ? null : change(read.result)
      if (changed === null) return
      if (changed.id === id) {
        save(changed)
        return
      }
      const taken = messages.count(changed.id)
      taken.onsuccess = () => {
        if (taken.result > 0) return
        messages.delete(id)
        save(changed)
      }
    }
    return read
  })
  return updated
}

export async function storeReceivedMessage(
  message: Message,
  peer: PeerRecord,
  answered: X3DHHeader | null
): Promise<void> {
  await transact(
    [
      STORES.MESSAGES,
      STORES.PEERS,
      STORES.ONE_TIME_PREKEYS,
      STORES.ANSWERED_HANDSHAKES,
    ],
    'readwrite',
    (tx) => {
      if (answered !== null) {
        const { ephemeral_key, one_time_prekey } = answered
        tx.objectStore(STORES.ANSWERED_HANDSHAKES).add({ ephemeral_key })
        if (one_time_prekey !== null) {
          tx.objectStore(STORES.ONE_TIME_PREKEYS).delete(one_time_prekey)
        }
      }
      tx.objectStore(STORES.PEERS).put(peer)
      return tx.objectStore(STORES.MESSAGES).add(message)
    }
  )
}
