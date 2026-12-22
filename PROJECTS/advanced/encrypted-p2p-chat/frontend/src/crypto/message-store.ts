// ===================
// © AngelaMos | 2026
// message-store.ts
// ===================
import type { Message, PeerRecord } from '../types'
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

export async function replaceStoredMessage(
  oldId: string,
  message: Message
): Promise<void> {
  await transact([STORES.MESSAGES], 'readwrite', (tx) => {
    tx.objectStore(STORES.MESSAGES).delete(oldId)
    return tx.objectStore(STORES.MESSAGES).put(message)
  })
}

/**
 * Reading a message destroys the key that opened it. Saving the plaintext
 * separately from the new ratchet state would lose the message for good if
 * the tab closed in between, so both go in one transaction
 */
export async function storeReceivedMessage(
  message: Message,
  peer: PeerRecord,
  spentOneTimePreKey: string | null
): Promise<void> {
  await transact(
    [STORES.MESSAGES, STORES.PEERS, STORES.ONE_TIME_PREKEYS],
    'readwrite',
    (tx) => {
      if (spentOneTimePreKey !== null) {
        tx.objectStore(STORES.ONE_TIME_PREKEYS).delete(spentOneTimePreKey)
      }
      tx.objectStore(STORES.PEERS).put(peer)
      return tx.objectStore(STORES.MESSAGES).put(message)
    }
  )
}
