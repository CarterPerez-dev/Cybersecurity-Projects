// ===================
// © AngelaMos | 2026
// message-store.ts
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

/**
 * Another tab may have read the message in the meantime, and its text must
 * not be lost
 */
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
 * the tab closed in between, so both go in one transaction.
 *
 * A handshake is answered once. Adding it again fails and undoes the rest,
 * so a first message that is delivered a second time stays closed, even
 * when the server names someone else as its sender
 */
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
      return tx.objectStore(STORES.MESSAGES).put(message)
    }
  )
}
