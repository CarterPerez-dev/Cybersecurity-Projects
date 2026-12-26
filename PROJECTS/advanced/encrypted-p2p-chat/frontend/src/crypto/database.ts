// ===================
// © AngelaMos | 2026
// database.ts
// ===================

export const STORES = {
  IDENTITY: 'identity',
  SIGNED_PREKEYS: 'signed_prekeys',
  ONE_TIME_PREKEYS: 'one_time_prekeys',
  ANSWERED_HANDSHAKES: 'answered_handshakes',
  PEERS: 'peers',
  PEOPLE: 'people',
  MESSAGES: 'messages',
} as const

export const ROOM_HISTORY_INDEX = 'room_history'

type StoreName = (typeof STORES)[keyof typeof STORES]

const DB_VERSION = 1

const UNUSED_DATABASES = ['encrypted-chat-keys', 'encrypted-chat-messages']

let account: string | null = null
let connection: Promise<IDBDatabase> | null = null

function databaseName(userId: string): string {
  return `encrypted-chat:${userId}`
}

function settled<T>(request: IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    request.onsuccess = () => resolve(request.result)
    request.onerror = () => reject(request.error ?? new Error('Storage failed'))
  })
}

async function connect(userId: string): Promise<IDBDatabase> {
  const request = indexedDB.open(databaseName(userId), DB_VERSION)
  request.onupgradeneeded = () => {
    const database = request.result
    database.createObjectStore(STORES.IDENTITY)
    database.createObjectStore(STORES.SIGNED_PREKEYS, { keyPath: 'public_key' })
    database.createObjectStore(STORES.ONE_TIME_PREKEYS, { keyPath: 'public_key' })
    database.createObjectStore(STORES.ANSWERED_HANDSHAKES, {
      keyPath: 'ephemeral_key',
    })
    database.createObjectStore(STORES.PEERS, { keyPath: 'peer_id' })
    database.createObjectStore(STORES.PEOPLE)
    database
      .createObjectStore(STORES.MESSAGES, { keyPath: 'id' })
      .createIndex(ROOM_HISTORY_INDEX, ['room_id', 'created_at'])
  }

  const database = await settled(request)
  database.onversionchange = () => database.close()
  return database
}

/**
 * A browser that runs out of space may delete what a site has stored, and
 * the only copy of the keys and the history with it. Some ask the user
 * before they agree to keep it, so nothing waits for the answer
 */
function askToKeepStorage(): void {
  if (!('storage' in navigator)) return
  navigator.storage.persist().catch((error: unknown) => {
    console.warn('The browser may delete the keys when space runs out', error)
  })
}

/**
 * Each account gets its own database, so two people sharing a browser
 * never share keys or plaintext, and signing out can erase one account
 * without touching the other
 */
export async function openAccount(userId: string): Promise<void> {
  if (account !== userId) {
    await closeAccount()
    account = userId
    connection = connect(userId)
    askToKeepStorage()
  }
  await connection
}

export async function closeAccount(): Promise<void> {
  const open = connection
  account = null
  connection = null
  if (open !== null) (await open).close()
}

/**
 * The unused databases hold plaintext and private keys from a version that
 * shared them between accounts. Nothing waits for them, because a tab still
 * running that version keeps them until it is closed
 */
export async function eraseAccount(userId: string): Promise<void> {
  if (account === userId) await closeAccount()
  await settled(indexedDB.deleteDatabase(databaseName(userId)))
  for (const name of UNUSED_DATABASES) indexedDB.deleteDatabase(name)
}

/**
 * Everything written inside one call is saved together or not at all
 */
export async function transact<T>(
  stores: StoreName[],
  mode: IDBTransactionMode,
  work: (transaction: IDBTransaction) => IDBRequest<T> | undefined
): Promise<T | undefined> {
  if (connection === null) throw new Error('No account is open')
  const transaction = (await connection).transaction(stores, mode)

  return await new Promise((resolve, reject) => {
    const request = work(transaction)
    transaction.oncomplete = () => resolve(request?.result)
    transaction.onabort = () =>
      reject(transaction.error ?? new Error('Storage was interrupted'))
  })
}
