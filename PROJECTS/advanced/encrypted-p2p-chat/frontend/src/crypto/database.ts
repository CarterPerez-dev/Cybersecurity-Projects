// ===================
// © AngelaMos | 2026
// database.ts
//
// One IndexedDB database per account for keys, sessions and messages
//
// Two people who share a browser never share keys or message text, and signing
// out can delete one account and leave the other alone. One account is open at
// a time. transact() runs its work as one transaction, which is saved
// completely or not at all. A browser that runs out of space may delete the only
// copy of the keys, so it is asked to keep them, and nothing waits for the
// answer, because some browsers ask the user first. Signing out also deletes
// what an older version stored for all accounts, but does not wait for it: a tab
// that still runs that version holds it open.
//
// A tab holds a lock while it opens a database. A browser may freeze a page that
// somebody leaves, to have it ready if they come back. If it froze one that is just
// making its database, no other page could open that database any more. It does not
// freeze a page that holds a lock.
//
// Key exports:
//   openAccount, closeAccount, eraseAccount - Choose the database, or delete it
//   transact - Runs requests against the open database
//   STORES, ROOM_HISTORY_INDEX - Names of the object stores and of the index
//
// Connects to:
//   crypto-service.ts - opens, closes and erases the account
//   key-store.ts, message-store.ts, people-store.ts - go through transact()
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

async function connectUnderLock(userId: string): Promise<IDBDatabase> {
  const lock = databaseName(userId)
  return await navigator.locks.request(lock, () => connect(userId))
}

function askToKeepStorage(): void {
  if (!('storage' in navigator)) return
  navigator.storage.persist().catch((error: unknown) => {
    console.warn('The browser may delete the keys when space runs out', error)
  })
}

export async function openAccount(userId: string): Promise<void> {
  if (account !== userId) {
    await closeAccount()
    account = userId
    connection = connectUnderLock(userId)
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

export async function eraseAccount(userId: string): Promise<void> {
  if (account === userId) await closeAccount()
  await settled(indexedDB.deleteDatabase(databaseName(userId)))
  for (const name of UNUSED_DATABASES) indexedDB.deleteDatabase(name)
}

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
