// ===================
// © AngelaMos | 2026
// sending.ts
//
// Knows which messages are being sent, by this tab and by the others
//
// A tab holds a lock for each message that it is sending. When a tab is closed or
// crashes, the browser frees its locks. So a message that is still waiting while
// nobody holds its lock was left behind, and can be offered to be sent again. A tab
// that discards one takes the same lock first, so that no other tab is sending it.
//
// Key exports:
//   beginSending - Takes the lock, or returns false if somebody has it
//   endSending, endAllSending - Free the lock of one message, or all of this tab
//   isSending - Whether this tab is the one that is sending a message
//   onceNobodySends - Waits for the lock, and holds it while it runs something
//
// Connects to:
//   message.service.ts - uses all of them
// ===================

const sending = new Map<string, () => void>()

function lockOf(tempId: string): string {
  return `chat:sending:${tempId}`
}

export async function beginSending(tempId: string): Promise<boolean> {
  return await new Promise((resolve, reject) => {
    const hold = (lock: Lock | null): Promise<void> | undefined => {
      resolve(lock !== null)
      if (lock === null) return undefined
      return new Promise((finish) => sending.set(tempId, finish))
    }
    navigator.locks
      .request(lockOf(tempId), { ifAvailable: true }, hold)
      .catch(reject)
  })
}

export function endSending(tempId: string): void {
  sending.get(tempId)?.()
  sending.delete(tempId)
}

export function endAllSending(): void {
  for (const tempId of sending.keys()) endSending(tempId)
}

export function isSending(tempId: string): boolean {
  return sending.has(tempId)
}

export async function onceNobodySends<T>(
  tempId: string,
  task: () => Promise<T>
): Promise<T> {
  return await navigator.locks.request(lockOf(tempId), task)
}
