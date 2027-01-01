// ===================
// © AngelaMos | 2026
// tabs.ts
//
// Tells the other tabs of an account what this one did in a chat
//
// The server sends its answers to every tab. It has none for a chat that was
// started, for a message that is still waiting, or for the reader of a message.
// News about those goes over a BroadcastChannel. It names the room, because all
// tabs share what is stored about it. It says until when the room was read, because
// a tab without a connection does not know about the newest messages, and how many
// are unread up to then, because older pages may not have been on the screen.
// Without the date, it only means that some messages were read, and that they have
// to be counted again.
//
// Key exports:
//   tellOtherTabs - Sends news to all other tabs that listen
//   listenToOtherTabs, stopListening - Open the channel of an account, or close it
//   TabNews - Something changed in a room, or messages in it were read
//
// Connects to:
//   chat.service.ts - listens for as long as the chat page is open
//   message.service.ts - tells about messages, and acts on what the others tell
//   room.service.ts - tells about a chat that was started
//   crypto-service.ts - has a channel of its own for new keys of a contact
// ===================

export type TabNews =
  | { type: 'changed'; room_id: string }
  | { type: 'read'; room_id: string; until?: string; unread_count?: number }

let otherTabs: BroadcastChannel | null = null

export function listenToOtherTabs(
  userId: string,
  onNews: (news: TabNews) => void
): void {
  stopListening()
  otherTabs = new BroadcastChannel(`chat:${userId}:rooms`)
  otherTabs.onmessage = ({ data }: MessageEvent<TabNews>) => onNews(data)
}

export function stopListening(): void {
  otherTabs?.close()
  otherTabs = null
}

export function tellOtherTabs(news: TabNews): void {
  otherTabs?.postMessage(news)
}
