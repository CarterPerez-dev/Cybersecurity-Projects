// ===================
// © AngelaMos | 2026
// date.ts
//
// Date formatting utilities for chat timestamps
//
// The labels are in English, with a 12-hour clock and in the time zone of the
// reader. Of the four, the screen only shows the time so far.
//
// Key exports:
//   formatTime, formatMessageTime - "2:34 PM", one function with two names
//   formatRelativeTime - "5m ago", and the date after a week
//   formatMessageDate - "Today", "Yesterday", "Tue", "Jan 15" or "Jan 15, 2025"
//   formatLastSeen - "Active 5m ago", and after a day "Last seen Yesterday"
//
// Connects to:
//   MessageBubble.tsx - the time of a message
// ===================

const SECONDS_IN_MINUTE = 60
const SECONDS_IN_HOUR = 3600
const SECONDS_IN_DAY = 86400
const SECONDS_IN_WEEK = 604800

const SHORT_WEEKDAY_NAMES = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat']
const SHORT_MONTH_NAMES = [
  'Jan',
  'Feb',
  'Mar',
  'Apr',
  'May',
  'Jun',
  'Jul',
  'Aug',
  'Sep',
  'Oct',
  'Nov',
  'Dec',
]

export function formatMessageTime(dateString: string): string {
  const date = new Date(dateString)
  const hours = date.getHours()
  const minutes = date.getMinutes()
  const ampm = hours >= 12 ? 'PM' : 'AM'
  const hoursMod12 = hours % 12
  const displayHours = hoursMod12 === 0 ? 12 : hoursMod12
  const displayMinutes = minutes.toString().padStart(2, '0')

  return `${displayHours}:${displayMinutes} ${ampm}`
}

function isSameDay(a: Date, b: Date): boolean {
  return a.toDateString() === b.toDateString()
}

export function formatMessageDate(dateString: string): string {
  const date = new Date(dateString)
  const now = new Date()
  if (isSameDay(date, now)) return 'Today'

  const yesterday = new Date(now)
  yesterday.setDate(yesterday.getDate() - 1)
  if (isSameDay(date, yesterday)) return 'Yesterday'

  const diffSeconds = Math.floor((now.getTime() - date.getTime()) / 1000)
  if (diffSeconds >= 0 && diffSeconds < SECONDS_IN_WEEK) {
    return SHORT_WEEKDAY_NAMES[date.getDay()]
  }

  const month = SHORT_MONTH_NAMES[date.getMonth()]
  const day = date.getDate()

  if (date.getFullYear() === now.getFullYear()) {
    return `${month} ${day}`
  }

  return `${month} ${day}, ${date.getFullYear()}`
}

export function formatRelativeTime(dateString: string): string {
  const date = new Date(dateString)
  const now = new Date()
  const diffSeconds = Math.floor((now.getTime() - date.getTime()) / 1000)

  if (diffSeconds < SECONDS_IN_MINUTE) {
    return 'Just now'
  }

  if (diffSeconds < SECONDS_IN_HOUR) {
    const minutes = Math.floor(diffSeconds / SECONDS_IN_MINUTE)
    return `${minutes}m ago`
  }

  if (diffSeconds < SECONDS_IN_DAY) {
    const hours = Math.floor(diffSeconds / SECONDS_IN_HOUR)
    return `${hours}h ago`
  }

  if (diffSeconds < SECONDS_IN_WEEK) {
    const days = Math.floor(diffSeconds / SECONDS_IN_DAY)
    return `${days}d ago`
  }

  return formatMessageDate(dateString)
}

export function formatLastSeen(dateString: string): string {
  const date = new Date(dateString)
  const now = new Date()
  const diffSeconds = Math.floor((now.getTime() - date.getTime()) / 1000)

  if (diffSeconds < SECONDS_IN_MINUTE) {
    return 'Active now'
  }

  if (diffSeconds < SECONDS_IN_HOUR) {
    const minutes = Math.floor(diffSeconds / SECONDS_IN_MINUTE)
    return `Active ${minutes}m ago`
  }

  if (diffSeconds < SECONDS_IN_DAY) {
    const hours = Math.floor(diffSeconds / SECONDS_IN_HOUR)
    return `Active ${hours}h ago`
  }

  return `Last seen ${formatMessageDate(dateString)}`
}

export const formatTime = formatMessageTime
