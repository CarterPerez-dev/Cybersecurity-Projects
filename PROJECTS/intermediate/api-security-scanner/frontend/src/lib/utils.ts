// ===========================
// ©AngelaMos | 2025
// utils.ts
//
// Turns the dates of the API into text
//
// All three functions write American English and use the time zone of the
// browser.
//
// Key exports:
//   formatDate() - Dec 1, 2026
//   formatDateTime() - Dec 1, 2026, 3:30 PM
//   formatRelativeTime() - 5m ago, after a week the date, no page uses it yet
//
// Connects to:
//   ScansList.tsx - shows the date of each scan
//   ScanResultsPage.tsx - shows the date and time of one scan
// ===========================

export const formatDate = (dateString: string): string => {
  const date = new Date(dateString)
  return date.toLocaleDateString('en-US', {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
  })
}

export const formatDateTime = (dateString: string): string => {
  const date = new Date(dateString)
  return date.toLocaleString('en-US', {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
    hour: 'numeric',
    minute: '2-digit',
  })
}

export const formatRelativeTime = (dateString: string): string => {
  const date = new Date(dateString)
  const now = new Date()
  const diffMs = now.getTime() - date.getTime()
  const diffMins = Math.floor(diffMs / 60000)
  const diffHours = Math.floor(diffMs / 3600000)
  const diffDays = Math.floor(diffMs / 86400000)

  if (diffMins < 1) return 'just now'
  if (diffMins < 60) return `${diffMins.toString()}m ago`
  if (diffHours < 24) return `${diffHours.toString()}h ago`
  if (diffDays < 7) return `${diffDays.toString()}d ago`

  return formatDate(dateString)
}
