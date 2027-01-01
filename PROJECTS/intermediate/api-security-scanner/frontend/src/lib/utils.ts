// ===========================
// ©AngelaMos | 2025
// utils.ts
//
// Turns the dates of the API into text
//
// Both functions write American English and use the time zone of the browser.
//
// Key exports:
//   formatDate() - Dec 1, 2026
//   formatDateTime() - Dec 1, 2026, 3:30 PM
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
