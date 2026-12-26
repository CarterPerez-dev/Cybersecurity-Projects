// ===================
// © AngelaMos | 2026
// request-target.ts
//
// Path and query string of a request in one line
//
// The API keeps them apart, so that the statistics can count
// attacks per path. Where single requests are listed, the
// query string is what tells them apart. Connects to
// pages/threats, components/alert-feed
// ===================

export function requestTarget(path: string, query: string): string {
  return query ? `${path}?${query}` : path
}
