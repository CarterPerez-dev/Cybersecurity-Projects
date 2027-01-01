// ===================
// ©AngelaMos | 2026
// upsertById.ts
//
// Replaces the item with the same id in a list, or adds the new one at the end
//
// Connects to:
//   ticker.ts, ui.ts - keep one version of each ticker item and of each alert
// ===================

interface Identified {
  id: string
}

export function upsertById<T extends Identified>(items: T[], item: T): T[] {
  return items.some((existing) => existing.id === item.id)
    ? items.map((existing) => (existing.id === item.id ? item : existing))
    : [...items, item]
}
