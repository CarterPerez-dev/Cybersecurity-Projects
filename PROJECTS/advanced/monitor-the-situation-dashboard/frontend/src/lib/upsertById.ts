// ©AngelaMos | 2026
// upsertById.ts

interface Identified {
  id: string
}

export function upsertById<T extends Identified>(items: T[], item: T): T[] {
  return items.some((existing) => existing.id === item.id)
    ? items.map((existing) => (existing.id === item.id ? item : existing))
    : [...items, item]
}
