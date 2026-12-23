/**
 * ©AngelaMos | 2026
 * changed.fields.ts
 */

type Saved<T> = { [Field in keyof T]: unknown }

// Sending the rest of a form as well would undo what others have changed since it opened
export function changedFields<T extends object>(
  edited: T,
  saved: Saved<T>
): Partial<T> {
  const changes = Object.entries(edited).filter(
    ([field, value]) => value !== saved[field as keyof T]
  )
  return Object.fromEntries(changes) as Partial<T>
}
