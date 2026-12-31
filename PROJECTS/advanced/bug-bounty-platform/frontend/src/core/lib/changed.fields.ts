// ===================
// ©AngelaMos | 2026
// changed.fields.ts
//
// Finds the fields of a form that were edited, so that only those are sent
//
// Sending the whole form would undo what others have changed since it opened.
// For the same reason saved has to hold the values the form started with, or
// last saved, and not a newer copy from the server. The values are compared
// with !==, so a list or an object always counts as changed.
//
// Connects to:
//   edit.tsx, company/reports/[id].tsx - compare with what was saved last
//   admin/reports/index.tsx - compares with the report as the dialog opened
// ===================

type Saved<T> = { [Field in keyof T]: unknown }

export function changedFields<T extends object>(
  edited: T,
  saved: Saved<T>
): Partial<T> {
  const changes = Object.entries(edited).filter(
    ([field, value]) => value !== saved[field as keyof T]
  )
  return Object.fromEntries(changes) as Partial<T>
}
