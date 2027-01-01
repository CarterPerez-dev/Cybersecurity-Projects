// ===================
// ©AngelaMos | 2026
// changed.fields.ts
//
// Finds the fields of a form that were edited, so that only those are sent
//
// Sending the whole form would undo what others have changed since it opened. A
// form that holds all fields has to compare them with what it started with, and
// not with a newer copy from the server. Forms that can stay open for long use
// edits.ts, and compare what it gives them with the copy. The values are compared
// with !==, so a list or an object always counts as changed.
//
// If the answer to a save is lost, nobody knows what is stored in the fields that
// were sent. They can be different from what the form started with, so the next save
// has to send them whatever is in them. Otherwise a value that is taken back would
// count as unchanged, and the form would say that it is saved.
//
// Key exports:
//   changedFields - the fields that differ, and those that saved does not have
//   isUnchanged - whether there is none
//   useKnownFields - what a dialog compares with, without what it has lost track of
//
// Connects to:
//   index.tsx of three admin pages - compare with the row as the dialog opened
//   edit.tsx, [id].tsx, index.tsx of reports and settings - compare with the copy
//   edits.ts - remembers which values are sent
//   errors.ts - isRefusal, whether it is certain that nothing was stored
//   program.form.store.ts, report.form.store.ts - keep what was not sent yet
// ===================

import { useState } from 'react'
import { isRefusal } from '@/core/api/errors'

type Saved<T> = { [Field in keyof T]?: unknown }

export function changedFields<T extends object>(
  edited: T,
  saved: Saved<T>
): Partial<T> {
  const changes = Object.entries(edited).filter(
    ([field, value]) => value !== saved[field as keyof T]
  )
  return Object.fromEntries(changes) as Partial<T>
}

export function isUnchanged<T extends object>(
  edited: T,
  saved: Saved<T>
): boolean {
  return Object.keys(changedFields(edited, saved)).length === 0
}

interface KnownFields<T> {
  known: Partial<T>
  forgetUnlessRefused: (sent: object) => (error: Error) => void
}

export function useKnownFields<T extends object>(loaded: T): KnownFields<T> {
  const [known, setKnown] = useState<Partial<T>>(loaded)

  const forgetUnlessRefused =
    (sent: object) =>
    (error: Error): void => {
      if (isRefusal(error)) return

      const left = Object.entries(known).filter(([field]) => !(field in sent))
      setKnown(Object.fromEntries(left) as Partial<T>)
    }

  return { known, forgetUnlessRefused }
}
